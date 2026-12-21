// Package mysqllog parses MySQL text, JSON error and audit logs. Each record retains the
// original text, including continuation lines and unrecognized file headers.
package mysqllog

import (
	"bufio"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Stream names accepted by NewScanner. They also populate Entry.Stream.
const (
	// ErrorLog selects the traditional text error log.
	ErrorLog = "mysql-error"
	// GeneralLog selects the general query log.
	GeneralLog = "mysql-general"
	// SlowLog selects the slow query log.
	SlowLog = "mysql-slow"
)

// maxRecord bounds a single physical line and a buffered multiline record.
// It is a variable so tests can exercise the limit cheaply.
var maxRecord = 64 << 20

// Entry is one error, general, slow or JSON error log record. Optional
// strings are empty and pointers are nil when the source omits a value.
type Entry struct {
	// Timestamp is zero for unrecognized leading text and server startup banners.
	Timestamp time.Time `parquet:"timestamp,optional,timestamp(microsecond:utc)"`
	// Stream is ErrorLog, GeneralLog or SlowLog. JSON events use ErrorLog.
	Stream    string `parquet:"log_type,dict"`
	ThreadID  string `parquet:"thread_id,optional"`
	Severity  string `parquet:"severity,optional,dict"`
	Code      string `parquet:"error_code,optional,dict"`
	Component string `parquet:"component,optional,dict"`
	// Command is the general log command, or the slow log administrator command.
	Command      string `parquet:"command,optional,dict"`
	UserHost     string `parquet:"user_host,optional"`
	QueryTimeUS  *int64 `parquet:"query_time_us"`
	LockTimeUS   *int64 `parquet:"lock_time_us"`
	RowsSent     *int64 `parquet:"rows_sent"`
	RowsExamined *int64 `parquet:"rows_examined"`
	Message      string `parquet:"message,optional"`
	// Raw is the complete record text with newlines normalized to "\n".
	Raw string `parquet:"raw"`
	// MySQL JSON diagnostic fields. SourceFile and SourceLine identify
	// server code, not the input log.
	ErrSymbol  string `parquet:"err_symbol,optional,dict"`
	SQLState   string `parquet:"sql_state,optional,dict"`
	SourceFile string `parquet:"source_file,optional,dict"`
	SourceLine *int32 `parquet:"source_line"`
	Function   string `parquet:"function,optional,dict"`
	Priority   *int32 `parquet:"prio"`
	// Slow log fields. Database comes from a preceding "use" statement. The
	// remaining fields require log_slow_extra; other extra counters stay in Raw.
	Database             string    `parquet:"database,optional,dict"`
	Errno                *int32    `parquet:"errno"`
	Killed               *int32    `parquet:"killed"`
	BytesReceived        *int64    `parquet:"bytes_received"`
	BytesSent            *int64    `parquet:"bytes_sent"`
	CreatedTmpTables     *int64    `parquet:"created_tmp_tables"`
	CreatedTmpDiskTables *int64    `parquet:"created_tmp_disk_tables"`
	StartTime            time.Time `parquet:"start_time,optional,timestamp(microsecond:utc)"`
	EndTime              time.Time `parquet:"end_time,optional,timestamp(microsecond:utc)"`
}

const stamp = `(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d))`

var (
	// The component is only present after an error code (MySQL 8.0 and later),
	// so a bracketed word at the start of a 5.7 message stays in the message.
	errorStart   = regexp.MustCompile(`^` + stamp + `\s+(\d+)\s+\[([^\]]+)\]\s+(?:\[(MY-\d+)\]\s+(?:\[([^\]]+)\]\s+)?)?(.*)$`)
	safeStart    = regexp.MustCompile(`^` + stamp + `\s+mysqld_safe\s+(.*)$`)
	generalStart = regexp.MustCompile(`^` + stamp + `\s+(\d+)\s+([^\t]+)(?:\t(.*))?$`)
	slowStart    = regexp.MustCompile(`^# Time:\s+` + stamp + `\s*$`)
	// The general and slow logs repeat this banner after every server restart.
	banner   = regexp.MustCompile(`^.+, Version: .+ started with:$`)
	userHost = regexp.MustCompile(`^# User@Host:\s*(.*?)\s+Id:\s*(\d+)\s*$`)
)

type headKind uint8

const (
	headRecord headKind = iota
	headSafe
	headBanner
)

// head is a recognized first line of a record.
type head struct {
	kind headKind
	line string
	m    []string
	ts   time.Time
}

// Scanner reads ErrorLog, GeneralLog, SlowLog or JSONLog records. Use Scan
// to advance, then Entry and Line. Check Err once Scan returns false.
type Scanner struct {
	// SkipInvalid makes the JSON scanner count and skip invalid events
	// instead of stopping. Text formats never reject a line.
	SkipInvalid bool

	lines       *bufio.Scanner
	stream      string
	start       *regexp.Regexp
	pending     *head
	pendingLine int64
	entry       Entry
	matched     bool
	err         error
	line        int64
	startLine   int64
	skipped     int64
}

// NewScanner returns a Scanner for one of ErrorLog, GeneralLog, SlowLog or
// JSONLog. Any other stream makes the first Scan fail.
func NewScanner(r io.Reader, stream string) *Scanner {
	s := &Scanner{lines: newLineScanner(r), stream: stream}
	switch stream {
	case JSONLog:
		return s
	case ErrorLog:
		s.start = errorStart
	case GeneralLog:
		s.start = generalStart
	case SlowLog:
		s.start = slowStart
	default:
		s.err = fmt.Errorf("unsupported MySQL stream %q", stream)
	}
	return s
}

func newLineScanner(r io.Reader) *bufio.Scanner {
	lines := bufio.NewScanner(r)
	lines.Buffer(make([]byte, min(64<<10, maxRecord)), maxRecord)
	return lines
}

// lineError adds the physical line number to a read error such as
// bufio.ErrTooLong.
func lineError(err error, line int64) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("line %d: %w", line, err)
}

// Entry returns the record read by the last successful Scan.
func (s *Scanner) Entry() Entry { return s.entry }

// Err returns the first error that stopped scanning, or nil at end of input.
func (s *Scanner) Err() error { return s.err }

// Error returns the same value as Err.
//
// Deprecated: Use Err, which matches bufio.Scanner.
func (s *Scanner) Error() error { return s.err }

// Line returns the one-based first physical line of the current record.
func (s *Scanner) Line() int64 { return s.startLine }

// Skipped returns how many invalid JSON events SkipInvalid has dropped.
func (s *Scanner) Skipped() int64 { return s.skipped }

// Matched reports whether the current record began with a recognized line:
// a log entry, or a server startup banner. It is false for unrecognized
// leading text, for example input in a different format.
func (s *Scanner) Matched() bool { return s.matched }

func (s *Scanner) head(line string) (head, bool) {
	if m := s.start.FindStringSubmatch(line); m != nil {
		// A line shaped like a record but with an impossible timestamp
		// (for example month 13) is treated as continuation text.
		if ts, err := time.Parse(time.RFC3339Nano, m[1]); err == nil {
			return head{headRecord, line, m, ts}, true
		}
	}
	switch s.stream {
	case ErrorLog:
		if m := safeStart.FindStringSubmatch(line); m != nil {
			if ts, err := time.Parse(time.RFC3339Nano, m[1]); err == nil {
				return head{headSafe, line, m, ts}, true
			}
		}
	case GeneralLog, SlowLog:
		if banner.MatchString(line) {
			return head{kind: headBanner, line: line}, true
		}
	}
	return head{}, false
}

// Scan advances to the next record and reports whether one was read.
func (s *Scanner) Scan() bool {
	if s.err != nil {
		return false
	}
	if s.stream == JSONLog {
		return s.scanJSON()
	}
	var raw strings.Builder
	h := s.pending
	begun := h != nil
	if begun {
		s.startLine = s.pendingLine
		raw.WriteString(h.line)
		s.pending = nil
	}
	for s.lines.Scan() {
		s.line++
		line := s.lines.Text()
		next, isHead := s.head(line)
		if isHead && begun {
			s.pending, s.pendingLine = &next, s.line
			break
		}
		if !begun {
			// Leading blank lines belong to no record.
			if line == "" {
				continue
			}
			begun, s.startLine = true, s.line
			if isHead {
				h = &next
			}
		} else {
			// Fail the batch instead of buffering an unbounded malformed file.
			if raw.Len()+1+len(line) > maxRecord {
				s.err = fmt.Errorf("line %d: MySQL log record starting at line %d exceeds %d MiB", s.line, s.startLine, maxRecord>>20)
				return false
			}
			raw.WriteByte('\n')
		}
		raw.WriteString(line)
	}
	if err := s.lines.Err(); err != nil {
		s.err = lineError(err, s.line+1)
		return false
	}
	if !begun {
		return false
	}
	e := Entry{Stream: s.stream, Raw: raw.String()}
	s.matched = h != nil
	if h != nil && h.kind != headBanner {
		e.Timestamp = h.ts
		_, tail, multi := strings.Cut(e.Raw, "\n")
		m := h.m
		switch {
		case h.kind == headSafe:
			e.Component, e.Message = "mysqld_safe", m[2]
		case s.stream == ErrorLog:
			e.ThreadID, e.Severity, e.Code, e.Component, e.Message = m[2], m[3], m[4], m[5], m[6]
		case s.stream == GeneralLog:
			e.ThreadID, e.Command, e.Message = m[2], strings.TrimSpace(m[3]), m[4]
		case s.stream == SlowLog:
			parseSlow(&e, tail)
		}
		if multi && s.stream != SlowLog {
			e.Message += "\n" + tail
		}
	}
	s.entry = e
	return true
}

func number(v string) *int64 {
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return nil
	}
	return &n
}

func number32(v string) *int32 {
	n, err := strconv.ParseInt(v, 10, 32)
	if err != nil {
		return nil
	}
	return new(int32(n))
}

func micros(v string) *int64 {
	// ParseDuration would accept units, signs and exponents MySQL never writes.
	if v == "" || strings.Trim(v, "0123456789.") != "" {
		return nil
	}
	d, err := time.ParseDuration(v + "s")
	if err != nil {
		return nil
	}
	return new(d.Microseconds())
}

func parseSlow(e *Entry, tail string) {
	for tail != "" {
		line, rest, _ := strings.Cut(tail, "\n")
		switch {
		case strings.HasPrefix(line, "# User@Host:"):
			if m := userHost.FindStringSubmatch(line); m != nil {
				e.UserHost, e.ThreadID = m[1], m[2]
			} else {
				e.UserHost = strings.TrimSpace(strings.TrimPrefix(line, "# User@Host:"))
			}
		case strings.HasPrefix(line, "# Query_time:"):
			parseSlowStats(e, line)
		case strings.HasPrefix(line, "# administrator command:"):
			e.Command = strings.TrimSuffix(strings.TrimSpace(strings.TrimPrefix(line, "# administrator command:")), ";")
		case strings.HasPrefix(line, "# "):
		case strings.HasPrefix(line, "use ") && strings.HasSuffix(line, ";") && strings.HasPrefix(rest, "SET timestamp="):
			e.Database = unquoteIdent(strings.TrimSuffix(strings.TrimPrefix(line, "use "), ";"))
		case strings.HasPrefix(line, "SET timestamp="):
			// Administrator commands follow SET timestamp in place of a query.
			if !strings.HasPrefix(rest, "# administrator command:") {
				e.Message = rest
				return
			}
		default:
			e.Message = tail
			return
		}
		tail = rest
	}
}

func unquoteIdent(v string) string {
	if len(v) >= 2 && v[0] == '`' && v[len(v)-1] == '`' {
		return strings.ReplaceAll(v[1:len(v)-1], "``", "`")
	}
	return v
}

// parseSlowStats reads "Key: value" pairs, including log_slow_extra fields.
func parseSlowStats(e *Entry, line string) {
	f := strings.Fields(strings.TrimPrefix(line, "#"))
	for i := 0; i+1 < len(f); i += 2 {
		key, ok := strings.CutSuffix(f[i], ":")
		if !ok {
			return
		}
		v := f[i+1]
		switch key {
		case "Query_time":
			e.QueryTimeUS = micros(v)
		case "Lock_time":
			e.LockTimeUS = micros(v)
		case "Rows_sent":
			e.RowsSent = number(v)
		case "Rows_examined":
			e.RowsExamined = number(v)
		case "Thread_id":
			if e.ThreadID == "" && number(v) != nil {
				e.ThreadID = v
			}
		case "Errno":
			e.Errno = number32(v)
		case "Killed":
			e.Killed = number32(v)
		case "Bytes_received":
			e.BytesReceived = number(v)
		case "Bytes_sent":
			e.BytesSent = number(v)
		case "Created_tmp_tables":
			e.CreatedTmpTables = number(v)
		case "Created_tmp_disk_tables":
			e.CreatedTmpDiskTables = number(v)
		case "Start":
			e.StartTime, _ = time.Parse(time.RFC3339Nano, v)
		case "End":
			e.EndTime, _ = time.Parse(time.RFC3339Nano, v)
		}
	}
}
