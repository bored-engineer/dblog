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

const (
	ErrorLog   = "mysql-error"
	GeneralLog = "mysql-general"
	SlowLog    = "mysql-slow"
)

type Entry struct {
	Timestamp    time.Time `parquet:"timestamp,optional,timestamp(microsecond:utc)"`
	Stream       string    `parquet:"log_type,dict"`
	ThreadID     string    `parquet:"thread_id,optional"`
	Severity     string    `parquet:"severity,optional,dict"`
	Code         string    `parquet:"error_code,optional,dict"`
	Component    string    `parquet:"component,optional,dict"`
	Command      string    `parquet:"command,optional,dict"`
	UserHost     string    `parquet:"user_host,optional"`
	QueryTimeUS  *int64    `parquet:"query_time_us"`
	LockTimeUS   *int64    `parquet:"lock_time_us"`
	RowsSent     *int64    `parquet:"rows_sent"`
	RowsExamined *int64    `parquet:"rows_examined"`
	Message      string    `parquet:"message,optional"`
	Raw          string    `parquet:"raw"`
	// MySQL JSON diagnostic fields. SourceFile and SourceLine identify
	// server code, not the input log.
	ErrSymbol  string `parquet:"err_symbol,optional,dict"`
	SQLState   string `parquet:"sql_state,optional,dict"`
	SourceFile string `parquet:"source_file,optional,dict"`
	SourceLine *int32 `parquet:"source_line"`
	Function   string `parquet:"function,optional,dict"`
	Priority   *int32 `parquet:"prio"`
}

const stamp = `(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d))`

var (
	errorStart   = regexp.MustCompile(`^` + stamp + `\s+(\d+)\s+\[([^\]]+)\]\s+(?:\[(MY-\d+)\]\s+)?(?:\[([^\]]+)\]\s+)?(.*)$`)
	generalStart = regexp.MustCompile(`^` + stamp + `\s+(\d+)\s+([^\t]+)(?:\t(.*))?$`)
	slowStart    = regexp.MustCompile(`^# Time:\s+` + stamp + `\s*$`)
	userHost     = regexp.MustCompile(`^# User@Host:\s*(.*?)\s+Id:\s*(\d+)\s*$`)
	stats        = regexp.MustCompile(`^# Query_time:\s+([0-9.]+)\s+Lock_time:\s+([0-9.]+)\s+Rows_sent:\s+(\d+)\s+Rows_examined:\s+(\d+)`)
)

type Scanner struct {
	lines     *bufio.Scanner
	stream    string
	start     *regexp.Regexp
	pending   []string
	entry     Entry
	err       error
	line      int64
	startLine int64
}

func NewScanner(r io.Reader, stream string) *Scanner {
	s := &Scanner{lines: bufio.NewScanner(r), stream: stream}
	s.lines.Buffer(make([]byte, 64<<10), 16<<20)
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
func (s *Scanner) Entry() Entry { return s.entry }
func (s *Scanner) Error() error { return s.err }

// Line returns the one-based first physical line of the current record.
func (s *Scanner) Line() int64 { return s.startLine }

func (s *Scanner) Scan() bool {
	if s.err != nil {
		return false
	}
	if s.stream == JSONLog {
		return s.scanJSON()
	}
	var raw strings.Builder
	match := s.pending
	if match != nil {
		s.startLine = s.line
		raw.WriteString(match[0])
		s.pending = nil
	}
	for s.lines.Scan() {
		s.line++
		if raw.Len() == 0 {
			s.startLine = s.line
		}
		line := s.lines.Text()
		if m := s.start.FindStringSubmatch(line); m != nil {
			if raw.Len() > 0 {
				s.pending = m
				break
			}
			match = m
		}
		// Fail the batch instead of buffering an unbounded malformed file.
		if raw.Len()+len(line) > 64<<20 {
			s.err = fmt.Errorf("MySQL log record exceeds 64 MiB")
			return false
		}
		if raw.Len() > 0 {
			raw.WriteByte('\n')
		}
		raw.WriteString(line)
	}
	if err := s.lines.Err(); err != nil {
		s.err = err
		return false
	}
	if raw.Len() == 0 {
		return false
	}
	e := Entry{Stream: s.stream, Raw: raw.String()}
	if match != nil {
		e.Timestamp, s.err = time.Parse(time.RFC3339Nano, match[1])
		if s.err != nil {
			return false
		}
		_, tail, multi := strings.Cut(e.Raw, "\n")
		switch s.stream {
		case ErrorLog:
			e.ThreadID, e.Severity, e.Code, e.Component, e.Message = match[2], match[3], match[4], match[5], match[6]
		case GeneralLog:
			e.ThreadID, e.Command, e.Message = match[2], strings.TrimSpace(match[3]), match[4]
		case SlowLog:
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
func micros(v string) *int64 {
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
			if m := stats.FindStringSubmatch(line); m != nil {
				e.QueryTimeUS, e.LockTimeUS = micros(m[1]), micros(m[2])
				e.RowsSent, e.RowsExamined = number(m[3]), number(m[4])
			}
		case strings.HasPrefix(line, "SET timestamp="):
			e.Message = rest
			return
		case strings.HasPrefix(line, "# "):
		default:
			e.Message = tail
			return
		}
		tail = rest
	}
}
