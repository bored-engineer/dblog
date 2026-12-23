// Package mariadb parses MySQL text, JSON error and audit logs.
package mariadb

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/bored-engineer/dblog/internal/nulskip"
)

// Text log formats accepted by NewScanner.
const (
	ErrorLog   = "mysql-error"
	GeneralLog = "mysql-general"
	SlowLog    = "mysql-slow"
)

// MySQL error log severity levels.
const (
	SeveritySystem  = "System"
	SeverityError   = "ERROR"
	SeverityWarning = "Warning"
	SeverityNote    = "Note"
)

// MySQL log_sink_json numeric priority levels.
const (
	PrioritySystem  int32 = 0
	PriorityError   int32 = 1
	PriorityWarning int32 = 2
	PriorityInfo    int32 = 3
)

// maxRecord limits both physical lines and multiline records.
var maxRecord = 64 << 20

// Entry holds one log record. Missing numeric fields have nil pointers.
// Timestamps are converted to UTC.
type Entry struct {
	Timestamp time.Time
	// Stream is ErrorLog, GeneralLog or SlowLog. JSON events use ErrorLog.
	Stream    string
	ThreadID  string
	Severity  string
	Code      string
	Component string
	// Command is the general log command, or the slow log administrator command.
	Command      string
	UserHost     string
	QueryTimeUS  *int64
	LockTimeUS   *int64
	RowsSent     *int64
	RowsExamined *int64
	Message      string
	// Raw is the complete record text with newlines normalized to "\n".
	Raw string
	// Repaired reports malformed Unicode replaced while decoding JSON.
	Repaired bool
	// Source is set by [CloudScanner].
	Source *Source
	// SourceFile and SourceLine refer to MySQL server code.
	ErrSymbol  string
	SQLState   string
	SourceFile string
	SourceLine *int32
	Function   string
	Priority   *int32
	// Slow log fields. Database comes from Schema or a preceding "use" on the same connection. The
	// remaining fields require log_slow_extra or MariaDB slow-log verbosity;
	// other counters are stored in Extra.
	Database             string
	Errno                *int32
	Killed               *int32
	BytesReceived        *int64
	BytesSent            *int64
	CreatedTmpTables     *int64
	CreatedTmpDiskTables *int64
	RowsAffected         *int64
	QCHit                *bool
	FullScan             *bool
	FullJoin             *bool
	Filesort             *bool
	FilesortOnDisk       *bool
	StartTime            time.Time
	EndTime              time.Time
	// Extra is a JSON object of slow log counters without a field of their own,
	// such as Percona's InnoDB statistics.
	Extra string
}

const (
	rfcStamp = `\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)`
	// Legacy MySQL and MariaDB timestamps lack a UTC offset.
	legacyStamp = `\d{4}-\d\d-\d\d +\d{1,2}:\d\d:\d\d(?:\.\d+)?|\d{6} +\d{1,2}:\d\d:\d\d`
	stamp       = `(` + rfcStamp + `)`
	anyStamp    = `(` + rfcStamp + `|` + legacyStamp + `)`
)

var (
	// Require an error code before the component to avoid consuming bracketed message text.
	errorStart = regexp.MustCompile(`^` + stamp + `\s+(\d+)\s+\[([^\]]+)\]\s+(?:\[(MY-\d+)\]\s+(?:\[([^\]]+)\]\s+)?)?(.*)$`)
	safeStart  = regexp.MustCompile(`^` + anyStamp + `\s+(mysqld_safe|mariadbd[-_]safe)\s+(.*)$`)
	// Empty groups align legacy captures with errorStart. InnoDB thread IDs can be hex (with or without 0x),
	// and MySQL 5.7/InnoDB may pair RFC3339 timestamps with hex thread handles.
	errorLegacy = regexp.MustCompile(`^` + anyStamp + `\s+(?:(\d+|(?:0x)?[0-9a-fA-F]{8,})\s+)?(?:\[([^\]]+)\]\s+)?()()(.*)$`)
	// MySQL/MariaDB always write a tab after Command (even for Quit); requiring it avoids splitting multiline SQL.
	generalStart  = regexp.MustCompile(`^` + anyStamp + `[ \t]+(\d+) +([^\t]+)\t(.*)$`)
	generalRepeat = regexp.MustCompile(`^(\t\t)[ ]*(\d+) +([^\t]+)\t(.*)$`)
	shortSlow     = regexp.MustCompile(`^# Query_time: +[0-9]+(?:\.[0-9]+)? +Lock_time: +[0-9]+(?:\.[0-9]+)? +Rows_sent: +[0-9]+ +Rows_examined: +[0-9]+(?: |$)`)
	slowStart     = regexp.MustCompile(`^# Time:\s+` + anyStamp + `\s*$`)
	// The general and slow logs repeat this banner after every server restart.
	banner         = regexp.MustCompile(`^.+, Version: .+ started with:$`)
	bannerHeader   = regexp.MustCompile(`^Time\s+Id\s+Command\s+Argument$`)
	slowUserHeader = regexp.MustCompile(`^# User@Host:\s*.*\[.*\] @ .* \[[^]]*\](?:\s+Id:\s*\d+)?\s*$`)
	userHost       = regexp.MustCompile(`^# User@Host:\s*(.*?)\s+Id:\s*(\d+)\s*$`)
	// RDS and Aurora write their own format to iam-db-auth-error and to the
	// Aurora instance log, in UTC.
	rdsStart = regexp.MustCompile(`^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d,\d{3})() \[([A-Z]+)\]()() (.*)$`)
	// The crash handler writes outside the error log format, older releases
	// without a date.
	crashStart = regexp.MustCompile(`^(` + rfcStamp + `|\d\d:\d\d:\d\d) UTC - (?:mysqld|mariadbd) got (?:signal|exception) .*$`)
)

type headKind uint8

const (
	headRecord headKind = iota
	headSafe
	headCrash
	headBanner
	headShort
	// MySQL 5.6 and MariaDB omit the time until the second changes. The time is
	// resolved in Scan, after the preceding record has updated lastTime.
	headInherit
)

type head struct {
	kind headKind
	line string
	m    []string
	ts   time.Time
}

// Scanner reads one log record at a time.
type Scanner struct {
	// SkipInvalid skips and counts malformed JSON events.
	SkipInvalid bool
	// Location applies to timestamps without offsets and defaults to UTC.
	// Repeated local times resolve to the first occurrence.
	Location *time.Location

	lines       *bufio.Scanner
	stream      string
	start       *regexp.Regexp
	pending     *head
	pendingLine int64
	entry       Entry
	err         error
	line        int64
	startLine   int64
	skipped     int64
	recLines    int
	lastTime    time.Time
	// inherited is set if the last record has the time of an earlier one.
	inherited bool
}

// NewScanner defers unknown stream errors until the first Scan.
func NewScanner(r io.Reader, stream string) *Scanner {
	s := &Scanner{stream: stream}
	s.Reset(r)
	return s
}

// Reset discards buffered data and starts reading from r.
func (s *Scanner) Reset(r io.Reader) {
	s.lines = newLineScanner(nulskip.NewReader(r))
	s.start = nil
	s.pending = nil
	s.pendingLine = 0
	s.entry = Entry{}
	s.err = nil
	s.line = 0
	s.startLine = 0
	s.skipped = 0
	s.recLines = 0
	s.lastTime = time.Time{}
	switch s.stream {
	case JSONLog:
	case ErrorLog:
		s.start = errorStart
	case GeneralLog:
		s.start = generalStart
	case SlowLog:
		s.start = slowStart
	default:
		s.err = fmt.Errorf("unsupported MySQL stream %q", s.stream)
	}
}

func newLineScanner(r io.Reader) *bufio.Scanner {
	lines := bufio.NewScanner(r)
	lines.Buffer(make([]byte, min(64<<10, maxRecord)), maxRecord)
	return lines
}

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

// Line returns the one-based first physical line of the current record.
func (s *Scanner) Line() int64 { return s.startLine }

// Skipped returns how many unrecognized lines (for text logs) or invalid
// JSON events dropped by SkipInvalid were skipped.
func (s *Scanner) Skipped() int64 { return s.skipped }

func validYear(t time.Time) bool {
	return t.Year() >= 1 && t.Year() <= 9999
}

// Go's time parser accepts offset hour 24 and minute 60, normalizing
// them into a different instant. Reject those before converting to UTC.
func parseRFC3339(v string) (time.Time, error) {
	if n := len(v); n >= 6 && (v[n-6] == '+' || v[n-6] == '-') && (v[n-5:n-3] > "23" || v[n-2:] > "59") {
		return time.Time{}, fmt.Errorf("invalid timestamp offset")
	}
	return time.Parse(time.RFC3339Nano, v)
}

func parseStamp(v string, loc *time.Location) (time.Time, error) {
	if strings.Contains(v, "T") {
		t, err := parseRFC3339(v)
		if err != nil {
			return time.Time{}, err
		}
		t = t.UTC()
		if !validYear(t) {
			return time.Time{}, fmt.Errorf("timestamp out of range")
		}
		return t, nil
	}
	if loc == nil {
		loc = time.UTC
	}
	date, clock, _ := strings.Cut(v, " ")
	clock = strings.TrimSpace(clock)
	if len(clock) > 1 && clock[1] == ':' {
		clock = "0" + clock
	}
	layout := "060102 15:04:05"
	if len(date) == len("2006-01-02") {
		// Parsing accepts a fractional second the layout omits.
		layout = "2006-01-02 15:04:05"
	}
	t, err := parseLocal(layout, date+" "+clock, loc)
	if err != nil {
		return time.Time{}, err
	}
	t = t.UTC()
	if !validYear(t) {
		return time.Time{}, fmt.Errorf("timestamp out of range")
	}
	return t, nil
}

// Invalid timestamps leave the line in the preceding record.
func (s *Scanner) match(re *regexp.Regexp, kind headKind, line string) (head, bool) {
	if m := re.FindStringSubmatch(line); m != nil {
		if ts, err := parseStamp(m[1], s.Location); err == nil {
			return head{kind, line, m, ts}, true
		}
	}
	return head{}, false
}

func (s *Scanner) head(line string, h *head) (head, bool) {
	if next, ok := s.match(s.start, headRecord, line); ok {
		return next, true
	}
	switch s.stream {
	case ErrorLog:
		if m := rdsStart.FindStringSubmatch(line); m != nil {
			if ts, err := time.Parse("2006-01-02T15:04:05.000", m[1]); err == nil {
				return head{headRecord, line, m, ts}, true
			}
		}
		if next, ok := s.match(safeStart, headSafe, line); ok {
			return next, true
		}
		if m := crashStart.FindStringSubmatch(line); m != nil {
			// A time of day alone is resolved against the preceding record.
			ts, _ := parseStamp(m[1], time.UTC)
			return head{kind: headCrash, line: line, m: m, ts: ts}, true
		}
		return s.match(errorLegacy, headRecord, line)
	case SlowLog:
		// MySQL --log-short-format omits both Time and User@Host. Only
		// split on the counters in this mode, never inside normal SQL.
		if (h == nil || h.kind == headShort) && shortSlow.MatchString(line) {
			return head{kind: headShort, line: line}, true
		}
		// A second User@Host line starts a record that reuses the last
		// time, unless it directly follows this record's "# Time:" line.
		// Inside SQL, a comment can start with the same label. Require
		// the full user[login] @ host [ip] form to split an open record.
		afterTime := h != nil && h.kind == headRecord && s.recLines == 1
		if !afterTime && strings.HasPrefix(line, "# User@Host:") && (h == nil || slowUserHeader.MatchString(line)) {
			return head{kind: headInherit, line: line}, true
		}
		fallthrough
	case GeneralLog:
		if s.stream == GeneralLog {
			// MariaDB omits timestamps for subsequent commands in the same second.
			if m := generalRepeat.FindStringSubmatch(line); m != nil {
				return head{kind: headInherit, line: line, m: m}, true
			}
		}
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
	var h *head
	begun := false
	inBanner := false
	s.recLines = 0
	if s.pending != nil {
		if s.pending.kind == headBanner {
			// The time is kept: after FLUSH LOGS, MariaDB writes the banner and
			// still omits an unchanged time.
			s.entry = Entry{}
			inBanner = true
		} else {
			h = s.pending
			begun = true
			s.startLine = s.pendingLine
			raw.WriteString(h.line)
			s.recLines = 1
		}
		s.pending = nil
	}
	for s.lines.Scan() {
		s.line++
		line := s.lines.Text()
		if s.line == 1 {
			line = strings.TrimPrefix(line, "\xef\xbb\xbf")
		}
		next, isHead := s.head(line, h)
		if isHead && begun {
			s.pending, s.pendingLine = &next, s.line
			break
		}
		if !begun {
			if line == "" {
				continue
			}
			if isHead {
				if next.kind == headBanner {
					s.entry = Entry{}
					inBanner = true
					continue
				}
				begun, s.startLine = true, s.line
				h = &next
				inBanner = false
				raw.WriteString(line)
				s.recLines = 1
				continue
			}
			if s.stream == GeneralLog || s.stream == SlowLog {
				if bannerHeader.MatchString(line) {
					inBanner = false
					continue
				}
				if inBanner && (strings.HasPrefix(line, "Tcp port:") || strings.HasPrefix(line, "TCP Port:")) {
					continue
				}
			}
			inBanner = false
			s.skipped++
			continue
		}
		if raw.Len()+1+len(line) > maxRecord {
			s.err = fmt.Errorf("line %d: MySQL log record starting at line %d exceeds %d MiB", s.line, s.startLine, maxRecord>>20)
			return false
		}
		raw.WriteByte('\n')
		raw.WriteString(line)
		s.recLines++
	}
	if err := s.lines.Err(); err != nil {
		s.err = lineError(err, s.line+1)
		return false
	}
	if !begun {
		return false
	}
	s.inherited = h.kind == headInherit
	e := Entry{Stream: s.stream, Raw: raw.String()}
	if h.kind == headInherit {
		h.ts = s.lastTime
	}
	if h.kind == headCrash && h.ts.IsZero() {
		h.ts = onDay(s.lastTime, h.m[1])
	}
	e.Timestamp = h.ts
	switch {
	case (h.kind == headInherit || h.kind == headShort) && s.stream == SlowLog:
		parseSlow(&e, e.Raw, s.entry)
	default:
		s.lastTime = h.ts
		_, tail, multi := strings.Cut(e.Raw, "\n")
		m := h.m
		switch {
		case h.kind == headCrash:
			e.Severity, e.Message = SeverityError, h.line
		case h.kind == headSafe:
			e.Component, e.Message = m[2], m[3]
		case s.stream == ErrorLog:
			e.ThreadID, e.Severity, e.Code, e.Component, e.Message = m[2], m[3], m[4], m[5], m[6]
		case s.stream == GeneralLog:
			e.ThreadID, e.Command, e.Message = m[2], strings.TrimSpace(m[3]), m[4]
		case s.stream == SlowLog:
			parseSlow(&e, tail, s.entry)
		}
		if multi && s.stream != SlowLog {
			e.Message += "\n" + tail
		}
	}
	s.entry = e
	return true
}

// onDay returns the first time of day clock (UTC) at or shortly before or after
// last, or the zero time without a preceding record.
func onDay(last time.Time, clock string) time.Time {
	t, err := time.Parse(time.TimeOnly, clock)
	if err != nil || last.IsZero() {
		return time.Time{}
	}
	y, m, d := last.Date()
	ts := time.Date(y, m, d, t.Hour(), t.Minute(), t.Second(), 0, time.UTC)
	// The crash follows the last record, so an earlier time is the next day.
	if ts.Before(last.Add(-time.Minute)) {
		ts = ts.AddDate(0, 0, 1)
	}
	return ts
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
	n32 := int32(n)
	return &n32
}

func yesNo(v string) *bool {
	var b bool
	switch v {
	case "Yes":
		b = true
	case "No":
	default:
		return nil
	}
	return &b
}

func micros(v string) *int64 {
	// ParseDuration would accept units, signs and exponents MySQL never writes.
	if v == "" || v[0] == '.' || v[len(v)-1] == '.' || strings.Trim(v, "0123456789.") != "" {
		return nil
	}
	d, err := time.ParseDuration(v + "s")
	if err != nil {
		return nil
	}
	us := d.Microseconds()
	return &us
}

func parseSlow(e *Entry, tail string, previous Entry) {
	schemaSeen := false
	// Once a "SET timestamp=" is known to follow, the SET lines before it need
	// no further lookahead, which keeps parsing linear.
	inHeader := false
	extra := make(map[string]string)
	defer func() {
		// MySQL only writes use when its cached database changes. Avoid
		// carrying a database across connections or an explicit empty Schema.
		if !schemaSeen && e.Database == "" && e.ThreadID != "" && e.ThreadID == previous.ThreadID && e.UserHost == previous.UserHost {
			e.Database = previous.Database
		}
		if len(extra) > 0 {
			b, _ := json.Marshal(extra) // Strings always marshal.
			e.Extra = string(b)
		}
	}()
	header := func(rest string) bool {
		inHeader = inHeader || hasSlowTimestamp(rest)
		return inHeader
	}
	for tail != "" {
		line, rest, _ := strings.Cut(tail, "\n")
		switch {
		case strings.HasPrefix(line, "# User@Host:"):
			if m := userHost.FindStringSubmatch(line); m != nil {
				e.UserHost, e.ThreadID = m[1], m[2]
			} else {
				e.UserHost = strings.TrimSpace(strings.TrimPrefix(line, "# User@Host:"))
			}
		case strings.HasPrefix(line, "# administrator command:"):
			e.Command = strings.TrimSuffix(strings.TrimSpace(strings.TrimPrefix(line, "# administrator command:")), ";")
		case strings.HasPrefix(line, "# explain:"):
		case line == "#":
			// MariaDB surrounds its explain table with empty comments.
		case line == "# Warnings":
			statement := skipSlowWarnings(rest)
			if statement == "" {
				// A truncated warning can itself contain header-like lines.
				e.Message = rest
				return
			}
			rest = statement
		case strings.HasPrefix(line, "# "):
			schemaSeen = parseSlowStats(e, line, extra) || schemaSeen
		case strings.HasPrefix(line, "use ") && strings.HasSuffix(line, ";") && hasSlowTimestamp(rest):
			e.Database = unquoteIdent(strings.TrimSuffix(strings.TrimPrefix(line, "use "), ";"))
		default:
			if ts, hasTS, ok := parseSlowSet(line); ok {
				if hasTS {
					// Before the first "# Time:", fall back to the statement start time.
					if e.Timestamp.IsZero() && !ts.IsZero() {
						e.Timestamp = ts
					}
					// Administrator commands follow SET timestamp in place of a query.
					if !strings.HasPrefix(rest, "# administrator command:") || strings.Contains(rest, "\n") {
						e.Message = rest
						return
					}
					break
				}
				if header(rest) {
					// Server-injected SET last_insert_id/insert_id/pseudo_thread_id precedes SET timestamp.
					break
				}
			}
			e.Message = tail
			return
		}
		tail = rest
	}
}

// skipSlowWarnings drops the messages MariaDB lists with
// log_slow_verbosity=warnings. They quote user data, so one can span lines.
// The statement header always follows.
func skipSlowWarnings(tail string) string {
	hasTimestamp := func(line string) bool {
		_, hasTS, ok := parseSlowSet(line)
		return ok && hasTS
	}
	for rest := tail; rest != ""; {
		line, next, _ := strings.Cut(rest, "\n")
		if hasTimestamp(line) {
			return rest
		}
		if strings.HasPrefix(line, "use ") && strings.HasSuffix(line, ";") && hasSlowTimestamp(next) {
			return rest
		}
		rest = next
	}
	return ""
}

// parseSlowSet parses server-injected slow log SET lines, which MySQL and
// MariaDB write either individually or comma-separated (e.g.
// "SET insert_id=42,timestamp=1;" or "SET timestamp=1797912558.679089;").
func parseSlowSet(line string) (ts time.Time, hasTS bool, ok bool) {
	body, ok := strings.CutPrefix(line, "SET ")
	if !ok {
		return time.Time{}, false, false
	}
	body, ok = strings.CutSuffix(body, ";")
	if !ok || body == "" {
		return time.Time{}, false, false
	}
	// Repeated assignments belong to SQL, not a generated header.
	seen := make(map[string]bool, 4)
	for part := range strings.SplitSeq(body, ",") {
		key, val, found := strings.Cut(part, "=")
		if !found || seen[key] {
			return time.Time{}, false, false
		}
		seen[key] = true
		switch key {
		case "timestamp":
			t, valid := parseEpochTimestamp(val)
			if !valid {
				return time.Time{}, false, false
			}
			ts, hasTS = t, true
		case "last_insert_id", "insert_id":
			// MySQL and MariaDB cast unsigned IDs to signed long long
			// for slow logs, so the upper half can appear negative.
			if strings.HasPrefix(val, "-") {
				if _, err := strconv.ParseInt(val, 10, 64); err != nil {
					return time.Time{}, false, false
				}
				continue
			}
			fallthrough
		case "pseudo_thread_id":
			if _, err := strconv.ParseUint(val, 10, 64); err != nil {
				return time.Time{}, false, false
			}
		default:
			return time.Time{}, false, false
		}
	}
	return ts, hasTS, true
}

func parseEpochTimestamp(val string) (time.Time, bool) {
	secStr, fracStr, hasFrac := strings.Cut(val, ".")
	sec, err := strconv.ParseUint(secStr, 10, 63)
	if err != nil {
		return time.Time{}, false
	}
	var nsec int64
	if hasFrac {
		if fracStr == "" || len(fracStr) > 9 {
			return time.Time{}, false
		}
		for i := range len(fracStr) {
			if fracStr[i] < '0' || fracStr[i] > '9' {
				return time.Time{}, false
			}
			nsec = nsec*10 + int64(fracStr[i]-'0')
		}
		for range 9 - len(fracStr) {
			nsec *= 10
		}
	}
	t := time.Unix(int64(sec), nsec).UTC()
	if !validYear(t) {
		return time.Time{}, true
	}
	return t, true
}

func hasSlowTimestamp(rest string) bool {
	for rest != "" {
		line, next, _ := strings.Cut(rest, "\n")
		_, hasTS, ok := parseSlowSet(line)
		if !ok {
			return false
		}
		if hasTS {
			return true
		}
		rest = next
	}
	return false
}

func unquoteIdent(v string) string {
	if len(v) >= 2 && v[0] == '`' && v[len(v)-1] == '`' {
		return strings.ReplaceAll(v[1:len(v)-1], "``", "`")
	}
	return v
}

// slowToken splits on the server's field separators without allocating a
// slice of every word in a potentially long comment.
func slowToken(s string) (string, string) {
	if i := strings.IndexAny(s, " \t"); i >= 0 {
		return s[:i], strings.TrimLeft(s[i:], " \t")
	}
	return s, ""
}

// A key immediately followed by another key has an empty value (e.g. Schema).
func parseSlowStats(e *Entry, line string, extra map[string]string) (schemaSeen bool) {
	rest := strings.TrimLeft(strings.TrimPrefix(line, "#"), " \t")
	for rest != "" {
		label, values := slowToken(rest)
		key, ok := strings.CutSuffix(label, ":")
		if !ok || key == "" {
			return schemaSeen
		}
		rest = values
		// Identifiers can span several words. Slice the original string to
		// preserve whitespace inside the name.
		for rest != "" {
			word, next := slowToken(rest)
			if strings.HasSuffix(word, ":") {
				break
			}
			rest = next
			if key != "Schema" && key != "Stored_routine" && key != "Query_tables" {
				break
			}
		}
		v := strings.TrimRight(values[:len(values)-len(rest)], " \t")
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
		case "Schema":
			schemaSeen = true
			if e.Database == "" {
				e.Database = unquoteIdent(v)
			}
		case "Errno", "Last_errno":
			e.Errno = number32(v)
		case "Killed":
			e.Killed = number32(v)
		case "Bytes_received":
			e.BytesReceived = number(v)
		case "Bytes_sent":
			e.BytesSent = number(v)
		case "Created_tmp_tables", "Tmp_tables":
			e.CreatedTmpTables = number(v)
		case "Created_tmp_disk_tables", "Tmp_disk_tables":
			e.CreatedTmpDiskTables = number(v)
		case "Rows_affected":
			e.RowsAffected = number(v)
		case "QC_hit", "QC_Hit":
			e.QCHit = yesNo(v)
		case "Full_scan":
			e.FullScan = yesNo(v)
		case "Full_join":
			e.FullJoin = yesNo(v)
		case "Filesort":
			e.Filesort = yesNo(v)
		case "Filesort_on_disk":
			e.FilesortOnDisk = yesNo(v)
		case "Start":
			if t, err := parseRFC3339(v); err == nil {
				if t = t.UTC(); validYear(t) {
					e.StartTime = t
				}
			}
		case "End":
			if t, err := parseRFC3339(v); err == nil {
				if t = t.UTC(); validYear(t) {
					e.EndTime = t
				}
			}
		default:
			extra[key] = v
		}
	}
	return schemaSeen
}

func parseLocal(layout, value string, loc *time.Location) (time.Time, error) {
	wall, err := time.Parse(layout, value)
	if err != nil || loc == time.UTC {
		return wall, err
	}
	return resolveWallTime(wall, loc)
}

// time.Date can choose either occurrence of a repeated wall time.
// If it chose the second, check the offset just before the transition.
// This also handles folds that are not one hour long.
func resolveWallTime(wall time.Time, loc *time.Location) (time.Time, error) {
	y, m, d := wall.Date()
	h, minute, sec := wall.Clock()
	t := time.Date(y, m, d, h, minute, sec, wall.Nanosecond(), loc)
	// During a forward transition time.Date silently shifts missing
	// wall times to one side of the gap.
	_, offset := t.Zone()
	if t.Unix()+int64(offset) != wall.Unix() {
		return time.Time{}, fmt.Errorf("local time does not exist")
	}
	start, _ := t.ZoneBounds()
	if !start.IsZero() && t.Sub(start) < 24*time.Hour {
		_, before := start.Add(-time.Nanosecond).Zone()
		_, after := t.Zone()
		if before > after {
			earlier := t.Add(time.Duration(after-before) * time.Second)
			if _, offset := earlier.Zone(); offset == before {
				return earlier, nil
			}
		}
	}
	return t, nil
}
