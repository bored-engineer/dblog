// Package sqlserver parses Microsoft SQL Server and Azure SQL error, agent,
// and audit logs.
package sqlserver

import (
	"bufio"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Log streams accepted by NewScanner and cloud scanners.
const (
	ErrorLog = "sqlserver-error"
	AgentLog = "sqlserver-agent"
	AuditLog = "sqlserver-audit"
)

// SQL Server Agent log severity levels.
const (
	SeverityError   = "ERROR"
	SeverityWarning = "WARNING"
	SeverityInfo    = "INFO"
)

// maxRecord limits both physical lines and multiline records.
var maxRecord = 64 << 20

// Entry holds one SQL Server error log or SQL Server Agent log record.
// Missing numeric fields have nil pointers. Timestamps are converted to UTC.
type Entry struct {
	Timestamp time.Time
	// Stream is ErrorLog or AgentLog.
	Stream string
	// ProcessInfo is the error log source column ("Server", "Logon", "Backup",
	// "spid52", "spid12s", ...).
	ProcessInfo string
	// SPID is the numeric session ID when ProcessInfo names a spid.
	SPID *int32
	// ErrorNumber, Severity, and State come from a paired "Error: N, Severity:
	// S, State: T." header line in ErrorLog, an embedded "SQLServer Error: N,"
	// in AgentLog (ErrorNumber only), or Azure Monitor error properties.
	ErrorNumber *int32
	Severity    *int32
	State       *int32
	// Level is the AgentLog severity ("ERROR", "WARNING", or "INFO").
	Level string
	// MessageID is the bracketed SQL Server Agent message number (e.g. 298).
	MessageID *int32
	// SQLState is the "[SQLSTATE XXXXX]" code reported in SQL Server Agent errors.
	SQLState string
	// Database is set when provided by structured cloud error exports.
	Database string
	Message  string
	// Raw is the complete record text with newlines normalized to "\n".
	Raw string
	// Repaired reports malformed UTF-16 or unpaired JSON surrogates replaced
	// while decoding.
	Repaired bool
	// Source holds cloud log envelope metadata when read by a CloudScanner.
	Source *Source
}

const stampPattern = `(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d{1,7})?)`

var (
	// SQL Server formats ERRORLOG prefixes as "YYYY-MM-DD HH:MM:SS.ff %-11s ".
	// Require ProcessInfo to start with an ASCII letter so timestamp literals in
	// multiline SQL do not split a record.
	errorStart  = regexp.MustCompile(`^` + stampPattern + `[ \t]+([A-Za-z][A-Za-z0-9_-]*)(?:[ \t]+(.*))?$`)
	errorHeader = regexp.MustCompile(`^Error: (\d+), Severity: (\d+), State: (\d+)\.$`)
	spidRE      = regexp.MustCompile(`^spid(\d+)s?$`)

	// SQLAGENT.OUT writes "YYYY-MM-DD HH:MM:SS - ! [298] Message".
	agentStart    = regexp.MustCompile(`^` + stampPattern + ` - ([!+?])(?:\s+\[(\d+)\])?(?:\s+(.*))?$`)
	agentSQLError = regexp.MustCompile(`\bSQLServer Error:\s*(\d+)\b`)
	agentSQLState = regexp.MustCompile(`\[SQLSTATE ([0-9A-Z]{5})\]`)
)

// maxPairWindow bounds the clock difference between an "Error: N, Severity: S,
// State: T." header and the message line that follows it.
const maxPairWindow = 5 * time.Second

type rawRecord struct {
	entry     Entry
	startLine int64
	isHeader  bool
}

// Scanner reads one SQL Server error or agent log record at a time.
type Scanner struct {
	// Location applies to timestamps without offsets and defaults to UTC.
	// Repeated local times resolve to the first occurrence.
	Location *time.Location

	text        *textReader
	lines       *bufio.Scanner
	stream      string
	pendingLine string
	pendingAt   int64
	pendingRep  bool
	hasPending  bool
	queued      []rawRecord // records read ahead
	entry       Entry
	err         error
	line        int64
	startLine   int64
	skipped     int64
}

// NewScanner returns a Scanner for ErrorLog or AgentLog. Unknown streams are
// reported by Err after Scan returns false.
func NewScanner(r io.Reader, stream string) *Scanner {
	s := &Scanner{stream: stream}
	s.Reset(r)
	return s
}

// Reset discards buffered data and starts reading from r.
func (s *Scanner) Reset(r io.Reader) {
	s.text = newTextReader(r)
	s.lines = newLineScanner(s.text)
	s.pendingLine = ""
	s.pendingAt = 0
	s.pendingRep = false
	s.hasPending = false
	s.queued = nil
	s.entry = Entry{}
	s.err = nil
	s.line = 0
	s.startLine = 0
	s.skipped = 0
	switch s.stream {
	case ErrorLog, AgentLog:
	default:
		s.err = fmt.Errorf("unsupported SQL Server stream %q", s.stream)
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

// Skipped returns how many unrecognized lines before the first record were skipped.
func (s *Scanner) Skipped() int64 { return s.skipped }

// Scan advances to the next record and reports whether one was read.
func (s *Scanner) Scan() bool {
	if s.err != nil {
		return false
	}
	rec, ok := s.nextRaw()
	if !ok {
		return false
	}
	if s.stream == ErrorLog && rec.isHeader {
		next, hasNext := s.nextRaw()
		if hasNext {
			if canFoldHeader(rec, next) {
				if len(rec.entry.Raw)+1+len(next.entry.Raw) > maxRecord {
					s.err = fmt.Errorf("line %d: SQL Server log record starting at line %d exceeds %d MiB", next.startLine, rec.startLine, maxRecord>>20)
					return false
				}
				folded := rec.entry
				folded.Message = next.entry.Message
				folded.Raw = rec.entry.Raw + "\n" + next.entry.Raw
				folded.Repaired = rec.entry.Repaired || next.entry.Repaired
				s.entry = folded
				s.startLine = rec.startLine
				return true
			}
			s.queued = append([]rawRecord{next}, s.queued...)
		}
	}
	if s.stream == ErrorLog && isDeadlockList(rec.entry.Message) {
		return s.foldDeadlockGraph(rec)
	}
	s.entry = rec.entry
	s.startLine = rec.startLine
	return true
}

// Trace flag 1222 writes a deadlock graph as one log record per line, all from
// the deadlock monitor within moments of the "deadlock-list" record.
const maxGraphWindow = time.Second

func isDeadlockList(message string) bool {
	return strings.TrimSpace(message) == "deadlock-list"
}

// foldDeadlockGraph joins the records of a graph into its first one.
func (s *Scanner) foldDeadlockGraph(first rawRecord) bool {
	entry := first.entry
	var message, raw strings.Builder
	message.WriteString(strings.TrimRight(entry.Message, " \r\n"))
	raw.WriteString(entry.Raw)
	// Records that other processes wrote in the middle of the graph follow it.
	var aside []rawRecord
	var asideBytes int
	for {
		next, ok := s.nextRaw()
		if !ok {
			if s.err != nil {
				return false
			}
			break
		}
		diff := next.entry.Timestamp.Sub(first.entry.Timestamp)
		if diff >= 0 && diff <= maxGraphWindow && !isDeadlockList(next.entry.Message) {
			if next.entry.ProcessInfo != entry.ProcessInfo {
				if asideBytes += len(next.entry.Raw); asideBytes <= maxRecord {
					aside = append(aside, next)
					continue
				}
			} else if !next.isHeader && raw.Len()+1+len(next.entry.Raw) <= maxRecord {
				message.WriteByte('\n')
				message.WriteString(next.entry.Message)
				raw.WriteByte('\n')
				raw.WriteString(next.entry.Raw)
				entry.Repaired = entry.Repaired || next.entry.Repaired
				continue
			}
		}
		s.queued = append([]rawRecord{next}, s.queued...)
		break
	}
	s.queued = append(aside, s.queued...)
	entry.Message, entry.Raw = message.String(), raw.String()
	s.entry = entry
	s.startLine = first.startLine
	return true
}

func canFoldHeader(hdr, next rawRecord) bool {
	if !hdr.isHeader || next.isHeader {
		return false
	}
	if hdr.entry.ProcessInfo != next.entry.ProcessInfo {
		return false
	}
	diff := next.entry.Timestamp.Sub(hdr.entry.Timestamp)
	return diff >= 0 && diff <= maxPairWindow
}

func (s *Scanner) nextRaw() (rawRecord, bool) {
	if len(s.queued) > 0 {
		rec := s.queued[0]
		s.queued = s.queued[1:]
		return rec, true
	}
	var raw strings.Builder
	var head Entry
	var startLine int64
	begun := false
	repaired := false

	consumeHead := func(line string, at int64, rep bool) bool {
		e, ok := s.parseHead(line)
		if !ok {
			return false
		}
		head = e
		startLine = at
		begun = true
		repaired = rep
		raw.WriteString(line)
		return true
	}

	if s.hasPending {
		line, at, rep := s.pendingLine, s.pendingAt, s.pendingRep
		s.pendingLine, s.pendingAt, s.pendingRep, s.hasPending = "", 0, false, false
		_ = consumeHead(line, at, rep)
	}

	for s.lines.Scan() {
		s.line++
		rep := s.text.takeRepaired()
		line := s.lines.Text()
		if s.line == 1 {
			// download-db-log-file-portion mangles a UTF-16 byte order mark
			// into these two characters.
			line = strings.TrimPrefix(strings.TrimPrefix(line, "\xef\xbb\xbf"), "\u00ff\u00fe")
		}
		if _, isHead := s.parseHead(line); isHead {
			if begun {
				s.pendingLine, s.pendingAt, s.pendingRep, s.hasPending = line, s.line, rep, true
				break
			}
			_ = consumeHead(line, s.line, rep)
			continue
		}
		if !begun {
			if strings.TrimSpace(line) == "" {
				continue
			}
			s.skipped++
			continue
		}
		if raw.Len()+1+len(line) > maxRecord {
			s.err = fmt.Errorf("line %d: SQL Server log record starting at line %d exceeds %d MiB", s.line, startLine, maxRecord>>20)
			return rawRecord{}, false
		}
		repaired = repaired || rep
		raw.WriteByte('\n')
		raw.WriteString(line)
	}
	if err := s.lines.Err(); err != nil {
		s.err = lineError(err, s.line+1)
		return rawRecord{}, false
	}
	if !begun {
		return rawRecord{}, false
	}
	head.Raw = raw.String()
	head.Repaired = repaired
	_, tail, multi := strings.Cut(head.Raw, "\n")
	if multi {
		if head.Message == "" {
			head.Message = tail
		} else {
			head.Message += "\n" + tail
		}
	}
	isHeader := false
	// download-db-log-file-portion adds a blank line after every line, which
	// does not make an "Error:" header a multiline record.
	if s.stream == ErrorLog && multi && strings.TrimSpace(tail) == "" {
		if _, _, _, ok := parseErrorHeader(strings.TrimRight(strings.TrimSuffix(head.Message, tail), "\n")); ok {
			head.Message = strings.TrimRight(strings.TrimSuffix(head.Message, tail), "\n")
			head.Raw, multi = strings.TrimRight(head.Raw, "\r\n"), false
		}
	}
	if s.stream == ErrorLog && !multi {
		if num, sev, state, ok := parseErrorHeader(head.Message); ok {
			head.ErrorNumber = &num
			head.Severity = &sev
			head.State = &state
			isHeader = true
		}
	} else if s.stream == AgentLog {
		populateAgentCodes(&head)
	}
	return rawRecord{entry: head, startLine: startLine, isHeader: isHeader}, true
}

func (s *Scanner) parseHead(line string) (Entry, bool) {
	switch s.stream {
	case ErrorLog:
		m := errorStart.FindStringSubmatch(line)
		if m == nil {
			return Entry{}, false
		}
		ts, err := parseStamp(m[1], s.Location)
		if err != nil {
			return Entry{}, false
		}
		proc := m[2]
		e := Entry{
			Timestamp:   ts,
			Stream:      ErrorLog,
			ProcessInfo: proc,
			SPID:        parseSPID(proc),
			Message:     m[3],
		}
		return e, true
	case AgentLog:
		m := agentStart.FindStringSubmatch(line)
		if m == nil {
			return Entry{}, false
		}
		ts, err := parseStamp(m[1], s.Location)
		if err != nil {
			return Entry{}, false
		}
		var level string
		switch m[2] {
		case "!":
			level = SeverityError
		case "+":
			level = SeverityWarning
		case "?":
			level = SeverityInfo
		}
		e := Entry{
			Timestamp: ts,
			Stream:    AgentLog,
			Level:     level,
			MessageID: number32(m[3]),
			Message:   m[4],
		}
		return e, true
	}
	return Entry{}, false
}

func parseErrorHeader(msg string) (num, sev, state int32, ok bool) {
	m := errorHeader.FindStringSubmatch(msg)
	if m == nil {
		return 0, 0, 0, false
	}
	n1, n2, n3 := number32(m[1]), number32(m[2]), number32(m[3])
	if n1 == nil || n2 == nil || n3 == nil {
		return 0, 0, 0, false
	}
	return *n1, *n2, *n3, true
}

func parseSPID(proc string) *int32 {
	m := spidRE.FindStringSubmatch(proc)
	if m == nil {
		return nil
	}
	return number32(m[1])
}

func populateAgentCodes(e *Entry) {
	if m := agentSQLError.FindStringSubmatch(e.Message); m != nil {
		e.ErrorNumber = number32(m[1])
	}
	if m := agentSQLState.FindStringSubmatch(e.Message); m != nil {
		e.SQLState = m[1]
	}
}

func validYear(t time.Time) bool {
	return !t.IsZero() && t.Year() >= 1 && t.Year() <= 9999
}

func parseRFC3339(v string) (time.Time, error) {
	if n := len(v); n >= 6 && (v[n-6] == '+' || v[n-6] == '-') && (v[n-5:n-3] > "23" || v[n-2:] > "59") {
		return time.Time{}, fmt.Errorf("invalid timestamp offset")
	}
	t, err := time.Parse(time.RFC3339Nano, v)
	if err != nil {
		return time.Time{}, err
	}
	t = t.UTC()
	if !validYear(t) {
		return time.Time{}, fmt.Errorf("timestamp out of range")
	}
	return t, nil
}

func parseStamp(v string, loc *time.Location) (time.Time, error) {
	if strings.Contains(v, "T") {
		if strings.HasSuffix(v, "Z") || hasNumericOffset(v) {
			return parseRFC3339(v)
		}
		v = strings.Replace(v, "T", " ", 1)
	}
	if loc == nil {
		loc = time.UTC
	}
	// time.Parse accepts trailing ".999999999" even when omitted from layout.
	t, err := parseLocal("2006-01-02 15:04:05", v, loc)
	if err != nil {
		return time.Time{}, err
	}
	t = t.UTC()
	if !validYear(t) {
		return time.Time{}, fmt.Errorf("timestamp out of range")
	}
	return t, nil
}

func hasNumericOffset(v string) bool {
	if len(v) < 6 {
		return false
	}
	tail := v[len(v)-6:]
	return (tail[0] == '+' || tail[0] == '-') && tail[3] == ':'
}

func parseLocal(layout, value string, loc *time.Location) (time.Time, error) {
	wall, err := time.Parse(layout, value)
	if err != nil || loc == time.UTC {
		return wall, err
	}
	return resolveWallTime(wall, loc)
}

func resolveWallTime(wall time.Time, loc *time.Location) (time.Time, error) {
	y, m, d := wall.Date()
	hh, mm, ss := wall.Clock()
	ns := wall.Nanosecond()
	t := time.Date(y, m, d, hh, mm, ss, ns, loc)
	if !sameWall(t, wall) {
		return time.Time{}, fmt.Errorf("nonexistent local time %q in %s", wall.Format("2006-01-02 15:04:05"), loc)
	}
	// Prefer the first occurrence across a backward DST fold.
	_, offset := t.Zone()
	if earlier := t.Add(-2 * time.Hour); earlier.Before(t) {
		if _, prevOffset := earlier.Zone(); prevOffset != offset {
			candidate := t.Add(time.Duration(offset-prevOffset) * time.Second)
			if candidate.Before(t) && sameWall(candidate.In(loc), wall) {
				return candidate, nil
			}
		}
	}
	return t, nil
}

func sameWall(a, b time.Time) bool {
	ay, am, ad := a.Date()
	by, bm, bd := b.Date()
	ah, amin, as := a.Clock()
	bh, bmin, bs := b.Clock()
	return ay == by && am == bm && ad == bd && ah == bh && amin == bmin && as == bs
}

func number32(v string) *int32 {
	if v == "" {
		return nil
	}
	n, err := strconv.ParseInt(v, 10, 32)
	if err != nil {
		return nil
	}
	n32 := int32(n)
	return &n32
}
