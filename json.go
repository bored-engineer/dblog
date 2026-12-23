package mysqllog

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// JSONLog selects the MySQL log_sink_json format. Entries share the
// mysql-error stream with traditional text error logs.
const JSONLog = "mysql-json"

// NewJSONScanner reads one MySQL JSON error event per line.
func NewJSONScanner(r io.Reader) *Scanner { return NewScanner(r, JSONLog) }

// See https://dev.mysql.com/doc/refman/8.4/en/error-log-event-fields.html
type jsonEvent struct {
	Time       *string `json:"time"`
	TS         *int64  `json:"ts"`
	Thread     *uint64 `json:"thread"`
	Priority   *int32  `json:"prio"`
	Label      string  `json:"label"`
	Code       *uint64 `json:"err_code"`
	Symbol     string  `json:"err_symbol"`
	SQLState   string  `json:"SQL_state"`
	SourceFile string  `json:"source_file"`
	SourceLine *int32  `json:"source_line"`
	Function   string  `json:"function"`
	Subsystem  string  `json:"subsystem"`
	Message    *string `json:"msg"`
	User       string  `json:"user"`
	Host       string  `json:"host"`
}

var utf8BOM = []byte("\xef\xbb\xbf")

// invalid records a bad event: counted and skipped with SkipInvalid,
// otherwise fatal. It reports whether scanning should continue.
func (s *Scanner) invalid(err error) bool {
	if s.SkipInvalid {
		s.skipped++
		return true
	}
	s.err = err
	return false
}

func (s *Scanner) scanJSON() bool {
	for s.lines.Scan() {
		s.line++
		raw := s.lines.Bytes()
		if s.line == 1 {
			raw = bytes.TrimPrefix(raw, utf8BOM)
		}
		if len(bytes.TrimSpace(raw)) == 0 {
			continue
		}
		var event jsonEvent
		if err := json.Unmarshal(raw, &event); err != nil {
			// Decoder errors for malformed timestamps may include sensitive input.
			if s.invalid(fmt.Errorf("invalid MySQL JSON error event at line %d", s.line)) {
				continue
			}
			return false
		}
		if event.Message == nil && event.Code == nil && event.Symbol == "" {
			if s.invalid(fmt.Errorf("missing MySQL message or error identifier at line %d", s.line)) {
				continue
			}
			return false
		}
		var ts time.Time
		var err error
		if event.Time != nil {
			ts, err = parseRFC3339(*event.Time)
			ts = ts.UTC()
		}
		if err == nil && ts.IsZero() && event.TS != nil {
			// MySQL 8.0.30 and later also write ts, Unix milliseconds.
			ts = time.UnixMilli(*event.TS).UTC()
		}
		if err != nil || !validYear(ts) {
			if s.invalid(fmt.Errorf("invalid MySQL JSON error timestamp at line %d", s.line)) {
				continue
			}
			return false
		}
		e := Entry{
			Stream: ErrorLog, Timestamp: ts, Severity: event.Label, Component: event.Subsystem,
			Repaired: !utf8.Valid(raw) || hasUnpairedSurrogate(raw),
			Raw:      string(raw), Code: event.Symbol, ErrSymbol: event.Symbol, SQLState: event.SQLState,
			SourceFile: event.SourceFile, SourceLine: event.SourceLine, Function: event.Function, Priority: event.Priority,
		}
		if event.Message != nil {
			e.Message = *event.Message
		}
		if event.Thread != nil {
			e.ThreadID = strconv.FormatUint(*event.Thread, 10)
		}
		if event.Code != nil && (*event.Code != 0 || event.Symbol == "") {
			e.Code = fmt.Sprintf("MY-%06d", *event.Code)
		}
		// The text log writes "ERROR", but log_sink_json writes "Error".
		if strings.EqualFold(e.Severity, SeverityError) {
			e.Severity = SeverityError
		}
		if event.Priority != nil && e.Severity == "" {
			switch *event.Priority {
			case PrioritySystem:
				e.Severity = SeveritySystem
			case PriorityError:
				e.Severity = SeverityError
			case PriorityWarning:
				e.Severity = SeverityWarning
			case PriorityInfo:
				e.Severity = SeverityNote
			}
		}
		if event.User != "" || event.Host != "" {
			e.UserHost = event.User + "@" + event.Host
		}
		s.startLine = s.line
		s.entry = e
		return true
	}
	s.err = lineError(s.lines.Err(), s.line+1)
	return false
}
