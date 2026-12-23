package postgres

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"
)

// CloudScanner reads PostgreSQL entries wrapped in the JSON objects of a log
// service, one after another or in an array:
//
//   - CloudNativePG container logs, with csvlog columns under "record"
//   - Google Cloud Logging exports, with a stderr entry in "textPayload"
//   - Azure Monitor exports, with a stderr entry in "properties.message"
//
// Objects that hold no PostgreSQL entry, such as those of an operator or an
// audit service, are skipped.
type CloudScanner struct {
	// Location resolves named zone abbreviations.
	Location *time.Location
	// SkipInvalid skips and counts malformed objects instead of stopping.
	SkipInvalid bool
	json        JSONScanner
	prefix      *compiledPrefix
	entry       Entry
	line        int64
	skipped     int64
	mismatched  int64
	err         error
}

var _ Scanner = (*CloudScanner)(nil)

// NewCloudScanner returns a [CloudScanner] that detects the same
// log_line_prefix settings as [NewTextScanner] in stderr entries.
func NewCloudScanner(r io.Reader) *CloudScanner {
	s := new(CloudScanner)
	s.Reset(r)
	return s
}

// NewCloudScannerWithPrefix returns a [CloudScanner] for stderr entries
// written with a custom log_line_prefix.
func NewCloudScannerWithPrefix(r io.Reader, prefix string) (*CloudScanner, error) {
	cp, err := compilePrefix(prefix)
	if err != nil {
		return nil, err
	}
	s := &CloudScanner{prefix: cp}
	s.Reset(r)
	return s, nil
}

// Reset discards buffered data and starts reading from r.
func (s *CloudScanner) Reset(r io.Reader) {
	s.json.Reset(r)
	s.json.envelope = cloudStart
	s.entry = Entry{}
	s.line, s.skipped, s.mismatched = 0, 0, 0
	s.err = nil
}

// Scan advances to the next entry and reports whether one was read.
func (s *CloudScanner) Scan() bool {
	for s.err == nil {
		line, offset, raw, err := s.json.readJSONObject()
		if err == io.EOF {
			return false
		}
		if err != nil {
			if !s.SkipInvalid || s.json.readErr != nil {
				s.err = err
				return false
			}
			// Resume at the next line.
			s.skipped++
			if s.json.envelope == arraySeparator {
				s.json.envelope = arrayRecovery
			}
			if !errors.Is(err, io.ErrUnexpectedEOF) {
				if s.err = s.json.skipLine(); s.err != nil {
					return false
				}
			}
			continue
		}
		entry, ok, err := s.decode(raw)
		if cap(s.json.lineBuf) > maxRetainedLine {
			s.json.lineBuf = nil
		}
		if err != nil && !s.SkipInvalid {
			s.err = fmt.Errorf("failed to decode JSON object at byte offset %d: %w", offset, err)
			return false
		}
		if err != nil || !ok {
			s.skipped++
			continue
		}
		entry.Repaired = hasUnpairedSurrogate(raw)
		s.entry, s.line = entry, line
		return true
	}
	return false
}

// Entry returns the entry read by the last successful Scan.
func (s *CloudScanner) Entry() Entry { return s.entry }

// Err returns the first error that stopped scanning, or nil at end of input.
func (s *CloudScanner) Err() error { return s.err }

// Line returns the one-based first physical line of the current object.
func (s *CloudScanner) Line() int64 { return s.line }

// Skipped counts objects without a PostgreSQL entry, and any malformed ones
// SkipInvalid has dropped.
func (s *CloudScanner) Skipped() int64 { return s.skipped }

// Mismatched is like [TextScanner.Mismatched].
func (s *CloudScanner) Mismatched() int64 { return s.mismatched }

// cloudColumns are CloudNativePG's names for the csvlog columns.
var cloudColumns = [csvNumColumns]string{
	"log_time", "user_name", "database_name", "process_id", "connection_from",
	"session_id", "session_line_num", "command_tag", "session_start_time",
	"virtual_transaction_id", "transaction_id", "error_severity",
	"sql_state_code", "message", "detail", "hint", "internal_query",
	"internal_query_pos", "context", "query", "query_pos", "location",
	"application_name", "backend_type", "leader_pid", "query_id",
}

// auditColumns are CloudNativePG's names for the pgAudit fields.
var auditColumns = [...]string{
	"audit_type", "statement_id", "substatement_id", "class", "command",
	"object_type", "object_name", "statement", "parameter",
}

func (s *CloudScanner) decode(raw []byte) (Entry, bool, error) {
	// encoding/json would replace invalid bytes without saying so.
	if !utf8.Valid(raw) {
		return Entry{}, false, errors.New("invalid UTF-8")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return Entry{}, false, err
	}
	var record map[string]json.RawMessage
	if json.Unmarshal(fields["record"], &record) == nil && record["log_time"] != nil {
		return s.decodeRecord(record)
	}
	text, ok := cloudString(fields["textPayload"])
	var properties map[string]json.RawMessage
	if !ok && json.Unmarshal(fields["properties"], &properties) == nil {
		text, ok = cloudString(properties["message"])
	}
	if !ok {
		return Entry{}, false, nil
	}
	e, err := parseTextPayload(text, s.prefix, s.Location)
	if err != nil {
		return Entry{}, false, err
	}
	if e == nil {
		first, _, _ := strings.Cut(text, "\n")
		if trimmed, ok := trimCurlPrefix(first); ok {
			first = trimmed
		}
		if looksLikeRecord(first) {
			s.mismatched++
		}
		return Entry{}, false, nil
	}
	if code, ok := cloudString(properties["sqlerrcode"]); ok && e.StateCode == "" && isSQLState(code) {
		e.StateCode = code
	}
	if detail, ok := cloudString(properties["detail"]); ok && e.Detail == "" {
		e.Detail = detail
	}
	if hint, ok := cloudString(properties["hint"]); ok && e.Hint == "" {
		e.Hint = hint
	}
	if e.Statement == "" {
		if q, ok := cloudString(properties["query"]); ok && q != "" {
			e.Statement = q
		} else if st, ok := cloudString(properties["statement"]); ok && st != "" {
			e.Statement = st
		}
	}
	return *e, true, nil
}

func (s *CloudScanner) decodeRecord(record map[string]json.RawMessage) (Entry, bool, error) {
	columns := make([]string, csvNumColumns)
	for i, name := range cloudColumns {
		v, err := recordValue(record, name)
		if err != nil {
			return Entry{}, false, err
		}
		columns[i] = v
	}
	// CloudNativePG moves pgAudit messages into an object of their own.
	var audit map[string]json.RawMessage
	if raw := record["audit"]; raw != nil && string(raw) != "null" {
		if err := json.Unmarshal(raw, &audit); err != nil {
			return Entry{}, false, fmt.Errorf("record.audit: %w", err)
		}
		if columns[csvMessage] != "" {
			return Entry{}, false, errors.New("record has both message and audit")
		}
		for _, name := range []string{"audit_type", "statement_id", "substatement_id", "class", "command"} {
			if v, ok := cloudString(audit[name]); !ok || v == "" {
				return Entry{}, false, fmt.Errorf("record.audit: missing or invalid %s", name)
			}
		}
		var message strings.Builder
		message.WriteString("AUDIT: ")
		names := auditColumns[:]
		if audit["rows"] != nil && string(audit["rows"]) != "null" {
			names = append(names[:len(names):len(names)], "rows")
		}
		for i, name := range names {
			v, err := recordValue(audit, name)
			if err != nil {
				return Entry{}, false, fmt.Errorf("record.audit: %w", err)
			}
			if strings.ContainsAny(v, ",\"\r\n") {
				v = `"` + strings.ReplaceAll(v, `"`, `""`) + `"`
			}
			if i > 0 {
				message.WriteByte(',')
			}
			message.WriteString(v)
		}
		columns[csvMessage] = message.String()
	} else if raw, ok := record["message"]; ok {
		if _, ok := cloudString(raw); !ok {
			return Entry{}, false, errors.New("record has neither message nor audit")
		}
	} else if columns[csvProcessID] == "" || columns[csvErrorSeverity] == "" {
		// CloudNativePG omits empty fields, so an empty message is absent.
		return Entry{}, false, errors.New("record has neither message nor audit")
	}
	e, err := parseCSVRecord(columns, s.Location)
	if err != nil {
		return Entry{}, false, err
	}
	return *e, true, nil
}

// Optional fields can be absent or null. A structured value cannot be
// represented in the corresponding csvlog column.
func recordValue(fields map[string]json.RawMessage, name string) (string, error) {
	raw := fields[name]
	if len(raw) == 0 || string(raw) == "null" {
		return "", nil
	}
	if v, ok := cloudString(raw); ok {
		return v, nil
	}
	return "", fmt.Errorf("%s: expected string or number", name)
}

// cloudString returns a JSON string, or the text of a number.
func cloudString(raw json.RawMessage) (string, bool) {
	if len(raw) == 0 || string(raw) == "null" {
		return "", false
	}
	if raw[0] != '"' {
		return string(raw), raw[0] == '-' || raw[0] >= '0' && raw[0] <= '9'
	}
	var s string
	err := json.Unmarshal(raw, &s)
	return s, err == nil
}

// parsePrefixed parses a line with a custom prefix, or a detected one if nil.
func parsePrefixed(line string, prefix *compiledPrefix, loc *time.Location) (*Entry, error) {
	if prefix != nil {
		return prefix.parseLine(line, loc)
	}
	return parseTextLine(line, loc)
}

// parseTextPayload parses one stderr entry held in a single string. Services
// differ in whether they keep the tab that starts a continuation line. It
// returns nil if the text does not start with a known prefix.
func parseTextPayload(text string, prefix *compiledPrefix, loc *time.Location) (*Entry, error) {
	if trimmed, ok := strings.CutSuffix(text, "\n"); ok {
		text = strings.TrimSuffix(trimmed, "\r")
	}
	first, rest, hasNL := strings.Cut(text, "\n")
	if hasNL {
		first = strings.TrimSuffix(first, "\r")
	}
	e, err := parseTextOrInterleaved(first, prefix, loc)
	if e == nil || err != nil {
		return nil, err
	}
	s := TextScanner{pending: e, field: &e.Message}
	for hasNL {
		var line string
		line, rest, hasNL = strings.Cut(rest, "\n")
		if hasNL {
			line = strings.TrimSuffix(line, "\r")
		}
		aux, err := parsePrefixed(line, prefix, loc)
		if err == nil && aux != nil {
			if ok, err := s.fold(aux, len(line)); err != nil {
				return nil, err
			} else if ok {
				continue
			}
		}
		if s.field == nil {
			return nil, errors.New("unexpected text after a LOCATION line")
		}
		s.appendLine(strings.TrimPrefix(line, "\t"))
	}
	s.flush()
	finishTextEntry(e)
	return e, nil
}
