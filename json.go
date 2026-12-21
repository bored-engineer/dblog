package pglog

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

// JSONScanner is a [Scanner] that reads PostgreSQL logs in the "jsonlog"
// log_destination format.
//
// See: https://www.postgresql.org/docs/18/runtime-config-logging.html#RUNTIME-CONFIG-LOGGING-JSONLOG
type JSONScanner struct {
	dec   *json.Decoder
	entry Entry
	err   error
}

var _ Scanner = (*JSONScanner)(nil)

// NewJSONScanner returns a [JSONScanner] reading from r.
func NewJSONScanner(r io.Reader) *JSONScanner {
	s := new(JSONScanner)
	s.Reset(r)
	return s
}

// Reset implements [Scanner].
func (s *JSONScanner) Reset(r io.Reader) {
	s.dec = json.NewDecoder(r)
	s.entry = Entry{}
	s.err = nil
}

// Scan implements [Scanner].
func (s *JSONScanner) Scan() bool {
	if s.err != nil {
		return false
	}
	offset := s.dec.InputOffset()
	// The decoder frames and checks each object; Entry.UnmarshalJSON
	// decodes it, keeping bytes that are not valid UTF-8.
	var entry Entry
	if err := s.dec.Decode(&entry); err == io.EOF {
		return false
	} else if err != nil {
		s.err = fmt.Errorf("failed to decode JSON log entry at byte offset %d: %w", offset, err)
		return false
	}
	if entry.Timestamp.IsZero() {
		s.err = fmt.Errorf("JSON log entry at byte offset %d has no timestamp", offset)
		return false
	}
	s.entry = entry
	return true
}

// Entry implements [Scanner].
func (s *JSONScanner) Entry() Entry {
	return s.entry
}

// Error implements [Scanner].
func (s *JSONScanner) Error() error {
	return s.err
}

// UnmarshalJSON implements [json.Unmarshaler], reading one jsonlog object.
// Unlike encoding/json it keeps string bytes that are not valid UTF-8,
// which jsonlog writes unchanged from a database whose encoding is not
// UTF-8, rather than replacing them with U+FFFD. Unknown keys are ignored
// and null values leave a field empty.
func (e *Entry) UnmarshalJSON(data []byte) error {
	var out Entry
	var timestamp, sessionStart string
	p := jsonParser{data: data}
	p.space()
	if err := p.expect('{'); err != nil {
		return err
	}
	p.space()
	if p.peek() == '}' {
		p.i++
	} else {
		for {
			p.space()
			key, err := p.string()
			if err != nil {
				return err
			}
			p.space()
			if err := p.expect(':'); err != nil {
				return err
			}
			p.space()
			if err := p.field(&out, key, &timestamp, &sessionStart); err != nil {
				return fmt.Errorf("%s: %w", key, err)
			}
			p.space()
			if p.peek() == ',' {
				p.i++
				continue
			}
			if err := p.expect('}'); err != nil {
				return err
			}
			break
		}
	}
	p.space()
	if p.i != len(p.data) {
		return p.errorf("unexpected data after object")
	}

	var err error
	if out.Timestamp, err = parseTimestamp(timestamp); err != nil {
		return fmt.Errorf("timestamp: %w", err)
	}
	if out.SessionStart, err = parseTimestamp(sessionStart); err != nil {
		return fmt.Errorf("session_start: %w", err)
	}
	// jsonlog omits state_code for successful completion, which csvlog
	// and %e write as "00000".
	if out.StateCode == "" {
		out.StateCode = "00000"
	}
	*e = out
	return nil
}

// field decodes the value of key into its field of e.
func (p *jsonParser) field(e *Entry, key string, timestamp, sessionStart *string) error {
	var str *string
	var i *int
	var i64 *int64
	switch key {
	case "timestamp":
		str = timestamp
	case "session_start":
		str = sessionStart
	case "user":
		str = &e.User
	case "dbname":
		str = &e.Dbname
	case "pid":
		i = &e.Pid
	case "remote_host":
		str = &e.RemoteHost
	case "remote_port":
		i = &e.RemotePort
	case "session_id":
		str = &e.SessionID
	case "line_num":
		i64 = &e.LineNum
	case "ps":
		str = &e.PS
	case "vxid":
		str = &e.VXID
	case "txid":
		i64 = &e.TXID
	case "error_severity":
		str = &e.ErrorSeverity
	case "state_code":
		str = &e.StateCode
	case "message":
		str = &e.Message
	case "detail":
		str = &e.Detail
	case "hint":
		str = &e.Hint
	case "internal_query":
		str = &e.InternalQuery
	case "internal_position":
		i = &e.InternalPosition
	case "context":
		str = &e.Context
	case "statement":
		str = &e.Statement
	case "cursor_position":
		i = &e.CursorPosition
	case "func_name":
		str = &e.FuncName
	case "file_name":
		str = &e.FileName
	case "file_line_num":
		i = &e.FileLineNum
	case "application_name":
		str = &e.ApplicationName
	case "backend_type":
		str = &e.BackendType
	case "leader_pid":
		i = &e.LeaderPid
	case "query_id":
		i64 = &e.QueryID
	default:
		return p.skip()
	}
	if p.literal("null") {
		return nil
	}
	if str != nil {
		v, err := p.string()
		if err != nil {
			return err
		}
		*str = v
		return nil
	}
	num, err := p.number()
	if err != nil {
		return err
	}
	if i != nil {
		v, err := strconv.ParseInt(num, 10, strconv.IntSize)
		if err != nil {
			return fmt.Errorf("invalid integer %s", num)
		}
		*i = int(v)
		return nil
	}
	v, err := strconv.ParseInt(num, 10, 64)
	if err != nil {
		return fmt.Errorf("invalid integer %s", num)
	}
	*i64 = v
	return nil
}

// jsonParser reads the flat objects jsonlog writes.
type jsonParser struct {
	data []byte
	i    int
}

func (p *jsonParser) errorf(format string, args ...any) error {
	return fmt.Errorf("offset %d: %s", p.i, fmt.Sprintf(format, args...))
}

// peek returns the next byte, or 0 at the end of the input.
func (p *jsonParser) peek() byte {
	if p.i < len(p.data) {
		return p.data[p.i]
	}
	return 0
}

func (p *jsonParser) space() {
	for p.i < len(p.data) {
		switch p.data[p.i] {
		case ' ', '\t', '\n', '\r':
			p.i++
		default:
			return
		}
	}
}

func (p *jsonParser) expect(c byte) error {
	if p.peek() != c {
		if p.i >= len(p.data) {
			return p.errorf("unexpected end of input, want %q", c)
		}
		return p.errorf("unexpected %q, want %q", p.data[p.i], c)
	}
	p.i++
	return nil
}

// literal consumes word if it comes next.
func (p *jsonParser) literal(word string) bool {
	if !bytes.HasPrefix(p.data[p.i:], []byte(word)) {
		return false
	}
	p.i += len(word)
	return true
}

// number returns the text of the number that comes next.
func (p *jsonParser) number() (string, error) {
	start := p.i
	for p.i < len(p.data) {
		c := p.data[p.i]
		if (c >= '0' && c <= '9') || c == '-' || c == '+' || c == '.' || c == 'e' || c == 'E' {
			p.i++
			continue
		}
		break
	}
	if p.i == start {
		return "", p.errorf("want a number")
	}
	return string(p.data[start:p.i]), nil
}

// string decodes the string that comes next. Bytes other than escapes are
// copied unchanged, whether or not they are valid UTF-8.
func (p *jsonParser) string() (string, error) {
	if err := p.expect('"'); err != nil {
		return "", err
	}
	start := p.i
	// Fast path: no escapes.
	for p.i < len(p.data) {
		c := p.data[p.i]
		if c == '"' {
			p.i++
			return string(p.data[start : p.i-1]), nil
		}
		if c == '\\' || c < 0x20 {
			break
		}
		p.i++
	}
	buf := append([]byte(nil), p.data[start:p.i]...)
	for p.i < len(p.data) {
		c := p.data[p.i]
		switch {
		case c == '"':
			p.i++
			return string(buf), nil
		case c < 0x20:
			return "", p.errorf("control character in string")
		case c != '\\':
			buf = append(buf, c)
			p.i++
			continue
		}
		p.i++
		if p.i >= len(p.data) {
			break
		}
		esc := p.data[p.i]
		p.i++
		switch esc {
		case '"', '\\', '/':
			buf = append(buf, esc)
		case 'b':
			buf = append(buf, '\b')
		case 'f':
			buf = append(buf, '\f')
		case 'n':
			buf = append(buf, '\n')
		case 'r':
			buf = append(buf, '\r')
		case 't':
			buf = append(buf, '\t')
		case 'u':
			r, ok := p.hex4()
			if !ok {
				return "", p.errorf("invalid \\u escape")
			}
			if utf16.IsSurrogate(r) {
				// Combine a surrogate pair; a lone surrogate becomes
				// U+FFFD, as with encoding/json.
				d, save := utf8.RuneError, p.i
				if p.literal(`\u`) {
					if r2, ok := p.hex4(); ok {
						d = utf16.DecodeRune(r, r2)
					}
				}
				if d == utf8.RuneError {
					p.i = save
				}
				r = d
			}
			buf = utf8.AppendRune(buf, r)
		default:
			return "", p.errorf("invalid escape \\%c", esc)
		}
	}
	return "", p.errorf("unterminated string")
}

// hex4 reads the four hex digits of a \u escape.
func (p *jsonParser) hex4() (rune, bool) {
	if p.i+4 > len(p.data) {
		return 0, false
	}
	v, err := strconv.ParseUint(string(p.data[p.i:p.i+4]), 16, 16)
	if err != nil {
		return 0, false
	}
	p.i += 4
	return rune(v), true
}

// skip passes over a value of a key this package does not know.
func (p *jsonParser) skip() error {
	switch c := p.peek(); {
	case c == '"':
		_, err := p.string()
		return err
	case c == '{' || c == '[':
		close := byte('}')
		if c == '[' {
			close = ']'
		}
		p.i++
		p.space()
		if p.peek() == close {
			p.i++
			return nil
		}
		for {
			p.space()
			if c == '{' {
				if _, err := p.string(); err != nil {
					return err
				}
				p.space()
				if err := p.expect(':'); err != nil {
					return err
				}
				p.space()
			}
			if err := p.skip(); err != nil {
				return err
			}
			p.space()
			if p.peek() == ',' {
				p.i++
				continue
			}
			return p.expect(close)
		}
	case p.literal("true"), p.literal("false"), p.literal("null"):
		return nil
	default:
		_, err := p.number()
		return err
	}
}

// MarshalJSON implements [json.Marshaler], writing e in the jsonlog format
// that [Entry.UnmarshalJSON] reads, with its keys in jsonlog's order.
// Empty fields are omitted, timestamps are written in UTC, and string
// bytes are escaped as jsonlog escapes them, so bytes that are not valid
// UTF-8 are written unchanged.
func (e Entry) MarshalJSON() ([]byte, error) {
	b := make([]byte, 0, 512)
	b = append(b, '{')
	str := func(key, v string) {
		if v == "" {
			return
		}
		if len(b) > 1 {
			b = append(b, ',')
		}
		b = appendJSONString(b, key)
		b = append(b, ':')
		b = appendJSONString(b, v)
	}
	num := func(key string, v int64) {
		if v == 0 {
			return
		}
		if len(b) > 1 {
			b = append(b, ',')
		}
		b = appendJSONString(b, key)
		b = append(b, ':')
		b = strconv.AppendInt(b, v, 10)
	}
	str("timestamp", formatTimestamp(e.Timestamp, "2006-01-02 15:04:05.000"))
	str("user", e.User)
	str("dbname", e.Dbname)
	num("pid", int64(e.Pid))
	str("remote_host", e.RemoteHost)
	num("remote_port", int64(e.RemotePort))
	str("session_id", e.SessionID)
	num("line_num", e.LineNum)
	str("ps", e.PS)
	str("session_start", formatTimestamp(e.SessionStart, "2006-01-02 15:04:05"))
	str("vxid", e.VXID)
	num("txid", e.TXID)
	str("error_severity", e.ErrorSeverity)
	str("state_code", jsonStateCode(e.StateCode))
	str("message", e.Message)
	str("detail", e.Detail)
	str("hint", e.Hint)
	str("internal_query", e.InternalQuery)
	num("internal_position", int64(e.InternalPosition))
	str("context", e.Context)
	str("statement", e.Statement)
	num("cursor_position", int64(e.CursorPosition))
	str("func_name", e.FuncName)
	str("file_name", e.FileName)
	num("file_line_num", int64(e.FileLineNum))
	str("application_name", e.ApplicationName)
	str("backend_type", e.BackendType)
	num("leader_pid", int64(e.LeaderPid))
	num("query_id", e.QueryID)
	return append(b, '}'), nil
}

// appendJSONString appends s as a JSON string, escaping it as PostgreSQL's
// escape_json does: quotes, backslashes and control characters are
// escaped, and every other byte is copied.
func appendJSONString(b []byte, s string) []byte {
	const hex = "0123456789abcdef"
	b = append(b, '"')
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '"', '\\':
			b = append(b, '\\', c)
		case '\b':
			b = append(b, '\\', 'b')
		case '\f':
			b = append(b, '\\', 'f')
		case '\n':
			b = append(b, '\\', 'n')
		case '\r':
			b = append(b, '\\', 'r')
		case '\t':
			b = append(b, '\\', 't')
		default:
			if c < 0x20 {
				b = append(b, '\\', 'u', '0', '0', hex[c>>4], hex[c&0xf])
			} else {
				b = append(b, c)
			}
		}
	}
	return append(b, '"')
}

// jsonStateCode omits the successful-completion SQLSTATE, as PostgreSQL
// does.
func jsonStateCode(code string) string {
	if code == "00000" {
		return ""
	}
	return code
}

// formatTimestamp formats t in UTC as PostgreSQL does, or returns "" for the
// zero time.
func formatTimestamp(t time.Time, layout string) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(layout) + " UTC"
}
