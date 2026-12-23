package postgres

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

// JSONScanner reads PostgreSQL jsonlog records.
type JSONScanner struct {
	// Location resolves named zone abbreviations.
	Location *time.Location
	// SkipInvalid treats each nonblank physical line as one jsonlog record,
	// and skips and counts those that are malformed or too long.
	SkipInvalid                      bool
	input                            *bufio.Reader
	lineBuf                          []byte
	skipped, line, startLine, offset int64
	// Cloud exports can also wrap the object stream in an array.
	envelope jsonEnvelope
	// readErr is an error from the reader itself, other than io.EOF.
	readErr error
	// lineDone reports whether the last chunk read ended its line.
	lineDone bool
	entry    Entry
	err      error
}

var _ Scanner = (*JSONScanner)(nil)

// NewJSONScanner returns a [JSONScanner] reading from r.
func NewJSONScanner(r io.Reader) *JSONScanner {
	s := new(JSONScanner)
	s.Reset(r)
	return s
}

// Reset discards buffered data and starts reading from r.
func (s *JSONScanner) Reset(r io.Reader) {
	s.input = bufio.NewReaderSize(stripPreamble(r), 64*1024)
	if cap(s.lineBuf) > maxRetainedLine {
		s.lineBuf = nil
	} else {
		s.lineBuf = s.lineBuf[:0]
	}
	s.envelope = objectStream
	s.line = 1
	s.startLine = 0
	s.offset = 0
	s.skipped = 0
	s.entry = Entry{}
	s.err = nil
	s.readErr = nil
	s.lineDone = false
}

// skipLine reads past the rest of the current line.
func (s *JSONScanner) skipLine() error {
	if s.lineDone {
		return nil
	}
	s.line++
	return discardLine(s.input)
}

// Scan advances to the next record and reports whether one was read.
func (s *JSONScanner) Scan() bool {
	if s.err != nil {
		return false
	}
	if s.SkipInvalid {
		return s.scanLines()
	}
	startLine, startOffset, raw, err := s.readJSONObject()
	if err != nil {
		if cap(s.lineBuf) > maxRetainedLine {
			s.lineBuf = nil
		}
		if err == io.EOF {
			return false
		}
		s.err = err
		return false
	}
	var entry Entry
	unmarshalErr := entry.unmarshal(raw, s.Location)
	if cap(s.lineBuf) > maxRetainedLine {
		s.lineBuf = nil
	}
	if unmarshalErr != nil {
		s.err = fmt.Errorf("failed to decode JSON log entry at byte offset %d: %w", startOffset, unmarshalErr)
		return false
	}
	if entry.Timestamp.IsZero() {
		s.err = fmt.Errorf("JSON log entry at byte offset %d has no timestamp", startOffset)
		return false
	}
	s.startLine = startLine
	s.entry = entry
	return true
}

type jsonEnvelope uint8

const (
	objectStream jsonEnvelope = iota
	cloudStart
	arrayStart
	arraySeparator
	arrayRecovery
	arrayElement
	arrayEnd
)

func (s *JSONScanner) readJSONObject() (startLine, startOffset int64, raw []byte, err error) {
	var first byte
	for {
		b, err := s.input.ReadByte()
		if err != nil {
			if err == io.EOF && (s.envelope == arrayStart || s.envelope == arraySeparator || s.envelope == arrayRecovery || s.envelope == arrayElement) {
				s.envelope = arrayEnd
				err = fmt.Errorf("unterminated JSON array at byte offset %d: %w", s.offset, io.ErrUnexpectedEOF)
			} else if err != io.EOF {
				s.readErr = err
			}
			return 0, 0, nil, err
		}
		s.offset++
		s.lineDone = false
		switch b {
		case ' ', '\t', '\r':
			continue
		case '\n':
			s.line++
			continue
		}
		switch s.envelope {
		case cloudStart:
			if b == '[' {
				s.envelope = arrayStart
				continue
			}
			s.envelope = objectStream
		case arrayStart, arraySeparator, arrayRecovery, arrayElement:
			if b == ']' && s.envelope != arrayElement {
				s.envelope = arrayEnd
				continue
			}
			// When resuming after a broken line the separator may have
			// been discarded along with the malformed object.
			if s.envelope == arraySeparator || (s.envelope == arrayRecovery && b != '{') {
				if b != ',' {
					return 0, 0, nil, fmt.Errorf("expected ',' or ']' at byte offset %d", s.offset-1)
				}
				s.envelope = arrayElement
				continue
			}
			s.envelope = arraySeparator
		case arrayEnd:
			return 0, 0, nil, fmt.Errorf("unexpected data after JSON array at byte offset %d", s.offset-1)
		}
		first = b
		break
	}
	startLine = s.line
	startOffset = s.offset - 1
	if first != '{' {
		return 0, 0, nil, fmt.Errorf("failed to decode JSON log entry at byte offset %d: unexpected %q, want '{'", startOffset, first)
	}
	s.lineBuf = append(s.lineBuf[:0], first)
	containers := []byte{'{'}
	inString, escaped := false, false
	for len(containers) > 0 {
		b, err := s.input.ReadByte()
		if err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			} else {
				s.readErr = err
			}
			return 0, 0, nil, fmt.Errorf("failed to decode JSON log entry at byte offset %d: %w", startOffset, err)
		}
		s.offset++
		s.lineDone = b == '\n'
		if s.lineDone {
			s.line++
		}
		if len(s.lineBuf) >= maxRecord {
			return 0, 0, nil, fmt.Errorf("JSON log entry at byte offset %d exceeds maximum size", startOffset)
		}
		s.lineBuf = append(s.lineBuf, b)
		switch {
		case inString && b < 0x20:
			// A literal newline is invalid even after a backslash.
			return 0, 0, nil, fmt.Errorf("failed to decode JSON log entry at byte offset %d: control character in string", startOffset)
		case escaped:
			escaped = false
		case inString:
			if b == '\\' {
				escaped = true
			} else if b == '"' {
				inString = false
			}
		case b == '"':
			inString = true
		case b == '{' || b == '[':
			// A nested object must follow ':' inside an object, or '[' / ','
			// inside an array. Leave a new record for the next Scan after a torn line.
			if b == '{' && newJSONRecord(s.lineBuf[:len(s.lineBuf)-1], containers[len(containers)-1] == '[') {
				if err := s.input.UnreadByte(); err != nil {
					s.readErr = err
					return 0, 0, nil, err
				}
				s.offset--
				s.lineDone = true
				return 0, 0, nil, fmt.Errorf("unterminated JSON object at byte offset %d", startOffset)
			}
			containers = append(containers, b)
			if len(containers) > maxJSONDepth+1 {
				return 0, 0, nil, fmt.Errorf("failed to decode JSON log entry at byte offset %d: exceeded max nesting depth", startOffset)
			}
		case b == '}' || b == ']':
			want := byte('{')
			if b == ']' {
				want = '['
			}
			if containers[len(containers)-1] != want {
				return 0, 0, nil, fmt.Errorf("failed to decode JSON log entry at byte offset %d: unexpected %q", startOffset, b)
			}
			containers = containers[:len(containers)-1]
		}
	}
	return startLine, startOffset, s.lineBuf, nil
}

func newJSONRecord(before []byte, inArray bool) bool {
	tail := bytes.TrimRight(before, " \t\r\n")
	if len(tail) == 0 || bytes.IndexByte(before[len(tail):], '\n') < 0 {
		return false
	}
	last := tail[len(tail)-1]
	if inArray {
		return last != '[' && last != ','
	}
	return last != ':'
}

// Line returns the one-based first physical line of the current entry.
func (s *JSONScanner) Line() int64 { return s.startLine }

// Skipped returns how many malformed lines SkipInvalid has dropped.
func (s *JSONScanner) Skipped() int64 { return s.skipped }

func (s *JSONScanner) scanLines() bool {
	for {
		line, err := readLine(s.input, &s.lineBuf, true)
		if errors.Is(err, errLineTooLong) {
			s.line++
			s.skipped++
			continue
		}
		if err != nil {
			if err != io.EOF {
				s.err = err
			}
			return false
		}
		s.line++
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var entry Entry
		ok := entry.unmarshal(line, s.Location) == nil && !entry.Timestamp.IsZero()
		if cap(s.lineBuf) > maxRetainedLine {
			s.lineBuf = nil
		}
		if !ok {
			s.skipped++
			continue
		}
		s.entry = entry
		s.startLine = s.line - 1
		return true
	}
}

// Entry returns the entry read by the last successful Scan.
func (s *JSONScanner) Entry() Entry {
	return s.entry
}

// Err returns the first error that stopped scanning, or nil at end of input.
func (s *JSONScanner) Err() error {
	return s.err
}

// UnmarshalJSON reads a jsonlog object, preserving invalid UTF-8 bytes.
// Unknown keys are ignored and null fields stay empty.
func (e *Entry) UnmarshalJSON(data []byte) error { return e.unmarshal(data, nil) }
func (e *Entry) unmarshal(data []byte, loc *time.Location) error {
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
	if out.Timestamp, err = timestampIn(timestamp, loc); err != nil {
		return fmt.Errorf("timestamp: %w", err)
	}
	if out.SessionStart, err = timestampIn(sessionStart, loc); err != nil {
		return fmt.Errorf("session_start: %w", err)
	}
	// jsonlog omits state_code for successful completion, which csvlog
	// and %e write as "00000".
	if out.StateCode == "" {
		out.StateCode = "00000"
	}
	out.Repaired = p.repaired
	*e = out
	return nil
}

func (p *jsonParser) field(e *Entry, key string, timestamp, sessionStart *string) error {
	var str *string
	var i32 *int32
	var u16 *uint16
	var u32 *uint32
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
		i32 = &e.Pid
	case "remote_host":
		str = &e.RemoteHost
	case "remote_port":
		u16 = &e.RemotePort
	case "session_id":
		str = &e.SessionID
	case "line_num":
		i64 = &e.LineNum
	case "ps":
		str = &e.PS
	case "vxid":
		str = &e.VXID
	case "txid":
		u32 = &e.TXID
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
		i32 = &e.InternalPosition
	case "context":
		str = &e.Context
	case "statement":
		str = &e.Statement
	case "cursor_position":
		i32 = &e.CursorPosition
	case "func_name":
		str = &e.FuncName
	case "file_name":
		str = &e.FileName
	case "file_line_num":
		i32 = &e.FileLineNum
	case "application_name":
		str = &e.ApplicationName
	case "backend_type":
		str = &e.BackendType
	case "leader_pid":
		i32 = &e.LeaderPid
	case "query_id":
		i64 = &e.QueryID
	default:
		return p.skip(0)
	}
	if p.literal("null") {
		switch {
		case str != nil:
			*str = ""
		case i32 != nil:
			*i32 = 0
		case u16 != nil:
			*u16 = 0
		case u32 != nil:
			*u32 = 0
		case i64 != nil:
			*i64 = 0
		}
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
	switch {
	case i32 != nil:
		v, err := strconv.ParseInt(num, 10, 32)
		if err != nil || v < 0 {
			return fmt.Errorf("invalid integer %s", num)
		}
		*i32 = int32(v)
	case u16 != nil:
		v, err := strconv.ParseUint(num, 10, 16)
		if err != nil {
			return fmt.Errorf("invalid integer %s", num)
		}
		*u16 = uint16(v)
	case u32 != nil:
		v, err := strconv.ParseUint(num, 10, 32)
		if err != nil {
			return fmt.Errorf("invalid integer %s", num)
		}
		*u32 = uint32(v)
	default:
		v, err := strconv.ParseInt(num, 10, 64)
		if err != nil || (key == "line_num" && v < 0) {
			return fmt.Errorf("invalid integer %s", num)
		}
		*i64 = v
	}
	return nil
}

// jsonParser reads the flat objects jsonlog writes.
type jsonParser struct {
	repaired bool
	data     []byte
	i        int
}

func (p *jsonParser) errorf(format string, args ...any) error {
	return fmt.Errorf("offset %d: %s", p.i, fmt.Sprintf(format, args...))
}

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

func (p *jsonParser) literal(word string) bool {
	if !bytes.HasPrefix(p.data[p.i:], []byte(word)) {
		return false
	}
	p.i += len(word)
	return true
}

func (p *jsonParser) number() (string, error) {
	start := p.i
	if p.peek() == '-' {
		p.i++
	}
	if p.i >= len(p.data) {
		return "", p.errorf("want a number")
	}
	if p.data[p.i] == '0' {
		p.i++
	} else if p.data[p.i] >= '1' && p.data[p.i] <= '9' {
		for p.i < len(p.data) && p.data[p.i] >= '0' && p.data[p.i] <= '9' {
			p.i++
		}
	} else {
		return "", p.errorf("want a number")
	}
	if p.peek() == '.' {
		p.i++
		fracStart := p.i
		for p.i < len(p.data) && p.data[p.i] >= '0' && p.data[p.i] <= '9' {
			p.i++
		}
		if p.i == fracStart {
			return "", p.errorf("invalid number fraction")
		}
	}
	if c := p.peek(); c == 'e' || c == 'E' {
		p.i++
		if s := p.peek(); s == '+' || s == '-' {
			p.i++
		}
		expStart := p.i
		for p.i < len(p.data) && p.data[p.i] >= '0' && p.data[p.i] <= '9' {
			p.i++
		}
		if p.i == expStart {
			return "", p.errorf("invalid number exponent")
		}
	}
	return string(p.data[start:p.i]), nil
}

// Preserve unescaped bytes even when they are invalid UTF-8.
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
					p.repaired = true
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

func (p *jsonParser) hex4() (rune, bool) {
	if p.i+4 > len(p.data) {
		return 0, false
	}
	var r rune
	for j := range 4 {
		c := p.data[p.i+j]
		var d rune
		switch {
		case c >= '0' && c <= '9':
			d = rune(c - '0')
		case c >= 'a' && c <= 'f':
			d = rune(c-'a') + 10
		case c >= 'A' && c <= 'F':
			d = rune(c-'A') + 10
		default:
			return 0, false
		}
		r = r<<4 | d
	}
	p.i += 4
	return r, true
}

const maxJSONDepth = 10000

func (p *jsonParser) skip(depth int) error {
	if depth > maxJSONDepth {
		return p.errorf("exceeded max nesting depth")
	}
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
			if err := p.skip(depth + 1); err != nil {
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

// MarshalJSON writes jsonlog with UTC timestamps and omits empty fields.
// Like PostgreSQL, it preserves invalid UTF-8 bytes.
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
	num("txid", int64(e.TXID))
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

func formatTimestamp(t time.Time, layout string) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(layout) + " UTC"
}
