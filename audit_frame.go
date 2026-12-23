package mysqllog

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// JSON and XML audit logs are split into records before decoding, so that a
// damaged record can be skipped, and so that files still open in the server
// (without a closing "]" or "</AUDIT>") are accepted.

var (
	errAuditRecord = errors.New("invalid audit record")
	errAuditSize   = errors.New("audit record too large")
)

const maxRetainedAuditBuf = 1 << 20

// scanFramed parses the records found by next. On errAuditRecord, next has
// already advanced to where the following record can start.
func (s *AuditScanner) scanFramed(kind string, next func() (int64, error), parse func([]byte, *time.Location) (AuditEntry, bool)) bool {
	for {
		if cap(s.buf) > maxRetainedAuditBuf {
			s.buf = nil
		} else {
			s.buf = s.buf[:0]
		}
		line, err := next()
		switch {
		case err == nil:
			if e, ok := parse(s.buf, s.Location); ok {
				e.Repaired = e.Repaired || !utf8.Valid(s.buf)
				if s.KeepRaw {
					e.Raw = string(s.buf)
				}
				if cap(s.buf) > maxRetainedAuditBuf {
					s.buf = nil
				}
				s.line, s.entry = line, e
				return true
			}
		case err == io.EOF:
			return false
		case err == errAuditSize:
			s.err = fmt.Errorf("line %d: MySQL audit record exceeds %d MiB", line, maxRecord>>20)
			return false
		case err != errAuditRecord:
			s.err = lineError(err, s.pos)
			return false
		}
		if !s.SkipInvalid {
			// Records may contain credentials.
			s.err = fmt.Errorf("invalid MySQL %s audit record at line %d", kind, line)
			return false
		}
		s.skipped++
	}
}

// readByte returns the held byte first. bufio cannot unread after a Peek, and
// only "{" and "<" are ever held, so the line count is unaffected.
func (s *AuditScanner) readByte() (byte, error) {
	if b := s.held; b != 0 {
		s.held = 0
		return b, nil
	}
	b, err := s.br.ReadByte()
	if err == nil && b == '\n' {
		s.pos++
	}
	return b, err
}

// readRecordByte appends the next byte of an unfinished record to buf.
func (s *AuditScanner) readRecordByte() (byte, error) {
	b, err := s.readByte()
	if err == io.EOF {
		return 0, errAuditRecord
	}
	if err != nil {
		return 0, err
	}
	if len(s.buf) >= maxRecord {
		return 0, errAuditSize
	}
	s.buf = append(s.buf, b)
	return b, nil
}

func isSpace(b byte) bool { return b == ' ' || b == '\t' || b == '\r' || b == '\n' }

// nextJSON reads one object from an array, a sequence of arrays or JSON lines.
func (s *AuditScanner) nextJSON() (int64, error) {
	for {
		b, err := s.readByte()
		if err != nil {
			return s.pos, err
		}
		if isSpace(b) || b == '[' || b == ']' || b == ',' {
			continue
		}
		line := s.pos
		if b != '{' {
			return line, s.skipJSON(false)
		}
		s.buf = append(s.buf, b)
		return line, s.readJSONObject()
	}
}

func (s *AuditScanner) readJSONObject() error {
	inString, escaped := false, false
	containers := []byte{'{'}
	for len(containers) > 0 {
		b, err := s.readRecordByte()
		if err != nil {
			return err
		}
		switch {
		case inString && b == '\n':
			// Newlines are always escaped, so this record was cut short.
			return s.skipJSON(true)
		case escaped:
			escaped = false
		case inString:
			escaped = b == '\\'
			inString = b != '"'
		case b == '"':
			inString = true
		case b == '[':
			containers = append(containers, '[')
		case b == '{':
			if !validObjectPredecessor(s.buf[:len(s.buf)-1], containers[len(containers)-1] == '[') {
				s.held = b
				return errAuditRecord
			}
			containers = append(containers, '{')
		case b == '}' || b == ']':
			want := byte('{')
			if b == ']' {
				want = '['
			}
			if containers[len(containers)-1] != want {
				return s.skipJSON(false)
			}
			containers = containers[:len(containers)-1]
		}
	}
	return nil
}

// validObjectPredecessor reports whether '{' can legally follow the last
// non-whitespace byte in buf: ':' inside an object, or '[' / ',' inside an array.
func validObjectPredecessor(buf []byte, inArray bool) bool {
	for i := len(buf) - 1; i >= 0; i-- {
		if !isSpace(buf[i]) {
			if inArray {
				return buf[i] == '[' || buf[i] == ','
			}
			return buf[i] == ':'
		}
	}
	return false
}

// atJSONRecord reports whether the "{" just read starts a top-level record.
// Used during error recovery to find a record following inline garbage.
func (s *AuditScanner) atJSONRecord() bool {
	head, _ := s.br.Peek(64)
	head = bytes.TrimLeft(head, " \t\r\n")
	return bytes.HasPrefix(head, []byte(`"timestamp"`)) || bytes.HasPrefix(head, []byte(`"audit_record"`))
}

// skipJSON discards input up to the next "{" that can start a record.
// lineStart reports whether the input is at the start of a line.
func (s *AuditScanner) skipJSON(lineStart bool) error {
	for {
		b, err := s.readByte()
		if err == io.EOF {
			return errAuditRecord
		}
		if err != nil {
			return err
		}
		switch {
		case b == '\n':
			lineStart = true
		case b == '{' && (lineStart || s.atJSONRecord()):
			s.held = b
			return errAuditRecord
		case !isSpace(b) && b != '[' && b != ']' && b != ',':
			lineStart = false
		}
	}
}

// nextXML reads one AUDIT_RECORD element.
func (s *AuditScanner) nextXML() (int64, error) {
	for {
		b, err := s.readByte()
		if err != nil {
			return s.pos, err
		}
		if isSpace(b) {
			continue
		}
		line := s.pos
		if b == '<' {
			switch {
			case s.atXMLTag("AUDIT_RECORD"):
				s.buf = append(s.buf, b)
				return line, s.readXMLRecord()
			case s.peekFold("!--"):
				err = s.discardThrough("-->")
			case s.atXMLTag("AUDIT"), s.atXMLTag("/AUDIT"), s.peekFold("?"), s.peekFold("!"):
				err = s.discardThrough(">")
			default:
				err = s.skipXML()
			}
		} else {
			err = s.skipXML()
		}
		if err != nil {
			return line, err
		}
	}
}

func (s *AuditScanner) readXMLRecord() error {
	var quote byte
	var literalEnd string
	startTag := true
	for {
		b, err := s.readRecordByte()
		if err != nil {
			return err
		}
		switch {
		case literalEnd != "":
			if b == '>' && bytes.HasSuffix(s.buf, []byte(literalEnd)) {
				literalEnd = ""
			}
		case b == '<' && s.peekFold("![CDATA["):
			literalEnd = "]]>"
		case b == '<' && s.peekFold("!--"):
			literalEnd = "-->"
		case b == '<' && s.peekFold("?"):
			literalEnd = "?>"
		case b == '<' && s.atXMLTag("AUDIT_RECORD"):
			// The previous record was cut short, such as by a crash.
			s.held = b
			return errAuditRecord
		case !startTag:
			if b == '>' {
				// XML permits whitespace before the closing angle bracket.
				const end = "</AUDIT_RECORD"
				tag := bytes.TrimRight(s.buf[:len(s.buf)-1], " \t\r\n")
				if n := len(tag) - len(end); n >= 0 && bytes.EqualFold(tag[n:], []byte(end)) {
					return nil
				}
			}
		case quote != 0:
			if b == quote {
				quote = 0
			}
		case b == '"' || b == '\'':
			quote = b
		case b == '>':
			if s.buf[len(s.buf)-2] == '/' {
				return nil
			}
			startTag = false
		}
	}
}

func (s *AuditScanner) peekFold(prefix string) bool {
	head, _ := s.br.Peek(len(prefix))
	return strings.EqualFold(string(head), prefix)
}

// atXMLTag reports whether the "<" just read opens the named tag.
func (s *AuditScanner) atXMLTag(name string) bool {
	head, _ := s.br.Peek(len(name) + 1)
	if len(head) != len(name)+1 || !strings.EqualFold(string(head[:len(name)]), name) {
		return false
	}
	b := head[len(name)]
	return isSpace(b) || b == '>' || b == '/'
}

func (s *AuditScanner) discardThrough(end string) error {
	matched := make([]byte, 0, len(end)+1)
	for string(matched) != end {
		b, err := s.readByte()
		if err == io.EOF {
			return errAuditRecord
		}
		if err != nil {
			return err
		}
		if matched = append(matched, b); len(matched) > len(end) {
			matched = append(matched[:0], matched[1:]...)
		}
	}
	return nil
}

// skipXML discards input up to the next record or closing tag.
func (s *AuditScanner) skipXML() error {
	for {
		b, err := s.readByte()
		if err == io.EOF {
			return errAuditRecord
		}
		if err != nil {
			return err
		}
		if b == '<' && (s.atXMLTag("AUDIT_RECORD") || s.atXMLTag("/AUDIT")) {
			s.held = b
			return errAuditRecord
		}
	}
}

// Numeric references are literal text inside CDATA, comments and processing instructions.
var xmlLiteralOrRef = regexp.MustCompile(`(?s:<!\[CDATA\[.*?\]\]>|<!--.*?-->|<\?.*?\?>)|&#(?:[xX][0-9a-fA-F]+|[0-9]+);`)

func isXMLChar(r rune) bool {
	return r == '\t' || r == '\n' || r == '\r' || r >= 0x20 && r <= 0xd7ff || r >= 0xe000 && r <= 0xfffd || r >= 0x10000 && r <= utf8.MaxRune
}

// repairXML replaces bytes, characters and references that XML forbids with
// U+FFFD. SQL text can contain any of them.
func repairXML(raw []byte) []byte {
	raw = bytes.Map(func(r rune) rune {
		if isXMLChar(r) {
			return r
		}
		return utf8.RuneError
	}, raw)
	if !bytes.Contains(raw, []byte("&#")) {
		return raw
	}
	return xmlLiteralOrRef.ReplaceAllFunc(raw, func(ref []byte) []byte {
		if ref[0] == '<' {
			return ref
		}
		digits, base := string(ref[2:len(ref)-1]), 10
		if digits[0] == 'x' || digits[0] == 'X' {
			digits, base = digits[1:], 16
		}
		if n, err := strconv.ParseInt(digits, base, 32); err == nil && isXMLChar(rune(n)) {
			return ref
		}
		return []byte("\uFFFD")
	})
}

// parseAuditXML decodes attributes (old format) and child elements (new format).
func parseAuditXML(raw []byte, loc *time.Location) (AuditEntry, bool) {
	clean := repairXML(raw)
	dec := xml.NewDecoder(bytes.NewReader(clean))

	fields := make(map[string]string)
	attrs := make(map[string]string)
	var name, value string // current connection attribute
	var text strings.Builder
	for depth := 0; ; {
		tok, err := dec.Token()
		if err != nil {
			return AuditEntry{}, false
		}
		switch t := tok.(type) {
		case xml.StartElement:
			depth++
			text.Reset()
			if depth == 1 {
				if !strings.EqualFold(t.Name.Local, "AUDIT_RECORD") {
					return AuditEntry{}, false
				}
				for _, attr := range t.Attr {
					fields[strings.ToUpper(attr.Name.Local)] = attr.Value
				}
			}
		case xml.CharData:
			text.Write(t)
		case xml.EndElement:
			key := strings.ToUpper(t.Name.Local)
			switch {
			case depth == 2:
				fields[key] = text.String()
			case depth == 3 && key == "ATTRIBUTE":
				if name != "" {
					attrs[name] = value
				}
				name, value = "", ""
			case depth == 4 && key == "NAME":
				name = text.String()
			case depth == 4 && key == "VALUE":
				value = text.String()
			}
			text.Reset()
			depth--
		}
		if depth == 0 {
			break
		}
	}

	// A syslog message must contain exactly one complete record.
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if data, ok := tok.(xml.CharData); err != nil || !ok || len(bytes.TrimSpace(data)) > 0 {
			return AuditEntry{}, false
		}
	}
	ts, err := parseAuditTimestamp(fields["TIMESTAMP"], loc)
	if err != nil || fields["NAME"] == "" {
		return AuditEntry{}, false
	}
	osUser := fields["OS_USER"]
	if osUser == "" {
		osUser = fields["OS_LOGIN"]
	}
	user := fields["USER"]
	if user == "" {
		user = fields["PRIV_USER"]
	}
	e := AuditEntry{
		Repaired:      !bytes.Equal(clean, raw),
		Timestamp:     ts,
		Username:      user,
		Host:          fields["HOST"],
		Operation:     fields["NAME"],
		Database:      fields["DB"],
		Object:        fields["SQLTEXT"],
		ExtraFields:   fields["CONNECTION_TYPE"],
		SQLCommand:    fields["COMMAND_CLASS"],
		IP:            fields["IP"],
		OSUser:        osUser,
		PrivUser:      fields["PRIV_USER"],
		ProxyUser:     fields["PROXY_USER"],
		ServerVersion: fields["MYSQL_VERSION"],
		OSVersion:     fields["OS_VERSION"],
	}
	if e.Object == "" {
		e.Object = fields["STARTUP_OPTIONS"]
	}
	e.splitUserHost()
	// audit_log_filter events, mapped like their JSON equivalents.
	if table := fields["TABLE"]; table != "" {
		e.Object, e.Query = table, e.Object
	}
	if program := fields["STORED_PROGRAM"]; program != "" {
		e.Object = program
	}
	if variable := fields["VARIABLE_NAME"]; variable != "" {
		e.Object = variable + "=" + fields["VARIABLE_VALUE"]
	}
	if message := fields["MESSAGE"]; message != "" {
		e.Object = message
	}
	if rewritten := fields["REWRITTEN_QUERY"]; rewritten != "" {
		if e.Object == "" {
			e.Object = rewritten
		} else {
			e.Query = rewritten
		}
	}
	if e.ExtraFields == "" {
		e.ExtraFields = strings.Trim(fields["COMPONENT"]+"/"+fields["PRODUCER"], "/")
	}
	if e.ExtraFields == "" {
		e.ExtraFields = fields["FLAGS"]
	}
	if v := strings.TrimSpace(fields["CONNECTION_ID"]); v != "" {
		if e.ConnectionID, err = strconv.ParseInt(v, 10, 64); err != nil {
			return AuditEntry{}, false
		}
	}
	if v := strings.TrimSpace(fields["STATUS"]); v != "" {
		status, err := strconv.ParseInt(v, 10, 32)
		if err != nil {
			return AuditEntry{}, false
		}
		e.ReturnCode = int32(status)
	}
	if v := strings.TrimSpace(fields["SERVER_ID"]); v != "" {
		if e.ServerID = number(v); e.ServerID == nil {
			return AuditEntry{}, false
		}
	}
	rec := fields["RECORD"]
	if rec == "" {
		rec = fields["RECORD_ID"]
	}
	e.QueryID = parseRecordSeq(rec)
	if len(attrs) > 0 {
		b, err := json.Marshal(attrs)
		if err != nil {
			return AuditEntry{}, false
		}
		e.ConnectionAttributes = string(b)
	}
	return e, true
}
