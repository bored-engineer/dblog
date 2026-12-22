package mysqllog

import (
	"bufio"
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

type auditFormat uint8

const (
	auditFormatAuto auditFormat = iota
	auditFormatCSV
	auditFormatJSONArray
	auditFormatJSONLines
	auditFormatXML
)

// flexInt64 unmarshals either a JSON integer or a quoted decimal string
// (MySQL Enterprise writes integers; Percona audit_log writes strings).
type flexInt64 struct {
	val int64
	set bool
}

func (f *flexInt64) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || bytes.Equal(b, []byte("null")) {
		return nil
	}
	if b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		if s == "" {
			return nil
		}
		v, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return err
		}
		f.val, f.set = v, true
		return nil
	}
	v, err := strconv.ParseInt(string(b), 10, 64)
	if err != nil {
		return err
	}
	f.val, f.set = v, true
	return nil
}

type enterpriseAuditEnvelope struct {
	// Percona legacy audit_log wraps each event in {"audit_record": {...}}.
	AuditRecord *perconaAuditRecord `json:"audit_record"`

	// MySQL Enterprise audit_log and Percona audit_log_filter top-level fields.
	Timestamp    string    `json:"timestamp"`
	ID           flexInt64 `json:"id"`
	Class        string    `json:"class"`
	Event        string    `json:"event"`
	ConnectionID flexInt64 `json:"connection_id"`
	Account      struct {
		User string `json:"user"`
		Host string `json:"host"`
	} `json:"account"`
	Login struct {
		User  string `json:"user"`
		OS    string `json:"os"`
		IP    string `json:"ip"`
		Proxy string `json:"proxy"`
	} `json:"login"`
	ConnectionData *struct {
		ConnectionType string `json:"connection_type"`
		Status         int32  `json:"status"`
		DB             string `json:"db"`
		Command        string `json:"command"`
	} `json:"connection_data"`
	GeneralData *struct {
		Command    string `json:"command"`
		SQLCommand string `json:"sql_command"`
		Query      string `json:"query"`
		Status     int32  `json:"status"`
		DB         string `json:"db"`
	} `json:"general_data"`
	TableAccessData *struct {
		DB         string `json:"db"`
		Table      string `json:"table"`
		Query      string `json:"query"`
		SQLCommand string `json:"sql_command"`
	} `json:"table_access_data"`
	QueryData *struct {
		Query      string `json:"query"`
		SQLCommand string `json:"sql_command"`
		Status     int32  `json:"status"`
	} `json:"query_data"`
	CommandData *struct {
		Name   string `json:"name"`
		Status int32  `json:"status"`
	} `json:"command_data"`
	StoredProgramData *struct {
		DB   string `json:"db"`
		Name string `json:"name"`
	} `json:"stored_program_data"`
	GlobalVariableData *struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	} `json:"global_variable_data"`
	MessageData *struct {
		Component string `json:"component"`
		Producer  string `json:"producer"`
		Message   string `json:"message"`
	} `json:"message_data"`
	AuthenticationData *struct {
		Status int32 `json:"status"`
	} `json:"authentication_data"`
}

type perconaAuditRecord struct {
	Name           string    `json:"name"`
	Record         string    `json:"record"`
	Timestamp      string    `json:"timestamp"`
	CommandClass   string    `json:"command_class"`
	ConnectionID   flexInt64 `json:"connection_id"`
	Status         int32     `json:"status"`
	SQLText        string    `json:"sqltext"`
	User           string    `json:"user"`
	Host           string    `json:"host"`
	OSUser         string    `json:"os_user"`
	IP             string    `json:"ip"`
	DB             string    `json:"db"`
	ProxyUser      string    `json:"proxy_user"`
	ConnectionType string    `json:"connection_type"`
}

func parseAuditTimestamp(s string, loc *time.Location) (time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, errors.New("empty timestamp")
	}
	if strings.HasSuffix(s, " UTC") {
		base := strings.TrimSuffix(s, " UTC")
		for _, layout := range []string{"2006-01-02T15:04:05", "2006-01-02 15:04:05"} {
			if t, err := time.ParseInLocation(layout, base, time.UTC); err == nil {
				return t.UTC(), nil
			}
		}
	}
	if strings.Contains(s, "T") {
		if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
			return t.UTC(), nil
		}
		if loc == nil {
			loc = time.UTC
		}
		if t, err := time.ParseInLocation("2006-01-02T15:04:05", s, loc); err == nil {
			return t.UTC(), nil
		}
	}
	if loc == nil {
		loc = time.UTC
	}
	if t, err := time.ParseInLocation("2006-01-02 15:04:05", s, loc); err == nil {
		return t.UTC(), nil
	}
	return time.Time{}, errors.New("invalid audit timestamp")
}

func parseRecordSeq(rec string) int64 {
	if head, _, ok := strings.Cut(rec, "_"); ok {
		if v, err := strconv.ParseInt(head, 10, 64); err == nil {
			return v
		}
	}
	return 0
}

func parseEnterpriseAuditJSON(raw []byte, loc *time.Location) (AuditEntry, bool) {
	var env enterpriseAuditEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return AuditEntry{}, false
	}
	if env.AuditRecord != nil {
		r := env.AuditRecord
		ts, err := parseAuditTimestamp(r.Timestamp, loc)
		if err != nil || r.Name == "" {
			return AuditEntry{}, false
		}
		return AuditEntry{
			Timestamp:    ts,
			Username:     r.User,
			Host:         r.Host,
			ConnectionID: r.ConnectionID.val,
			QueryID:      parseRecordSeq(r.Record),
			Operation:    r.Name,
			Database:     r.DB,
			Object:       r.SQLText,
			ExtraFields:  r.ConnectionType,
			ReturnCode:   r.Status,
			SQLCommand:   r.CommandClass,
			IP:           r.IP,
			OSUser:       r.OSUser,
			ProxyUser:    r.ProxyUser,
		}, true
	}

	if env.Class == "" && env.Event == "" {
		return AuditEntry{}, false
	}
	ts, err := parseAuditTimestamp(env.Timestamp, loc)
	if err != nil {
		return AuditEntry{}, false
	}
	e := AuditEntry{
		Timestamp:    ts,
		Username:     env.Account.User,
		Host:         env.Account.Host,
		ConnectionID: env.ConnectionID.val,
		QueryID:      env.ID.val,
		Class:        env.Class,
		Operation:    env.Event,
		IP:           env.Login.IP,
		OSUser:       env.Login.OS,
		ProxyUser:    env.Login.Proxy,
	}
	if e.Username == "" {
		e.Username = env.Login.User
	}
	if d := env.ConnectionData; d != nil {
		e.Database = d.DB
		e.ReturnCode = d.Status
		e.ExtraFields = d.ConnectionType
		if e.Operation == "" {
			e.Operation = d.Command
		}
	}
	if d := env.GeneralData; d != nil {
		if d.DB != "" {
			e.Database = d.DB
		}
		e.Object = d.Query
		e.SQLCommand = d.SQLCommand
		e.ReturnCode = d.Status
		if e.ExtraFields == "" && d.Command != "" {
			e.ExtraFields = d.Command
		}
	}
	if d := env.TableAccessData; d != nil {
		if d.DB != "" {
			e.Database = d.DB
		}
		if d.Table != "" {
			e.Object = d.Table
		} else if d.Query != "" {
			e.Object = d.Query
		}
		if d.SQLCommand != "" {
			e.SQLCommand = d.SQLCommand
		}
	}
	if d := env.QueryData; d != nil {
		if d.Query != "" {
			e.Object = d.Query
		}
		if d.SQLCommand != "" {
			e.SQLCommand = d.SQLCommand
		}
		e.ReturnCode = d.Status
	}
	if d := env.CommandData; d != nil {
		if e.ExtraFields == "" && d.Name != "" {
			e.ExtraFields = d.Name
		}
		e.ReturnCode = d.Status
	}
	if d := env.StoredProgramData; d != nil {
		if d.DB != "" {
			e.Database = d.DB
		}
		if d.Name != "" {
			e.Object = d.Name
		}
	}
	if d := env.GlobalVariableData; d != nil && d.Name != "" {
		e.Object = d.Name + "=" + d.Value
	}
	if d := env.MessageData; d != nil && d.Message != "" {
		e.Object = d.Message
	}
	if d := env.AuthenticationData; d != nil {
		e.ReturnCode = d.Status
	}
	return e, e.Operation != ""
}

// detectAuditFormat peeks past leading BOM and whitespace to identify CSV,
// JSON array, JSON lines, or XML audit logs, returning the number of skipped
// newlines so physical line numbers stay exact.
func detectAuditFormat(br *bufio.Reader) (auditFormat, int64, error) {
	if head, _ := br.Peek(len(utf8BOM)); bytes.Equal(head, utf8BOM) {
		_, _ = br.Discard(len(utf8BOM))
	}
	var skippedLines int64
	for {
		b, err := br.ReadByte()
		if err != nil {
			return auditFormatCSV, skippedLines, err
		}
		switch b {
		case '\n':
			skippedLines++
			continue
		case ' ', '\t', '\r':
			continue
		case '[':
			_ = br.UnreadByte()
			return auditFormatJSONArray, skippedLines, nil
		case '{':
			_ = br.UnreadByte()
			return auditFormatJSONLines, skippedLines, nil
		case '<':
			_ = br.UnreadByte()
			return auditFormatXML, skippedLines, nil
		default:
			_ = br.UnreadByte()
			return auditFormatCSV, skippedLines, nil
		}
	}
}

type limitedTee struct {
	bytes.Buffer
	limit int
}

func (b *limitedTee) Write(p []byte) (int, error) {
	if b.limit > 0 && b.Len()+len(p) > b.limit {
		return 0, fmt.Errorf("MySQL audit record exceeds %d MiB", maxRecord>>20)
	}
	return b.Buffer.Write(p)
}

func (s *AuditScanner) scanJSONArray() bool {
	if s.SkipInvalid {
		return s.scanJSONLines()
	}
	if s.jsonDec == nil {
		s.jsonBuf.Reset()
		s.jsonBuf.limit = maxRecord + 64<<10
		s.jsonDec = json.NewDecoder(io.TeeReader(s.br, &s.jsonBuf))
		s.jsonLine = 1 + s.lineOffset
		s.jsonOff = 0
		tok, err := s.jsonDec.Token()
		if err != nil {
			if err != io.EOF {
				s.err = fmt.Errorf("invalid MySQL JSON audit log at line %d", s.jsonLine)
			}
			return false
		}
		if d, ok := tok.(json.Delim); !ok || d != '[' {
			s.err = fmt.Errorf("invalid MySQL JSON audit log at line %d", s.jsonLine)
			return false
		}
		end := s.jsonDec.InputOffset()
		consumed := s.jsonBuf.Next(int(end - s.jsonOff))
		s.jsonOff = end
		s.jsonLine += int64(bytes.Count(consumed, []byte{'\n'}))
	}
	for s.jsonDec.More() {
		var raw json.RawMessage
		if err := s.jsonDec.Decode(&raw); err != nil {
			// Active MySQL Enterprise JSON audit logs often lack a closing ']'
			// (ending right after an object or its trailing comma). Accept EOF
			// between elements, but reject truncation inside an object.
			if len(bytes.Trim(s.jsonBuf.Bytes(), " \t\r\n,")) == 0 {
				if _, peekErr := s.br.Peek(1); peekErr == io.EOF {
					return false
				}
			}
			s.err = fmt.Errorf("invalid MySQL JSON audit record at line %d", s.jsonLine)
			return false
		}
		if len(raw) > maxRecord {
			s.err = fmt.Errorf("line %d: MySQL audit record exceeds %d MiB", s.jsonLine, maxRecord>>20)
			return false
		}
		end := s.jsonDec.InputOffset()
		consumed := s.jsonBuf.Next(int(end - s.jsonOff))
		s.jsonOff = end
		startLine := s.jsonLine + int64(bytes.Count(consumed[:len(consumed)-len(raw)], []byte{'\n'}))
		s.jsonLine += int64(bytes.Count(consumed, []byte{'\n'}))
		e, ok := parseEnterpriseAuditJSON(raw, s.Location)
		if !ok {
			s.err = fmt.Errorf("invalid MySQL JSON audit record at line %d", startLine)
			return false
		}
		s.line = startLine
		s.entry = e
		return true
	}
	// Consume optional closing ']'; truncated active logs ending at EOF are accepted.
	tok, err := s.jsonDec.Token()
	if err != nil && err != io.EOF {
		s.err = fmt.Errorf("invalid MySQL JSON audit log at line %d", s.jsonLine)
	} else if err == nil {
		if d, ok := tok.(json.Delim); !ok || d != ']' {
			s.err = fmt.Errorf("invalid MySQL JSON audit log at line %d", s.jsonLine)
		}
	}
	return false
}

func (s *AuditScanner) scanJSONLines() bool {
	if s.lines == nil {
		s.lines = newLineScanner(s.br)
	}
	for s.lines.Scan() {
		s.line++
		raw := bytes.TrimSpace(s.lines.Bytes())
		if len(raw) == 0 {
			continue
		}
		if s.format == auditFormatJSONArray {
			if bytes.Equal(raw, []byte("[")) || bytes.Equal(raw, []byte("]")) {
				continue
			}
			raw = bytes.TrimPrefix(raw, []byte("["))
			raw = bytes.TrimSuffix(raw, []byte("]"))
			raw = bytes.TrimSuffix(bytes.TrimSpace(raw), []byte(","))
			raw = bytes.TrimSpace(raw)
			if len(raw) == 0 {
				continue
			}
		}
		e, ok := parseEnterpriseAuditJSON(raw, s.Location)
		if ok {
			s.entry = e
			return true
		}
		if s.SkipInvalid {
			s.skipped++
			continue
		}
		s.err = fmt.Errorf("invalid MySQL JSON audit record at line %d", s.line)
		return false
	}
	s.err = lineError(s.lines.Err(), s.line+1)
	return false
}

func (s *AuditScanner) scanXML() bool {
	if s.xmlDec == nil {
		s.xmlDec = xml.NewDecoder(s.br)
		s.xmlDec.Strict = false
	}
	for {
		tok, err := s.xmlDec.Token()
		if err == io.EOF {
			return false
		}
		if err != nil {
			line, _ := s.xmlDec.InputPos()
			s.err = fmt.Errorf("invalid MySQL XML audit log at line %d", int64(max(1, line))+s.lineOffset)
			return false
		}
		se, ok := tok.(xml.StartElement)
		if !ok || !strings.EqualFold(se.Name.Local, "AUDIT_RECORD") {
			continue
		}
		line, _ := s.xmlDec.InputPos()
		physLine := int64(max(1, line)) + s.lineOffset
		e, valid, parseErr := decodeXMLAuditRecord(s.xmlDec, se, s.Location)
		if parseErr != nil {
			if parseErr == io.EOF {
				return false
			}
			if s.SkipInvalid {
				s.skipped++
				continue
			}
			s.err = fmt.Errorf("invalid MySQL XML audit record at line %d", physLine)
			return false
		}
		if !valid {
			if s.SkipInvalid {
				s.skipped++
				continue
			}
			s.err = fmt.Errorf("invalid MySQL XML audit record at line %d", physLine)
			return false
		}
		s.line = physLine
		s.entry = e
		return true
	}
}

func decodeXMLAuditRecord(dec *xml.Decoder, start xml.StartElement, loc *time.Location) (AuditEntry, bool, error) {
	fields := make(map[string]string, len(start.Attr)+8)
	total := 0
	for _, attr := range start.Attr {
		total += len(attr.Value)
		if total > maxRecord {
			return AuditEntry{}, false, fmt.Errorf("record too large")
		}
		fields[strings.ToUpper(attr.Name.Local)] = attr.Value
	}
	// Read child elements (NEW format) until </AUDIT_RECORD>.
	depth := 1
	var curKey string
	var curVal strings.Builder
	for depth > 0 {
		tok, err := dec.Token()
		if err != nil {
			return AuditEntry{}, false, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			depth++
			if depth == 2 {
				curKey = strings.ToUpper(t.Name.Local)
				curVal.Reset()
			}
		case xml.CharData:
			if depth == 2 && curKey != "" {
				total += len(t)
				if total > maxRecord {
					return AuditEntry{}, false, fmt.Errorf("record too large")
				}
				curVal.Write(t)
			}
		case xml.EndElement:
			if depth == 2 && curKey != "" {
				fields[curKey] = curVal.String()
				curKey = ""
			}
			depth--
		}
	}

	ts, err := parseAuditTimestamp(fields["TIMESTAMP"], loc)
	if err != nil || fields["NAME"] == "" {
		return AuditEntry{}, false, nil
	}
	var connID int64
	if v := fields["CONNECTION_ID"]; v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			connID = n
		}
	}
	var status int32
	if v := fields["STATUS"]; v != "" {
		if n, err := strconv.ParseInt(v, 10, 32); err == nil {
			status = int32(n)
		}
	}
	rec := fields["RECORD"]
	if rec == "" {
		rec = fields["RECORD_ID"]
	}
	return AuditEntry{
		Timestamp:    ts,
		Username:     fields["USER"],
		Host:         fields["HOST"],
		ConnectionID: connID,
		QueryID:      parseRecordSeq(rec),
		Operation:    fields["NAME"],
		Database:     fields["DB"],
		Object:       fields["SQLTEXT"],
		ExtraFields:  fields["CONNECTION_TYPE"],
		ReturnCode:   status,
		SQLCommand:   fields["COMMAND_CLASS"],
		IP:           fields["IP"],
		OSUser:       fields["OS_USER"],
		ProxyUser:    fields["PROXY_USER"],
	}, true, nil
}
