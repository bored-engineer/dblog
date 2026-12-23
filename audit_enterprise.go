package mysqllog

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"strings"
	"time"
)

type auditFormat uint8

const (
	auditFormatAuto auditFormat = iota
	auditFormatCSV
	auditFormatJSON
	auditFormatXML
	auditFormatSyslog
	auditFormatPerconaCSV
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

// flexInt32 is flexInt64 limited to the range of a return code.
type flexInt32 int32

func (f *flexInt32) UnmarshalJSON(b []byte) error {
	var v flexInt64
	if err := v.UnmarshalJSON(b); err != nil {
		return err
	}
	if v.val < math.MinInt32 || v.val > math.MaxInt32 {
		return errors.New("status out of range")
	}
	*f = flexInt32(v.val)
	return nil
}

type enterpriseAuditEnvelope struct {
	AuditRecord  *perconaAuditRecord `json:"audit_record"`
	Timestamp    string              `json:"timestamp"`
	ID           flexInt64           `json:"id"`
	Class        string              `json:"class"`
	Event        string              `json:"event"`
	ConnectionID flexInt64           `json:"connection_id"`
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
		ConnectionType string          `json:"connection_type"`
		Status         flexInt32       `json:"status"`
		DB             string          `json:"db"`
		Command        string          `json:"command"`
		Attributes     json.RawMessage `json:"connection_attributes"`
	} `json:"connection_data"`
	GeneralData *struct {
		Command    string    `json:"command"`
		SQLCommand string    `json:"sql_command"`
		Query      string    `json:"query"`
		Status     flexInt32 `json:"status"`
		DB         string    `json:"db"`
	} `json:"general_data"`
	TableAccessData *struct {
		DB         string `json:"db"`
		Table      string `json:"table"`
		Query      string `json:"query"`
		SQLCommand string `json:"sql_command"`
	} `json:"table_access_data"`
	QueryData *struct {
		Command    string    `json:"command"`
		Query      string    `json:"query"`
		SQLCommand string    `json:"sql_command"`
		Status     flexInt32 `json:"status"`
	} `json:"query_data"`
	CommandData *struct {
		Name    string    `json:"name"`
		Command string    `json:"command"`
		Status  flexInt32 `json:"status"`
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
	ParseData *struct {
		Flags          string `json:"flags"`
		Query          string `json:"query"`
		RewrittenQuery string `json:"rewritten_query"`
	} `json:"parse_data"`
	AuthenticationData *struct {
		Status               flexInt32 `json:"status"`
		User                 string    `json:"user"`
		Host                 string    `json:"host"`
		AuthenticationMethod string    `json:"authentication_method"`
		NewUser              string    `json:"new_user"`
		NewHost              string    `json:"new_host"`
		IsRole               *bool     `json:"is_role"`
	} `json:"authentication_data"`
	QueryStatistics *struct {
		QueryTime     json.Number `json:"query_time"`
		BytesSent     flexInt64   `json:"bytes_sent"`
		BytesReceived flexInt64   `json:"bytes_received"`
		RowsSent      flexInt64   `json:"rows_sent"`
		RowsExamined  flexInt64   `json:"rows_examined"`
	} `json:"query_statistics"`
	StartupData *struct {
		ServerID       flexInt64 `json:"server_id"`
		OSVersion      string    `json:"os_version"`
		MySQLVersion   string    `json:"mysql_version"`
		Args           []string  `json:"args"`
		StartupOptions string    `json:"startup_options"`
	} `json:"startup_data"`
	ShutdownData *struct {
		ServerID flexInt64 `json:"server_id"`
	} `json:"shutdown_data"`
	// Percona releases before 8.4.10 write server_id at the top level.
	ServerID flexInt64 `json:"server_id"`
	// MariaDB Enterprise server_audit_log_format=JSON fields.
	ServerHost    string    `json:"serverhost"`
	Username      string    `json:"username"`
	Host          string    `json:"host"`
	ConnectionID2 flexInt64 `json:"connectionid"`
	QueryID       flexInt64 `json:"queryid"`
	Operation     string    `json:"operation"`
	Database      string    `json:"database"`
	Object        string    `json:"object"`
	RetCode       flexInt32 `json:"retcode"`
}

type perconaAuditRecord struct {
	Name           string    `json:"name"`
	Record         string    `json:"record"`
	Timestamp      string    `json:"timestamp"`
	CommandClass   string    `json:"command_class"`
	ConnectionID   flexInt64 `json:"connection_id"`
	Status         flexInt32 `json:"status"`
	SQLText        string    `json:"sqltext"`
	User           string    `json:"user"`
	PrivUser       string    `json:"priv_user"`
	Host           string    `json:"host"`
	OSUser         string    `json:"os_user"`
	OSLogin        string    `json:"os_login"` // OSUser in connection events
	IP             string    `json:"ip"`
	DB             string    `json:"db"`
	ProxyUser      string    `json:"proxy_user"`
	ConnectionType string    `json:"connection_type"`
	ServerID       flexInt64 `json:"server_id"`
	MySQLVersion   string    `json:"mysql_version"`
	OSVersion      string    `json:"os_version"`
	StartupOptions string    `json:"startup_options"`
	// Percona audit_log misspells the startup options key.
	StartupOptionsTypo string `json:"startup_optionsi"`
}

func (f flexInt64) ptr() *int64 {
	if !f.set {
		return nil
	}
	return &f.val
}

// queryTimeMicros converts query_time, which MySQL writes either as integer
// microseconds or as floating-point seconds depending on the filter service.
func queryTimeMicros(v json.Number) *int64 {
	if n, err := v.Int64(); err == nil {
		return &n
	}
	f, err := v.Float64()
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || math.Abs(f) > math.MaxInt64/1e7 {
		return nil
	}
	us := int64(math.Round(f * 1e6))
	return &us
}

func parseAuditTimestamp(s string, loc *time.Location) (time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, errors.New("empty timestamp")
	}
	check := func(t time.Time) (time.Time, error) {
		t = t.UTC()
		if !validYear(t) {
			return time.Time{}, errors.New("audit timestamp out of range")
		}
		return t, nil
	}
	if strings.HasSuffix(s, " UTC") {
		base := strings.TrimSuffix(s, " UTC")
		for _, layout := range []string{"2006-01-02T15:04:05", "2006-01-02 15:04:05"} {
			if t, err := parseLocal(layout, base, time.UTC); err == nil {
				return check(t)
			}
		}
	}
	if strings.Contains(s, "T") {
		if t, err := parseRFC3339(s); err == nil {
			return check(t)
		}
		if loc == nil {
			loc = time.UTC
		}
		if t, err := parseLocal("2006-01-02T15:04:05", s, loc); err == nil {
			return check(t)
		}
	}
	if loc == nil {
		loc = time.UTC
	}
	for _, layout := range []string{"2006-01-02 15:04:05", "20060102 15:04:05"} {
		if t, err := parseLocal(layout, s, loc); err == nil {
			return check(t)
		}
	}
	return time.Time{}, errors.New("invalid audit timestamp")
}

func parseRecordSeq(rec string) int64 {
	head, _, _ := strings.Cut(rec, "_")
	if v, err := strconv.ParseInt(head, 10, 64); err == nil {
		return v
	}
	return 0
}

func parseEnterpriseAuditJSON(raw []byte, loc *time.Location) (AuditEntry, bool) {
	e, ok := decodeAuditJSON(raw, loc)
	if ok {
		e.Repaired = hasUnpairedSurrogate(raw)
	}
	return e, ok
}

func decodeAuditJSON(raw []byte, loc *time.Location) (AuditEntry, bool) {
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
		if r.SQLText == "" {
			r.SQLText = r.StartupOptions + r.StartupOptionsTypo
		}
		user := r.User
		if user == "" {
			user = r.PrivUser
		}
		if r.OSUser == "" {
			r.OSUser = r.OSLogin
		}
		e := AuditEntry{
			ServerID:      r.ServerID.ptr(),
			ServerVersion: r.MySQLVersion,
			OSVersion:     r.OSVersion,
			Timestamp:     ts,
			Username:      user,
			PrivUser:      r.PrivUser,
			Host:          r.Host,
			ConnectionID:  r.ConnectionID.val,
			QueryID:       parseRecordSeq(r.Record),
			Operation:     r.Name,
			Database:      r.DB,
			Object:        r.SQLText,
			ExtraFields:   r.ConnectionType,
			ReturnCode:    int32(r.Status),
			SQLCommand:    r.CommandClass,
			IP:            r.IP,
			OSUser:        r.OSUser,
			ProxyUser:     r.ProxyUser,
		}
		e.splitUserHost()
		return e, true
	}

	if env.Class == "" && env.Event == "" {
		if env.Operation == "" {
			return AuditEntry{}, false
		}
		ts, err := parseAuditTimestamp(env.Timestamp, loc)
		if err != nil {
			return AuditEntry{}, false
		}
		return AuditEntry{
			Timestamp:     ts,
			AmbiguousJSON: !env.ConnectionID2.set,
			ServerHost:    env.ServerHost,
			Username:      env.Username,
			Host:          env.Host,
			ConnectionID:  env.ConnectionID2.val,
			QueryID:       env.QueryID.val,
			Operation:     env.Operation,
			Database:      env.Database,
			Object:        env.Object,
			ReturnCode:    int32(env.RetCode),
		}, true
	}
	// These timestamps are documented as UTC but carry no suffix.
	ts, err := parseAuditTimestamp(env.Timestamp, time.UTC)
	if err != nil {
		return AuditEntry{}, false
	}
	e := AuditEntry{
		Timestamp:     ts,
		AmbiguousJSON: env.Class == "" || env.Event == "" || !env.ConnectionID.set || !env.ID.set,
		Username:      env.Account.User,
		Host:          env.Account.Host,
		ConnectionID:  env.ConnectionID.val,
		QueryID:       env.ID.val,
		Class:         env.Class,
		Operation:     env.Event,
		IP:            env.Login.IP,
		LoginUser:     env.Login.User,
		OSUser:        env.Login.OS,
		ProxyUser:     env.Login.Proxy,
	}
	if e.Username == "" {
		e.Username = env.Login.User
	}
	if d := env.ConnectionData; d != nil {
		e.Database = d.DB
		e.ReturnCode = int32(d.Status)
		e.ExtraFields = d.ConnectionType
		var attrs bytes.Buffer
		rawAttrs := bytes.TrimSpace(d.Attributes)
		if len(rawAttrs) > 0 && rawAttrs[0] == '{' && json.Compact(&attrs, rawAttrs) == nil {
			e.ConnectionAttributes = attrs.String()
		}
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
		e.ReturnCode = int32(d.Status)
		if e.ExtraFields == "" && d.Command != "" {
			e.ExtraFields = d.Command
		}
	}
	if d := env.TableAccessData; d != nil {
		if d.DB != "" {
			e.Database = d.DB
		}
		if d.Table != "" {
			e.Object, e.Query = d.Table, d.Query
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
		if e.ExtraFields == "" && d.Command != "" {
			e.ExtraFields = d.Command
		}
		e.ReturnCode = int32(d.Status)
	}
	if d := env.CommandData; d != nil {
		if e.ExtraFields == "" && d.Name != "" {
			e.ExtraFields = d.Name
		}
		if d.Command != "" {
			e.SQLCommand = d.Command
		}
		e.ReturnCode = int32(d.Status)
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
	if d := env.MessageData; d != nil {
		if d.Message != "" {
			e.Object = d.Message
		}
		if e.ExtraFields == "" {
			switch {
			case d.Component != "" && d.Producer != "":
				e.ExtraFields = d.Component + "/" + d.Producer
			case d.Component != "":
				e.ExtraFields = d.Component
			case d.Producer != "":
				e.ExtraFields = d.Producer
			}
		}
	}
	if d := env.ParseData; d != nil {
		if d.Query != "" {
			e.Object = d.Query
			if d.RewrittenQuery != "" {
				e.Query = d.RewrittenQuery
			}
		} else if d.RewrittenQuery != "" {
			e.Object = d.RewrittenQuery
		}
		if e.ExtraFields == "" && d.Flags != "" {
			e.ExtraFields = d.Flags
		}
	}
	if d := env.AuthenticationData; d != nil {
		e.ReturnCode = int32(d.Status)
		if e.Username == "" && d.User != "" {
			e.Username = d.User
		}
		if e.Host == "" && d.Host != "" {
			e.Host = d.Host
		}
		if e.ExtraFields == "" && d.AuthenticationMethod != "" {
			e.ExtraFields = d.AuthenticationMethod
		}
		if e.Object == "" && d.NewUser != "" {
			if d.NewHost != "" {
				e.Object = d.NewUser + "@" + d.NewHost
			} else {
				e.Object = d.NewUser
			}
		}
	}
	if d := env.QueryStatistics; d != nil {
		e.QueryTimeUS = queryTimeMicros(d.QueryTime)
		e.BytesSent, e.BytesReceived = d.BytesSent.ptr(), d.BytesReceived.ptr()
		e.RowsSent, e.RowsExamined = d.RowsSent.ptr(), d.RowsExamined.ptr()
	}
	e.ServerID = env.ServerID.ptr()
	if d := env.StartupData; d != nil {
		if d.ServerID.set {
			e.ServerID = d.ServerID.ptr()
		}
		e.ServerVersion, e.OSVersion = d.MySQLVersion, d.OSVersion
		if len(d.Args) > 0 {
			e.Object = strings.Join(d.Args, " ")
		} else if d.StartupOptions != "" {
			e.Object = d.StartupOptions
		}
	}
	if d := env.ShutdownData; d != nil && d.ServerID.set {
		e.ServerID = d.ServerID.ptr()
	}
	return e, e.Operation != ""
}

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
		case '[', '{':
			_ = br.UnreadByte()
			return auditFormatJSON, skippedLines, nil
		case '<':
			_ = br.UnreadByte()
			// A syslog priority prefix such as <14> is not an XML tag.
			if head, _ := br.Peek(2); len(head) == 2 && head[1] >= '0' && head[1] <= '9' {
				return detectLineFormat(br), skippedLines, nil
			}
			return auditFormatXML, skippedLines, nil
		default:
			_ = br.UnreadByte()
			return detectLineFormat(br), skippedLines, nil
		}
	}
}

// detectLineFormat distinguishes the one-record-per-line formats from a JSON or
// XML file whose first line was cut short, such as by rotation.
func detectLineFormat(br *bufio.Reader) auditFormat {
	// Peek one refill at a time so a live stream can yield its first
	// complete record without waiting for a full buffer or EOF.
	start, scanned := 0, 0
	for scanned < br.Size() {
		_, err := br.Peek(scanned + 1)
		head, _ := br.Peek(br.Buffered())
		end := bytes.IndexByte(head[scanned:], '\n')
		if end < 0 {
			scanned = len(head)
			if err == nil && scanned < br.Size() {
				continue
			}
		} else {
			scanned += end
		}
		line := strings.TrimSuffix(string(head[start:scanned]), "\r")
		if isSyslogAudit(line) {
			return auditFormatSyslog
		}
		line = strings.TrimSpace(line)
		if start > 0 && strings.HasPrefix(line, "{") {
			return auditFormatJSON
		}
		if start > 0 && len(line) >= len("<AUDIT_RECORD") && strings.EqualFold(line[:len("<AUDIT_RECORD")], "<AUDIT_RECORD") {
			return auditFormatXML
		}
		if perconaCSVStart.MatchString(line) {
			return auditFormatPerconaCSV
		}
		if _, ok := parseAudit(line, nil); ok || end < 0 {
			return auditFormatCSV
		}
		scanned++
		start = scanned
	}
	return auditFormatCSV
}
