package main

import (
	"fmt"
	"math"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/bored-engineer/pglog"
	"github.com/bored-engineer/pglog/autoexplain"
	"github.com/bored-engineer/pglog/connection"
	"github.com/bored-engineer/pglog/pgaudit"
	"github.com/bored-engineer/pglog/statement"
)

// Keep the on-disk schema independent of Go's platform-dependent int width.
type row struct {
	LogFile          string          `parquet:"log_file,dict"`
	LogLine          int64           `parquet:"log_line,delta"`
	Timestamp        time.Time       `parquet:"timestamp,timestamp(millisecond:utc),delta"`
	User             string          `parquet:"user,optional,dict"`
	Dbname           string          `parquet:"dbname,optional,dict"`
	PID              int32           `parquet:"pid,dict"`
	RemoteHost       string          `parquet:"remote_host,optional,dict"`
	RemotePort       uint16          `parquet:"remote_port,optional"`
	SessionID        string          `parquet:"session_id,optional,dict"`
	LineNum          int64           `parquet:"line_num,optional,delta"`
	PS               string          `parquet:"ps,optional,dict"`
	SessionStart     *time.Time      `parquet:"session_start,timestamp(millisecond:utc),dict"`
	VXID             string          `parquet:"vxid,optional"`
	TXID             uint32          `parquet:"txid,optional"`
	ErrorSeverity    string          `parquet:"error_severity,optional,dict"`
	StateCode        string          `parquet:"state_code,optional,dict"`
	Message          string          `parquet:"message,optional"`
	Detail           string          `parquet:"detail,optional"`
	Hint             string          `parquet:"hint,optional"`
	InternalQuery    string          `parquet:"internal_query,optional"`
	InternalPosition int32           `parquet:"internal_position,optional"`
	Context          string          `parquet:"context,optional"`
	Statement        string          `parquet:"statement,optional"`
	CursorPosition   int32           `parquet:"cursor_position,optional"`
	FuncName         string          `parquet:"func_name,optional,dict"`
	FileName         string          `parquet:"file_name,optional,dict"`
	FileLineNum      int32           `parquet:"file_line_num,optional"`
	ApplicationName  string          `parquet:"application_name,optional,dict"`
	BackendType      string          `parquet:"backend_type,optional,dict"`
	LeaderPID        int32           `parquet:"leader_pid,optional"`
	QueryID          int64           `parquet:"query_id,optional"`
	Backtrace        string          `parquet:"backtrace,optional"`
	PGAudit          *pgauditRow     `parquet:"pgaudit,optional"`
	AutoExplain      *autoexplainRow `parquet:"autoexplain,optional"`
	StatementLog     *statementRow   `parquet:"statement_log,optional"`
	Connection       *connectionRow  `parquet:"connection,optional"`
}

type pgauditRow struct {
	AuditType      string `parquet:"audit_type,dict"`
	StatementID    int64  `parquet:"statement_id"`
	SubstatementID int64  `parquet:"substatement_id"`
	Class          string `parquet:"class,dict"`
	Command        string `parquet:"command,dict"`
	ObjectType     string `parquet:"object_type,optional,dict"`
	ObjectName     string `parquet:"object_name,optional,dict"`
	Statement      string `parquet:"statement"`
	Parameter      string `parquet:"parameter"`
	Rows           *int64 `parquet:"rows"`
}

type autoexplainRow struct {
	DurationUS      int64  `parquet:"duration_us"`
	Format          string `parquet:"format,dict"`
	QueryText       string `parquet:"query_text,optional"`
	QueryParameters string `parquet:"query_parameters,optional"`
	Plan            string `parquet:"plan"`
}

type statementParam struct {
	Name  string `parquet:"name"`
	Value string `parquet:"value,optional"`
	Null  bool   `parquet:"is_null"`
}

type statementRow struct {
	Kind          string           `parquet:"kind,dict"`
	DurationUS    *int64           `parquet:"duration_us"`
	StatementName string           `parquet:"statement_name,optional"`
	PortalName    string           `parquet:"portal_name,optional"`
	SQL           string           `parquet:"sql,optional"`
	Parameters    []statementParam `parquet:"parameters,list,optional"`
	ParametersRaw string           `parquet:"parameters_raw,optional"`
}

type connectionRow struct {
	Event            string `parquet:"event,dict"`
	User             string `parquet:"user,optional,dict"`
	Dbname           string `parquet:"dbname,optional,dict"`
	RemoteHost       string `parquet:"remote_host,optional,dict"`
	RemotePort       uint16 `parquet:"remote_port,optional"`
	ApplicationName  string `parquet:"application_name,optional,dict"`
	Identity         string `parquet:"identity,optional"`
	AuthMethod       string `parquet:"auth_method,optional,dict"`
	HBAFile          string `parquet:"hba_file,optional,dict"`
	HBALine          int32  `parquet:"hba_line,optional"`
	SSL              bool   `parquet:"ssl"`
	SSLProtocol      string `parquet:"ssl_protocol,optional,dict"`
	SSLCipher        string `parquet:"ssl_cipher,optional,dict"`
	SSLBits          int32  `parquet:"ssl_bits,optional"`
	GSS              bool   `parquet:"gss"`
	GSSAuthenticated bool   `parquet:"gss_authenticated"`
	GSSEncrypted     bool   `parquet:"gss_encrypted"`
	GSSDelegated     bool   `parquet:"gss_delegated"`
	GSSPrincipal     string `parquet:"gss_principal,optional"`
	SessionTimeUS    *int64 `parquet:"session_time_us"`
	SetupTotalUS     *int64 `parquet:"setup_total_us"`
	ForkTimeUS       *int64 `parquet:"fork_time_us"`
	AuthTimeUS       *int64 `parquet:"auth_time_us"`
}

func makeRow(e pglog.Entry) (row, error) {
	if e.Timestamp.IsZero() {
		return row{}, fmt.Errorf("missing log timestamp")
	}
	for _, f := range []struct {
		name  string
		value int
	}{
		{"pid", e.Pid},
		{"leader_pid", e.LeaderPid},
		{"cursor_position", e.CursorPosition},
		{"internal_position", e.InternalPosition},
		{"file_line_num", e.FileLineNum},
	} {
		if f.value < 0 || f.value > math.MaxInt32 {
			return row{}, fmt.Errorf("%s %d is outside the range 0 to %d", f.name, f.value, math.MaxInt32)
		}
	}
	if e.RemotePort < 0 || e.RemotePort > math.MaxUint16 {
		return row{}, fmt.Errorf("remote_port %d is outside the range 0 to %d", e.RemotePort, math.MaxUint16)
	}
	if e.TXID < 0 || e.TXID > math.MaxUint32 {
		return row{}, fmt.Errorf("txid %d is outside the range 0 to %d", e.TXID, math.MaxUint32)
	}
	r := row{
		Timestamp:        e.Timestamp,
		User:             e.User,
		Dbname:           e.Dbname,
		PID:              int32(e.Pid),
		RemoteHost:       e.RemoteHost,
		RemotePort:       uint16(e.RemotePort),
		SessionID:        e.SessionID,
		LineNum:          e.LineNum,
		PS:               e.PS,
		VXID:             e.VXID,
		TXID:             uint32(e.TXID),
		ErrorSeverity:    e.ErrorSeverity,
		StateCode:        e.StateCode,
		Message:          e.Message,
		Detail:           e.Detail,
		Hint:             e.Hint,
		InternalQuery:    e.InternalQuery,
		InternalPosition: int32(e.InternalPosition),
		Context:          e.Context,
		Statement:        e.Statement,
		CursorPosition:   int32(e.CursorPosition),
		FuncName:         e.FuncName,
		FileName:         e.FileName,
		FileLineNum:      int32(e.FileLineNum),
		ApplicationName:  e.ApplicationName,
		BackendType:      e.BackendType,
		LeaderPID:        int32(e.LeaderPid),
		QueryID:          e.QueryID,
		Backtrace:        e.Backtrace,
	}
	if !e.SessionStart.IsZero() {
		t := e.SessionStart
		r.SessionStart = &t
	}
	return r, nil
}

// attachParsed populates the matching structured sub-record on r and,
// unless keepMessage is true, clears r.Message (written as NULL in Parquet)
// to avoid duplicating the parsed payload.
func attachParsed(r *row, e pglog.Entry, keepMessage bool) {
	parsed := false
	switch {
	case func() bool {
		if a, ok := pgaudit.Parse(e); ok {
			r.PGAudit = &pgauditRow{
				AuditType:      a.AuditType,
				StatementID:    a.StatementID,
				SubstatementID: a.SubstatementID,
				Class:          a.Class,
				Command:        a.Command,
				ObjectType:     a.ObjectType,
				ObjectName:     a.ObjectName,
				Statement:      a.Statement,
				Parameter:      a.Parameter,
				Rows:           a.Rows,
			}
			return true
		}
		return false
	}():
		parsed = true
	case func() bool {
		if ax, ok := autoexplain.Parse(e); ok {
			r.AutoExplain = &autoexplainRow{
				DurationUS:      ax.Duration.Microseconds(),
				Format:          ax.Format,
				QueryText:       ax.QueryText,
				QueryParameters: ax.QueryParameters,
				Plan:            ax.Plan,
			}
			return true
		}
		return false
	}():
		parsed = true
	case func() bool {
		if st, ok := statement.Parse(e); ok {
			sr := &statementRow{
				Kind:          st.Kind,
				DurationUS:    durationMicros(st.Duration),
				StatementName: st.StatementName,
				PortalName:    st.PortalName,
				SQL:           st.SQL,
				ParametersRaw: st.ParametersRaw,
			}
			if len(st.Parameters) > 0 {
				sr.Parameters = make([]statementParam, len(st.Parameters))
				for i, p := range st.Parameters {
					sr.Parameters[i] = statementParam{
						Name:  p.Name,
						Value: p.Value,
						Null:  p.Null,
					}
				}
			}
			r.StatementLog = sr
			return true
		}
		return false
	}():
		parsed = true
	default:
		if c, ok := connection.Parse(e); ok {
			cr := &connectionRow{
				Event:            c.Event,
				User:             c.User,
				Dbname:           c.Dbname,
				RemoteHost:       c.RemoteHost,
				ApplicationName:  c.ApplicationName,
				Identity:         c.Identity,
				AuthMethod:       c.AuthMethod,
				HBAFile:          c.HBAFile,
				SSL:              c.SSL,
				SSLProtocol:      c.SSLProtocol,
				SSLCipher:        c.SSLCipher,
				GSS:              c.GSS,
				GSSAuthenticated: c.GSSAuthenticated,
				GSSEncrypted:     c.GSSEncrypted,
				GSSDelegated:     c.GSSDelegated,
				GSSPrincipal:     c.GSSPrincipal,
				SessionTimeUS:    durationMicros(c.SessionTime),
				SetupTotalUS:     durationMicros(c.SetupTotal),
				ForkTimeUS:       durationMicros(c.ForkTime),
				AuthTimeUS:       durationMicros(c.AuthTime),
			}
			if c.RemotePort >= 0 && c.RemotePort <= math.MaxUint16 {
				cr.RemotePort = uint16(c.RemotePort)
			}
			if c.HBALine >= 0 && c.HBALine <= math.MaxInt32 {
				cr.HBALine = int32(c.HBALine)
			}
			if c.SSLBits >= 0 && c.SSLBits <= math.MaxInt32 {
				cr.SSLBits = int32(c.SSLBits)
			}
			r.Connection = cr
			parsed = true
		}
	}
	if parsed && !keepMessage {
		r.Message = ""
	}
}

func durationMicros(d *time.Duration) *int64 {
	if d == nil {
		return nil
	}
	us := d.Microseconds()
	return &us
}

// repairUTF8 replaces each run of bytes in e's strings that is not valid
// UTF-8 with U+FFFD, reporting whether there were any.
func repairUTF8(e *pglog.Entry) bool {
	repaired := false
	for _, f := range []*string{
		&e.User, &e.Dbname, &e.RemoteHost, &e.SessionID, &e.PS, &e.VXID,
		&e.ErrorSeverity, &e.StateCode, &e.Message, &e.Detail, &e.Hint,
		&e.InternalQuery, &e.Context, &e.Statement, &e.FuncName, &e.FileName,
		&e.ApplicationName, &e.BackendType, &e.Backtrace,
	} {
		if !utf8.ValidString(*f) {
			*f = strings.ToValidUTF8(*f, "\uFFFD")
			repaired = true
		}
	}
	return repaired
}
