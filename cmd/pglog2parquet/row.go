package main

import (
	"fmt"
	"math"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/bored-engineer/pglog"
	"github.com/bored-engineer/pglog/pgaudit"
)

// Keep the on-disk schema independent of Go's platform-dependent int width.
type row struct {
	LogFile          string     `parquet:"log_file,dict"`
	LogLine          int64      `parquet:"log_line,delta"`
	Timestamp        time.Time  `parquet:"timestamp,timestamp(millisecond:utc),delta"`
	User             string     `parquet:"user,optional,dict"`
	Dbname           string     `parquet:"dbname,optional,dict"`
	PID              int32      `parquet:"pid,dict"`
	RemoteHost       string     `parquet:"remote_host,optional,dict"`
	RemotePort       uint16     `parquet:"remote_port,optional"`
	SessionID        string     `parquet:"session_id,optional,dict"`
	LineNum          int64      `parquet:"line_num,optional,delta"`
	PS               string     `parquet:"ps,optional,dict"`
	SessionStart     *time.Time `parquet:"session_start,timestamp(millisecond:utc),dict"`
	VXID             string     `parquet:"vxid,optional"`
	TXID             uint32     `parquet:"txid,optional"`
	ErrorSeverity    string     `parquet:"error_severity,optional,dict"`
	StateCode        string     `parquet:"state_code,optional,dict"`
	Message          string     `parquet:"message,optional"`
	Detail           string     `parquet:"detail,optional"`
	Hint             string     `parquet:"hint,optional"`
	InternalQuery    string     `parquet:"internal_query,optional"`
	InternalPosition int32      `parquet:"internal_position,optional"`
	Context          string     `parquet:"context,optional"`
	Statement        string     `parquet:"statement,optional"`
	CursorPosition   int32      `parquet:"cursor_position,optional"`
	FuncName         string     `parquet:"func_name,optional,dict"`
	FileName         string     `parquet:"file_name,optional,dict"`
	FileLineNum      int32      `parquet:"file_line_num,optional"`
	ApplicationName  string     `parquet:"application_name,optional,dict"`
	BackendType      string     `parquet:"backend_type,optional,dict"`
	LeaderPID        int32      `parquet:"leader_pid,optional"`
	QueryID          int64      `parquet:"query_id,optional"`
	Backtrace        string     `parquet:"backtrace,optional"`
}

type auditRow struct {
	LogFile         string    `parquet:"log_file,dict"`
	LogLine         int64     `parquet:"log_line,delta"`
	Timestamp       time.Time `parquet:"timestamp,timestamp(millisecond:utc),delta"`
	User            string    `parquet:"user,optional,dict"`
	Dbname          string    `parquet:"dbname,optional,dict"`
	PID             int32     `parquet:"pid,dict"`
	RemoteHost      string    `parquet:"remote_host,optional,dict"`
	RemotePort      uint16    `parquet:"remote_port,optional"`
	SessionID       string    `parquet:"session_id,optional,dict"`
	ApplicationName string    `parquet:"application_name,optional,dict"`
	LineNum         int64     `parquet:"line_num,optional,delta"`
	TXID            uint32    `parquet:"txid,optional"`
	QueryID         int64     `parquet:"query_id,optional"`
	AuditType       string    `parquet:"audit_type,dict"`
	StatementID     int64     `parquet:"statement_id,delta"`
	SubstatementID  int64     `parquet:"substatement_id,delta"`
	Class           string    `parquet:"class,dict"`
	Command         string    `parquet:"command,dict"`
	ObjectType      string    `parquet:"object_type,optional,dict"`
	ObjectName      string    `parquet:"object_name,optional,dict"`
	Statement       string    `parquet:"statement"`
	Parameter       string    `parquet:"parameter"`
	Rows            *int64    `parquet:"rows"`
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

func makeAuditRow(r row, a pgaudit.Entry) auditRow {
	return auditRow{
		LogFile:         r.LogFile,
		LogLine:         r.LogLine,
		Timestamp:       r.Timestamp,
		User:            r.User,
		Dbname:          r.Dbname,
		PID:             r.PID,
		RemoteHost:      r.RemoteHost,
		RemotePort:      r.RemotePort,
		SessionID:       r.SessionID,
		ApplicationName: r.ApplicationName,
		LineNum:         r.LineNum,
		TXID:            r.TXID,
		QueryID:         r.QueryID,
		AuditType:       a.AuditType,
		StatementID:     a.StatementID,
		SubstatementID:  a.SubstatementID,
		Class:           a.Class,
		Command:         a.Command,
		ObjectType:      a.ObjectType,
		ObjectName:      a.ObjectName,
		Statement:       a.Statement,
		Parameter:       a.Parameter,
		Rows:            a.Rows,
	}
}
