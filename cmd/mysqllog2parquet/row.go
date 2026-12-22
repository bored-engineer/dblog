package main

import (
	"time"

	"github.com/bored-engineer/mysqllog"
)

type errorRecord struct {
	Timestamp  time.Time `parquet:"timestamp,optional,timestamp(microsecond:utc)"`
	ThreadID   string    `parquet:"thread_id,optional"`
	Severity   string    `parquet:"severity,optional,dict"`
	Code       string    `parquet:"error_code,optional,dict"`
	Component  string    `parquet:"component,optional,dict"`
	UserHost   string    `parquet:"user_host,optional"`
	Message    string    `parquet:"message,optional"`
	Raw        string    `parquet:"raw,optional"`
	ErrSymbol  string    `parquet:"err_symbol,optional,dict"`
	SQLState   string    `parquet:"sql_state,optional,dict"`
	SourceFile string    `parquet:"source_file,optional,dict"`
	SourceLine *int32    `parquet:"source_line"`
	Function   string    `parquet:"function,optional,dict"`
	Priority   *int32    `parquet:"prio"`
	File       string    `parquet:"log_file,dict"`
	Line       int64     `parquet:"log_line,delta"`
}

func makeErrorRecord(e mysqllog.Entry, file string, line int64) errorRecord {
	return errorRecord{
		Timestamp:  e.Timestamp,
		ThreadID:   e.ThreadID,
		Severity:   e.Severity,
		Code:       e.Code,
		Component:  e.Component,
		UserHost:   e.UserHost,
		Message:    e.Message,
		Raw:        e.Raw,
		ErrSymbol:  e.ErrSymbol,
		SQLState:   e.SQLState,
		SourceFile: e.SourceFile,
		SourceLine: e.SourceLine,
		Function:   e.Function,
		Priority:   e.Priority,
		File:       file,
		Line:       line,
	}
}

type generalRecord struct {
	Timestamp time.Time `parquet:"timestamp,optional,timestamp(microsecond:utc)"`
	ThreadID  string    `parquet:"thread_id,optional"`
	Command   string    `parquet:"command,optional,dict"`
	Message   string    `parquet:"message,optional"`
	Raw       string    `parquet:"raw,optional"`
	File      string    `parquet:"log_file,dict"`
	Line      int64     `parquet:"log_line,delta"`
}

func makeGeneralRecord(e mysqllog.Entry, file string, line int64) generalRecord {
	return generalRecord{
		Timestamp: e.Timestamp,
		ThreadID:  e.ThreadID,
		Command:   e.Command,
		Message:   e.Message,
		Raw:       e.Raw,
		File:      file,
		Line:      line,
	}
}

type slowRecord struct {
	Timestamp            time.Time `parquet:"timestamp,optional,timestamp(microsecond:utc)"`
	ThreadID             string    `parquet:"thread_id,optional"`
	Command              string    `parquet:"command,optional,dict"`
	UserHost             string    `parquet:"user_host,optional"`
	QueryTimeUS          *int64    `parquet:"query_time_us"`
	LockTimeUS           *int64    `parquet:"lock_time_us"`
	RowsSent             *int64    `parquet:"rows_sent"`
	RowsExamined         *int64    `parquet:"rows_examined"`
	Database             string    `parquet:"database,optional,dict"`
	Errno                *int32    `parquet:"errno"`
	Killed               *int32    `parquet:"killed"`
	BytesReceived        *int64    `parquet:"bytes_received"`
	BytesSent            *int64    `parquet:"bytes_sent"`
	CreatedTmpTables     *int64    `parquet:"created_tmp_tables"`
	CreatedTmpDiskTables *int64    `parquet:"created_tmp_disk_tables"`
	StartTime            time.Time `parquet:"start_time,optional,timestamp(microsecond:utc)"`
	EndTime              time.Time `parquet:"end_time,optional,timestamp(microsecond:utc)"`
	Message              string    `parquet:"message,optional"`
	Raw                  string    `parquet:"raw,optional"`
	File                 string    `parquet:"log_file,dict"`
	Line                 int64     `parquet:"log_line,delta"`
}

func makeSlowRecord(e mysqllog.Entry, file string, line int64) slowRecord {
	return slowRecord{
		Timestamp:            e.Timestamp,
		ThreadID:             e.ThreadID,
		Command:              e.Command,
		UserHost:             e.UserHost,
		QueryTimeUS:          e.QueryTimeUS,
		LockTimeUS:           e.LockTimeUS,
		RowsSent:             e.RowsSent,
		RowsExamined:         e.RowsExamined,
		Database:             e.Database,
		Errno:                e.Errno,
		Killed:               e.Killed,
		BytesReceived:        e.BytesReceived,
		BytesSent:            e.BytesSent,
		CreatedTmpTables:     e.CreatedTmpTables,
		CreatedTmpDiskTables: e.CreatedTmpDiskTables,
		StartTime:            e.StartTime,
		EndTime:              e.EndTime,
		Message:              e.Message,
		Raw:                  e.Raw,
		File:                 file,
		Line:                 line,
	}
}

type auditRecord struct {
	Timestamp    time.Time `parquet:"timestamp,timestamp(microsecond:utc)"`
	ServerHost   string    `parquet:"server_host,dict"`
	Username     string    `parquet:"username,dict"`
	Host         string    `parquet:"host,dict"`
	ConnectionID int64     `parquet:"connection_id"`
	QueryID      int64     `parquet:"query_id"`
	Operation    string    `parquet:"operation,dict"`
	Database     string    `parquet:"database,dict"`
	Object       string    `parquet:"object"`
	ExtraFields  string    `parquet:"extra_fields,optional"`
	ReturnCode   int32     `parquet:"return_code"`
	Class        string    `parquet:"class,optional,dict"`
	SQLCommand   string    `parquet:"sql_command,optional,dict"`
	IP           string    `parquet:"ip,optional,dict"`
	OSUser       string    `parquet:"os_user,optional,dict"`
	ProxyUser    string    `parquet:"proxy_user,optional,dict"`
	File         string    `parquet:"log_file,dict"`
	Line         int64     `parquet:"log_line,delta"`
}

func makeAuditRecord(e mysqllog.AuditEntry, file string, line int64) auditRecord {
	return auditRecord{
		Timestamp:    e.Timestamp,
		ServerHost:   e.ServerHost,
		Username:     e.Username,
		Host:         e.Host,
		ConnectionID: e.ConnectionID,
		QueryID:      e.QueryID,
		Operation:    e.Operation,
		Database:     e.Database,
		Object:       e.Object,
		ExtraFields:  e.ExtraFields,
		ReturnCode:   e.ReturnCode,
		Class:        e.Class,
		SQLCommand:   e.SQLCommand,
		IP:           e.IP,
		OSUser:       e.OSUser,
		ProxyUser:    e.ProxyUser,
		File:         file,
		Line:         line,
	}
}
