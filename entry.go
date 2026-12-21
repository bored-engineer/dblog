// Package pglog parses PostgreSQL server logs emitted in the jsonlog,
// csvlog and stderr (text) log formats into a common [Entry] representation.
//
// See: https://www.postgresql.org/docs/18/runtime-config-logging.html#RUNTIME-CONFIG-LOGGING-JSONLOG
package pglog

import "time"

// Entry represents a single log entry as described by the jsonlog format,
// which is a superset of the fields available in the csvlog and text formats.
type Entry struct {
	// Timestamp is the time the log entry was generated, with millisecond precision.
	Timestamp time.Time `json:"timestamp" parquet:"timestamp,timestamp(millisecond)"`
	// User is the name of the database user, if any.
	User string `json:"user,omitempty" parquet:"user,optional"`
	// Dbname is the name of the database, if any.
	Dbname string `json:"dbname,omitempty" parquet:"dbname,optional"`
	// Pid is the process ID of the backend that produced this entry.
	Pid int `json:"pid" parquet:"pid"`
	// RemoteHost is the client host name or IP address, if any.
	RemoteHost string `json:"remote_host,omitempty" parquet:"remote_host,optional"`
	// RemotePort is the client port number, if any.
	RemotePort int `json:"remote_port,omitempty" parquet:"remote_port,optional"`
	// SessionID is the session ID, formatted as a hexadecimal backend start
	// time followed by the process ID.
	SessionID string `json:"session_id,omitempty" parquet:"session_id,optional"`
	// LineNum is the line number within the session, starting at 1.
	LineNum int64 `json:"line_num,omitempty" parquet:"line_num,optional"`
	// PS is the current process's ps display, without the application name.
	PS string `json:"ps,omitempty" parquet:"ps,optional"`
	// SessionStart is the time the backend session started.
	SessionStart time.Time `json:"session_start,omitempty" parquet:"session_start,optional,timestamp(millisecond)"`
	// VXID is the virtual transaction ID.
	VXID string `json:"vxid,omitempty" parquet:"vxid,optional"`
	// TXID is the regular (permanent) transaction ID.
	TXID int64 `json:"txid,omitempty" parquet:"txid,optional"`
	// ErrorSeverity is the severity of the entry, such as LOG or ERROR.
	ErrorSeverity string `json:"error_severity,omitempty" parquet:"error_severity,optional,enum"`
	// StateCode is the SQLSTATE code for the entry.
	StateCode string `json:"state_code,omitempty" parquet:"state_code,optional"`
	// Message is the log message itself.
	Message string `json:"message,omitempty" parquet:"message,optional"`
	// Detail is additional detail about the message, if any.
	Detail string `json:"detail,omitempty" parquet:"detail,optional"`
	// Hint is a hint for resolving the condition, if any.
	Hint string `json:"hint,omitempty" parquet:"hint,optional"`
	// InternalQuery is the internally-generated query that led to this entry, if any.
	InternalQuery string `json:"internal_query,omitempty" parquet:"internal_query,optional"`
	// InternalPosition is the cursor index into InternalQuery.
	InternalPosition int `json:"internal_position,omitempty" parquet:"internal_position,optional"`
	// Context is a stack of the contexts in which the entry occurred, if any.
	Context string `json:"context,omitempty" parquet:"context,optional"`
	// Statement is the client-supplied query string, if any.
	Statement string `json:"statement,omitempty" parquet:"statement,optional"`
	// CursorPosition is the cursor index into Statement.
	CursorPosition int `json:"cursor_position,omitempty" parquet:"cursor_position,optional"`
	// FuncName is the name of the source function that produced this entry, if any.
	FuncName string `json:"func_name,omitempty" parquet:"func_name,optional"`
	// FileName is the name of the source file that produced this entry, if any.
	FileName string `json:"file_name,omitempty" parquet:"file_name,optional"`
	// FileLineNum is the line number of the source file that produced this entry.
	FileLineNum int `json:"file_line_num,omitempty" parquet:"file_line_num,optional"`
	// ApplicationName is the name of the client application, if any.
	ApplicationName string `json:"application_name,omitempty" parquet:"application_name,optional"`
	// BackendType is the type of backend that produced this entry, such as "client backend".
	BackendType string `json:"backend_type,omitempty" parquet:"backend_type,optional,enum"`
	// LeaderPid is the process ID of the parallel group leader, if this backend is a parallel worker.
	LeaderPid int `json:"leader_pid,omitempty" parquet:"leader_pid,optional"`
	// QueryID is the query identifier, if any.
	QueryID int64 `json:"query_id,omitempty" parquet:"query_id,optional"`
}
