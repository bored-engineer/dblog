// Package pglog parses PostgreSQL server logs emitted in the jsonlog,
// csvlog and stderr (text) log formats into a common [Entry] representation.
//
// Timestamps are returned in UTC. Only UTC and numeric zone abbreviations
// such as "-03" can be interpreted; other abbreviations produce an
// [UnsupportedZoneError], so set log_timezone = 'UTC'.
//
// Values keep the bytes PostgreSQL wrote, carriage returns and any bytes
// that are not valid UTF-8 included, as a database whose encoding is not
// UTF-8 may produce. A file written by PostgreSQL on Windows, where every
// line ends with CRLF, is read as if it ended lines with a line feed.
//
// See: https://www.postgresql.org/docs/18/runtime-config-logging.html#RUNTIME-CONFIG-LOGGING-JSONLOG
package pglog

import "time"

// Entry represents a single log entry as described by the jsonlog format,
// which is a superset of the fields available in the csvlog and text formats.
// Zero values mean a field was absent. Its JSON encoding is the jsonlog
// format; see [Entry.MarshalJSON].
type Entry struct {
	// Timestamp is the time the log entry was generated, with millisecond precision.
	Timestamp time.Time
	// User is the name of the database user, if any.
	User string
	// Dbname is the name of the database, if any.
	Dbname string
	// Pid is the process ID of the backend that produced this entry.
	Pid int
	// RemoteHost is the client host name or IP address, if any.
	RemoteHost string
	// RemotePort is the client port number, if any.
	RemotePort int
	// SessionID is the session ID, formatted as a hexadecimal backend start
	// time followed by the process ID.
	SessionID string
	// LineNum is the line number within the session, starting at 1. In
	// csvlog and jsonlog it counts entries; the stderr %l escape counts
	// every prefixed line, including DETAIL, STATEMENT and similar lines,
	// so the two numberings differ for the same session.
	LineNum int64
	// PS is the current process's ps display, without the application name.
	PS string
	// SessionStart is the time the backend session started.
	SessionStart time.Time
	// VXID is the virtual transaction ID.
	VXID string
	// TXID is the regular (permanent) transaction ID.
	TXID int64
	// ErrorSeverity is the severity of the entry, such as LOG or ERROR.
	ErrorSeverity string
	// StateCode is the SQLSTATE code for the entry.
	StateCode string
	// Message is the log message itself.
	Message string
	// Detail is additional detail about the message, if any.
	Detail string
	// Hint is a hint for resolving the condition, if any.
	Hint string
	// InternalQuery is the internally-generated query that led to this entry, if any.
	InternalQuery string
	// InternalPosition is the cursor index into InternalQuery.
	InternalPosition int
	// Context is a stack of the contexts in which the entry occurred, if any.
	Context string
	// Statement is the client-supplied query string, if any.
	Statement string
	// CursorPosition is the cursor index into Statement.
	CursorPosition int
	// FuncName is the name of the source function that produced this entry, if any.
	FuncName string
	// FileName is the name of the source file that produced this entry, if any.
	FileName string
	// FileLineNum is the line number of the source file that produced this entry.
	FileLineNum int
	// ApplicationName is the name of the client application, if any.
	ApplicationName string
	// BackendType is the type of backend that produced this entry, such as "client backend".
	BackendType string
	// LeaderPid is the process ID of the parallel group leader, if this backend is a parallel worker.
	LeaderPid int
	// QueryID is the query identifier, if any.
	QueryID int64
	// Backtrace is the stack trace PostgreSQL logs when backtrace_functions
	// names the function that raised the error, one frame per line. Only
	// the stderr format records it.
	Backtrace string
}
