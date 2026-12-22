// Package pglog parses PostgreSQL stderr, csvlog and jsonlog records.
//
// Timestamps are converted to UTC. Use log_timezone = 'UTC' or a numeric
// offset, or set the scanner’s Location to resolve named abbreviations.
//
// Scanners normalize Windows line endings and preserve embedded carriage
// returns and invalid UTF-8 bytes.
package pglog

import "time"

// Entry holds one log record. Missing fields take their zero values.
// [Entry.MarshalJSON] writes PostgreSQL's jsonlog format.
type Entry struct {
	Timestamp        time.Time
	User             string
	Dbname           string
	Pid              int
	RemoteHost       string
	RemotePort       int
	SessionID        string
	LineNum          int64  // Session counter. Stderr %l counts prefixed lines, csvlog and jsonlog count entries.
	PS               string // Process title without the application name.
	SessionStart     time.Time
	VXID             string
	TXID             int64
	ErrorSeverity    string
	StateCode        string // SQLSTATE
	Message          string
	Detail           string
	Hint             string
	InternalQuery    string
	InternalPosition int
	Context          string
	Statement        string
	CursorPosition   int
	FuncName         string
	FileName         string
	FileLineNum      int
	ApplicationName  string
	BackendType      string
	LeaderPid        int
	QueryID          int64
	Backtrace        string // Stderr only.
}
