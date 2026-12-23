// Package postgres parses PostgreSQL stderr, csvlog and jsonlog records.
//
// Timestamps are converted to UTC. Use log_timezone = 'UTC' or a numeric
// offset, or set the scanner’s Location to resolve named abbreviations.
//
// Scanners normalize Windows line endings and preserve embedded carriage
// returns and invalid UTF-8 bytes.
package postgres

import "time"

// PostgreSQL log severity levels, always reported in English.
const (
	SeverityDebug   = "DEBUG"
	SeverityDebug1  = "DEBUG1"
	SeverityDebug2  = "DEBUG2"
	SeverityDebug3  = "DEBUG3"
	SeverityDebug4  = "DEBUG4"
	SeverityDebug5  = "DEBUG5"
	SeverityLog     = "LOG"
	SeverityInfo    = "INFO"
	SeverityNotice  = "NOTICE"
	SeverityWarning = "WARNING"
	SeverityError   = "ERROR"
	SeverityFatal   = "FATAL"
	SeverityPanic   = "PANIC"
)

// Entry holds one log record. Missing fields take their zero values.
// [Entry.MarshalJSON] writes PostgreSQL's jsonlog format.
type Entry struct {
	// Repaired reports unpaired Unicode surrogates replaced while decoding JSON.
	Repaired         bool
	Timestamp        time.Time
	User             string
	Dbname           string
	Pid              int32
	RemoteHost       string
	RemotePort       uint16
	SessionID        string
	LineNum          int64  // Session counter. Stderr %l counts prefixed lines, csvlog and jsonlog count entries.
	PS               string // Process title without the application name.
	SessionStart     time.Time
	VXID             string
	TXID             uint32
	ErrorSeverity    string
	StateCode        string // SQLSTATE
	Message          string
	Detail           string
	Hint             string
	InternalQuery    string
	InternalPosition int32
	Context          string
	Statement        string
	CursorPosition   int32
	FuncName         string
	FileName         string
	FileLineNum      int32
	ApplicationName  string
	BackendType      string
	LeaderPid        int32
	QueryID          int64
	Backtrace        string // Stderr only.
	LocalHost        string // Stderr (%L) only.
	// Source is set by [CloudScanner]. It is not part of the jsonlog format.
	Source *Source
}
