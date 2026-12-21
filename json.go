package pglog

import (
	"encoding/json"
	"fmt"
	"io"
	"time"
)

// JSONScanner is a [Scanner] that reads PostgreSQL logs in the "jsonlog"
// log_destination format.
//
// See: https://www.postgresql.org/docs/18/runtime-config-logging.html#RUNTIME-CONFIG-LOGGING-JSONLOG
type JSONScanner struct {
	dec   *json.Decoder
	entry Entry
	err   error
}

var _ Scanner = (*JSONScanner)(nil)

// NewJSONScanner returns a [JSONScanner] reading from r.
func NewJSONScanner(r io.Reader) *JSONScanner {
	s := new(JSONScanner)
	s.Reset(r)
	return s
}

// Reset implements [Scanner].
func (s *JSONScanner) Reset(r io.Reader) {
	s.dec = json.NewDecoder(r)
	s.entry = Entry{}
	s.err = nil
}

// Scan implements [Scanner].
func (s *JSONScanner) Scan() bool {
	if s.err != nil {
		return false
	}
	offset := s.dec.InputOffset()
	var entry Entry
	if err := s.dec.Decode(&entry); err == io.EOF {
		return false
	} else if err != nil {
		s.err = fmt.Errorf("failed to decode JSON log entry at byte offset %d: %w", offset, err)
		return false
	}
	if entry.Timestamp.IsZero() {
		s.err = fmt.Errorf("JSON log entry at byte offset %d has no timestamp", offset)
		return false
	}
	s.entry = entry
	return true
}

// Entry implements [Scanner].
func (s *JSONScanner) Entry() Entry {
	return s.entry
}

// Error implements [Scanner].
func (s *JSONScanner) Error() error {
	return s.err
}

// jsonEntry mirrors Entry but with string timestamp fields, matching the
// literal representation used by the jsonlog format.
type jsonEntry struct {
	Timestamp    string `json:"timestamp"`
	SessionStart string `json:"session_start,omitempty"`

	User             string `json:"user,omitempty"`
	Dbname           string `json:"dbname,omitempty"`
	Pid              int    `json:"pid"`
	RemoteHost       string `json:"remote_host,omitempty"`
	RemotePort       int    `json:"remote_port,omitempty"`
	SessionID        string `json:"session_id,omitempty"`
	LineNum          int64  `json:"line_num,omitempty"`
	PS               string `json:"ps,omitempty"`
	VXID             string `json:"vxid,omitempty"`
	TXID             int64  `json:"txid,omitempty"`
	ErrorSeverity    string `json:"error_severity,omitempty"`
	StateCode        string `json:"state_code,omitempty"`
	Message          string `json:"message,omitempty"`
	Detail           string `json:"detail,omitempty"`
	Hint             string `json:"hint,omitempty"`
	InternalQuery    string `json:"internal_query,omitempty"`
	InternalPosition int    `json:"internal_position,omitempty"`
	Context          string `json:"context,omitempty"`
	Statement        string `json:"statement,omitempty"`
	CursorPosition   int    `json:"cursor_position,omitempty"`
	FuncName         string `json:"func_name,omitempty"`
	FileName         string `json:"file_name,omitempty"`
	FileLineNum      int    `json:"file_line_num,omitempty"`
	ApplicationName  string `json:"application_name,omitempty"`
	BackendType      string `json:"backend_type,omitempty"`
	LeaderPid        int    `json:"leader_pid,omitempty"`
	QueryID          int64  `json:"query_id,omitempty"`
}

// UnmarshalJSON implements [json.Unmarshaler], converting the jsonlog
// format's plain-text timestamp fields into [time.Time] values.
func (e *Entry) UnmarshalJSON(data []byte) error {
	var je jsonEntry
	if err := json.Unmarshal(data, &je); err != nil {
		return err
	}

	timestamp, err := parseTimestamp(je.Timestamp)
	if err != nil {
		return fmt.Errorf("timestamp: %w", err)
	}
	sessionStart, err := parseTimestamp(je.SessionStart)
	if err != nil {
		return fmt.Errorf("session_start: %w", err)
	}

	// jsonlog omits state_code for successful completion, which csvlog
	// and %e write as "00000".
	stateCode := je.StateCode
	if stateCode == "" {
		stateCode = "00000"
	}

	*e = Entry{
		Timestamp:        timestamp,
		User:             je.User,
		Dbname:           je.Dbname,
		Pid:              je.Pid,
		RemoteHost:       je.RemoteHost,
		RemotePort:       je.RemotePort,
		SessionID:        je.SessionID,
		LineNum:          je.LineNum,
		PS:               je.PS,
		SessionStart:     sessionStart,
		VXID:             je.VXID,
		TXID:             je.TXID,
		ErrorSeverity:    je.ErrorSeverity,
		StateCode:        stateCode,
		Message:          je.Message,
		Detail:           je.Detail,
		Hint:             je.Hint,
		InternalQuery:    je.InternalQuery,
		InternalPosition: je.InternalPosition,
		Context:          je.Context,
		Statement:        je.Statement,
		CursorPosition:   je.CursorPosition,
		FuncName:         je.FuncName,
		FileName:         je.FileName,
		FileLineNum:      je.FileLineNum,
		ApplicationName:  je.ApplicationName,
		BackendType:      je.BackendType,
		LeaderPid:        je.LeaderPid,
		QueryID:          je.QueryID,
	}
	return nil
}

// MarshalJSON implements [json.Marshaler], writing e in the jsonlog format
// that [Entry.UnmarshalJSON] reads. Timestamps are written in UTC.
func (e Entry) MarshalJSON() ([]byte, error) {
	je := jsonEntry{
		Timestamp:        formatTimestamp(e.Timestamp, "2006-01-02 15:04:05.000"),
		SessionStart:     formatTimestamp(e.SessionStart, "2006-01-02 15:04:05"),
		User:             e.User,
		Dbname:           e.Dbname,
		Pid:              e.Pid,
		RemoteHost:       e.RemoteHost,
		RemotePort:       e.RemotePort,
		SessionID:        e.SessionID,
		LineNum:          e.LineNum,
		PS:               e.PS,
		VXID:             e.VXID,
		TXID:             e.TXID,
		ErrorSeverity:    e.ErrorSeverity,
		StateCode:        jsonStateCode(e.StateCode),
		Message:          e.Message,
		Detail:           e.Detail,
		Hint:             e.Hint,
		InternalQuery:    e.InternalQuery,
		InternalPosition: e.InternalPosition,
		Context:          e.Context,
		Statement:        e.Statement,
		CursorPosition:   e.CursorPosition,
		FuncName:         e.FuncName,
		FileName:         e.FileName,
		FileLineNum:      e.FileLineNum,
		ApplicationName:  e.ApplicationName,
		BackendType:      e.BackendType,
		LeaderPid:        e.LeaderPid,
		QueryID:          e.QueryID,
	}
	return json.Marshal(je)
}

// jsonStateCode omits the successful-completion SQLSTATE, as PostgreSQL
// does.
func jsonStateCode(code string) string {
	if code == "00000" {
		return ""
	}
	return code
}

// formatTimestamp formats t in UTC as PostgreSQL does, or returns "" for the
// zero time.
func formatTimestamp(t time.Time, layout string) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(layout) + " UTC"
}
