package pglog

import (
	"encoding/json"
	"fmt"
	"io"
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
	var entry Entry
	if err := s.dec.Decode(&entry); err == io.EOF {
		return false
	} else if err != nil {
		s.err = fmt.Errorf("failed to decode JSON log entry: %w", err)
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
	SessionStart string `json:"session_start"`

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

	timestamp, err := parseTimestamp(je.Timestamp, timestampLayout)
	if err != nil {
		return err
	}
	sessionStart, err := parseTimestamp(je.SessionStart, timestampLayoutNoMS)
	if err != nil {
		return err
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
		StateCode:        je.StateCode,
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
