package postgres

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/bored-engineer/dblog/internal/cloudlog"
)

// NewCloudNativePGScanner returns a [CloudScanner] for CloudNativePG
// container logs, which hold csvlog columns under "record".
func NewCloudNativePGScanner(r io.Reader) *CloudScanner {
	return newCloudScanner(r, cloudSource{cloudlog.CloudNativePG, (*CloudScanner).decodeCloudNativePG}, nil)
}

func (s *CloudScanner) decodeCloudNativePG(rec *cloudlog.Record) (bool, error) {
	var record map[string]json.RawMessage
	if json.Unmarshal(rec.Fields["record"], &record) != nil || record["log_time"] == nil {
		return false, nil
	}
	e, err := s.decodeRecord(record)
	if err != nil {
		return false, err
	}
	e.Repaired = rec.Repaired
	e.Source = newSource(rec.Source())
	s.push(e, rec.Line)
	return true, nil
}

// cloudColumns are CloudNativePG's names for the csvlog columns.
var cloudColumns = [csvNumColumns]string{
	"log_time", "user_name", "database_name", "process_id", "connection_from",
	"session_id", "session_line_num", "command_tag", "session_start_time",
	"virtual_transaction_id", "transaction_id", "error_severity",
	"sql_state_code", "message", "detail", "hint", "internal_query",
	"internal_query_pos", "context", "query", "query_pos", "location",
	"application_name", "backend_type", "leader_pid", "query_id",
}

// auditColumns are CloudNativePG's names for the pgAudit fields.
var auditColumns = [...]string{
	"audit_type", "statement_id", "substatement_id", "class", "command",
	"object_type", "object_name", "statement", "parameter",
}

func (s *CloudScanner) decodeRecord(record map[string]json.RawMessage) (Entry, error) {
	columns := make([]string, csvNumColumns)
	for i, name := range cloudColumns {
		v, err := recordValue(record, name)
		if err != nil {
			return Entry{}, err
		}
		columns[i] = v
	}
	// CloudNativePG moves pgAudit messages into an object of their own.
	var audit map[string]json.RawMessage
	if raw := record["audit"]; raw != nil && string(raw) != "null" {
		if err := json.Unmarshal(raw, &audit); err != nil {
			return Entry{}, fmt.Errorf("record.audit: %w", err)
		}
		if columns[csvMessage] != "" {
			return Entry{}, errors.New("record has both message and audit")
		}
		for _, name := range []string{"audit_type", "statement_id", "substatement_id", "class", "command"} {
			if v, ok := cloudlog.String(audit[name]); !ok || v == "" {
				return Entry{}, fmt.Errorf("record.audit: missing or invalid %s", name)
			}
		}
		names := auditColumns[:]
		if audit["rows"] != nil && string(audit["rows"]) != "null" {
			names = append(names[:len(names):len(names)], "rows")
		}
		values := make([]string, len(names))
		for i, name := range names {
			v, err := recordValue(audit, name)
			if err != nil {
				return Entry{}, fmt.Errorf("record.audit: %w", err)
			}
			values[i] = v
		}
		columns[csvMessage] = auditMessage(values)
	} else if raw, ok := record["message"]; ok {
		if _, ok := cloudlog.String(raw); !ok {
			return Entry{}, errors.New("record has neither message nor audit")
		}
	} else if columns[csvProcessID] == "" || columns[csvErrorSeverity] == "" {
		// CloudNativePG omits empty fields, so an empty message is absent.
		return Entry{}, errors.New("record has neither message nor audit")
	}
	e, err := parseCSVRecord(columns, s.Location)
	if err != nil {
		return Entry{}, err
	}
	return *e, nil
}

// auditMessage formats fields the way pgAudit writes them.
func auditMessage(values []string) string {
	var message strings.Builder
	message.WriteString("AUDIT: ")
	for i, v := range values {
		if strings.ContainsAny(v, ",\"\r\n") {
			v = `"` + strings.ReplaceAll(v, `"`, `""`) + `"`
		}
		if i > 0 {
			message.WriteByte(',')
		}
		message.WriteString(v)
	}
	return message.String()
}
