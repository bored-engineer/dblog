// Package pgaudit decodes the CSV payload inside a PostgreSQL log message.
// https://github.com/pgaudit/pgaudit#format
package pgaudit

import (
	"encoding/csv"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/bored-engineer/pglog"
)

// Entry combines session context with pgAudit's nine fields and optional
// log_rows counter. Parameter retains the inner CSV or the pgAudit sentinel.
type Entry struct {
	Timestamp       time.Time `parquet:"timestamp"`
	User            string    `parquet:"user,optional"`
	Dbname          string    `parquet:"dbname,optional"`
	Pid             int       `parquet:"pid"`
	RemoteHost      string    `parquet:"remote_host,optional"`
	RemotePort      int       `parquet:"remote_port,optional"`
	SessionID       string    `parquet:"session_id,optional"`
	ApplicationName string    `parquet:"application_name,optional"`
	AuditType       string    `parquet:"audit_type"`
	StatementID     int64     `parquet:"statement_id"`
	SubstatementID  int64     `parquet:"substatement_id"`
	Class           string    `parquet:"class"`
	Command         string    `parquet:"command"`
	ObjectType      string    `parquet:"object_type,optional"`
	ObjectName      string    `parquet:"object_name,optional"`
	Statement       string    `parquet:"statement"`
	Parameter       string    `parquet:"parameter"`
	Rows            *int64    `parquet:"rows,optional"`
}

// Parse returns false for ordinary messages and malformed audit records.
// The caller retains those in the original PostgreSQL stream.
func Parse(pg pglog.Entry, text bool) (Entry, bool) {
	payload, ok := strings.CutPrefix(strings.TrimLeft(pg.Message, " \t"), "AUDIT: ")
	if !ok || (!strings.HasPrefix(payload, "SESSION,") && !strings.HasPrefix(payload, "OBJECT,")) {
		return Entry{}, false
	}
	if text {
		// PostgreSQL stderr inserts one additional tab after each newline.
		payload = strings.ReplaceAll(payload, "\n\t", "\n")
	}
	r := csv.NewReader(strings.NewReader(payload))
	fields, err := r.Read()
	if err != nil || (len(fields) != 9 && len(fields) != 10) || fields[3] == "" || fields[4] == "" {
		return Entry{}, false
	}
	if _, err := r.Read(); err != io.EOF {
		return Entry{}, false
	}
	id, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil || id < 0 {
		return Entry{}, false
	}
	sub, err := strconv.ParseInt(fields[2], 10, 64)
	if err != nil || sub < 0 {
		return Entry{}, false
	}
	e := Entry{
		Timestamp: pg.Timestamp, User: pg.User, Dbname: pg.Dbname, Pid: pg.Pid,
		RemoteHost: pg.RemoteHost, RemotePort: pg.RemotePort, SessionID: pg.SessionID, ApplicationName: pg.ApplicationName,
		AuditType: fields[0], StatementID: id, SubstatementID: sub, Class: fields[3], Command: fields[4],
		ObjectType: fields[5], ObjectName: fields[6], Statement: fields[7], Parameter: fields[8],
	}
	if len(fields) == 10 {
		n, err := strconv.ParseInt(fields[9], 10, 64)
		if err != nil || n < 0 {
			return Entry{}, false
		}
		e.Rows = &n
	}
	return e, true
}
