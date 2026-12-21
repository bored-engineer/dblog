// Package pgaudit decodes the CSV payload inside a PostgreSQL log message.
// https://github.com/pgaudit/pgaudit#format
package pgaudit

import (
	"strconv"
	"strings"
	"time"

	"github.com/bored-engineer/pglog"
	"github.com/bored-engineer/pglog/internal/pgcsv"
)

// Entry combines session context with pgAudit's nine fields and optional
// log_rows counter. Parameter retains the inner CSV or the pgAudit sentinel.
type Entry struct {
	Timestamp       time.Time
	User            string
	Dbname          string
	Pid             int
	RemoteHost      string
	RemotePort      int
	SessionID       string
	ApplicationName string
	AuditType       string
	StatementID     int64
	SubstatementID  int64
	Class           string
	Command         string
	ObjectType      string
	ObjectName      string
	Statement       string
	Parameter       string
	// Rows is set when pgaudit.log_rows is enabled.
	Rows *int64
}

// Parse returns false for ordinary messages and malformed audit records.
// The caller retains those in the original PostgreSQL stream. It accepts
// entries from any of the pglog scanners; the text scanner already removes
// the tab PostgreSQL adds to each continuation line.
func Parse(pg pglog.Entry) (Entry, bool) {
	payload, ok := strings.CutPrefix(strings.TrimLeft(pg.Message, " \t"), "AUDIT: ")
	if !ok || (!strings.HasPrefix(payload, "SESSION,") && !strings.HasPrefix(payload, "OBJECT,")) {
		return Entry{}, false
	}
	// pgAudit quotes a field only when it holds a comma, quote, line feed
	// or carriage return; quoted fields keep their carriage returns.
	fields, err := pgcsv.Split(payload)
	if err != nil || (len(fields) != 9 && len(fields) != 10) || fields[3] == "" || fields[4] == "" {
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
