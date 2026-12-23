package mariadb

import (
	"errors"
	"io"
	"strings"
	"time"

	"github.com/bored-engineer/dblog/internal/cloudlog"
)

// NewAzureMonitorScanner returns a [CloudScanner] for the slow log that Azure
// Database for MySQL sends to Azure Monitor. It reads:
//
//   - The PT1H.json files a diagnostic setting writes to a storage account
//   - The messages it sends to Event Hubs, with an array of "records"
//   - Rows of the MySQLSlowLogs and AzureDiagnostics tables as JSON objects,
//     from az monitor log-analytics query or a data export rule
//
// Azure parses the log itself, so each entry's Timestamp is the time the query
// started and Raw is the JSON object.
func NewAzureMonitorScanner(r io.Reader) *CloudScanner {
	return newCloudScanner(r, cloudlog.AzureMonitor, SlowLog)
}

// NewAzureMonitorAuditScanner is like [NewAzureMonitorScanner] for the audit
// log and the MySQLAuditLogs table.
func NewAzureMonitorAuditScanner(r io.Reader) *CloudAuditScanner {
	return newCloudAuditScanner(r, cloudlog.AzureMonitor, (*CloudAuditScanner).decodeAzureMonitor)
}

func (s *CloudScanner) addAzureSlow(rec *cloudlog.Record) (bool, error) {
	seconds, ms := rec.Value("query_time"), rec.Value("querydurationms")
	if seconds == "" && ms == "" {
		return false, nil
	}
	start, err := cloudTime(rec.Value("start_time", "starttime"), rec.Time)
	if err != nil {
		return false, err
	}
	var n cloudNumbers
	duration := func(name, seconds, ms string) *int64 {
		if seconds == "" {
			us := n.int64(name, ms)
			if us != nil {
				*us *= 1000
			}
			return us
		}
		us := micros(seconds)
		if us == nil {
			// The slow_log table has columns of type TIME.
			if t, err := time.Parse("15:04:05", seconds); err == nil {
				v := t.Sub(t.Truncate(24 * time.Hour)).Microseconds()
				us = &v
			} else if n.err == nil {
				n.err = errors.New("invalid " + name)
			}
		}
		return us
	}
	e := Entry{
		Timestamp: start, StartTime: start, Stream: SlowLog, Raw: rec.Raw, Repaired: rec.Repaired,
		ThreadID:     rec.Value("thread_id", "threadid"),
		UserHost:     rec.Value("user_host", "host"),
		Database:     rec.Value("db"),
		Message:      rec.Value("sql_text", "sqltext"),
		QueryTimeUS:  duration("query time", seconds, ms),
		LockTimeUS:   duration("lock time", rec.Value("lock_time"), rec.Value("lockdurationms")),
		RowsSent:     n.int64("rows sent", rec.Value("rows_sent", "rowssent")),
		RowsExamined: n.int64("rows examined", rec.Value("rows_examined", "rowsexamined")),
	}
	if n.err != nil {
		return false, n.err
	}
	extra := make(map[string]string)
	for name, v := range map[string]string{
		"Last_insert_id": rec.Value("last_insert_id", "lastinsertid"),
		"Insert_id":      rec.Value("insert_id", "insertid"),
		"Server_id":      rec.Value("server_id", "serverid"),
	} {
		if v != "" && v != "0" {
			extra[name] = v
		}
	}
	e.Extra = cloudJSON(extra)
	e.Source = newSource(rec.Source())
	s.push(e, rec.Line)
	return true, nil
}

func (s *CloudAuditScanner) decodeAzureMonitor(rec *cloudlog.Record) (bool, error) {
	class, ok := strings.CutSuffix(rec.Value("event_class", "eventclass"), "_log")
	switch class {
	case "connection", "general", "table_access":
	default:
		ok = false
	}
	if !ok {
		return false, nil
	}
	ts, err := cloudTime(rec.Value("event_time", "eventtime"), rec.Time)
	if err != nil {
		return false, err
	}
	var n cloudNumbers
	e := AuditEntry{
		Timestamp:    ts,
		Class:        class,
		Operation:    rec.Value("event_subclass", "eventsubclass"),
		Username:     rec.Value("user"),
		Host:         rec.Value("host"),
		IP:           rec.Value("ip"),
		ConnectionID: n.value("connection ID", rec.Value("connection_id", "connectionid", "thread_id", "threadid")),
		Database:     rec.Value("db"),
		Object:       rec.Value("sql_text", "sqltext"),
		ReturnCode:   n.int32("error code", rec.Value("error_code", "errorcode", "status")),
	}
	if n.err != nil {
		return false, n.err
	}
	if e.Operation == "" {
		return false, errors.New("missing event subclass")
	}
	if table := rec.Value("table"); table != "" {
		e.Object, e.Query = table, e.Object
	}
	s.add(e, rec, rec.Raw, rec.Line)
	return true, nil
}
