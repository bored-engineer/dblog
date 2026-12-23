package postgres

import (
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/bored-engineer/dblog/internal/cloudlog"
)

var cloudLogging = cloudSource{cloudlog.CloudLogging, (*CloudScanner).decodeCloudLogging}

// NewCloudLoggingScanner returns a [CloudScanner] for the logs that Cloud SQL
// and AlloyDB send to Google Cloud Logging. It reads LogEntry objects from:
//
//   - The files a sink writes to Cloud Storage
//   - The output of gcloud logging read --format=json
//   - The JSON output of entries.list
//
// Stderr entries are read from "textPayload", with the same log_line_prefix
// settings detected as by [NewTextScanner]. The pgAudit events in Data Access
// audit logs become entries with the message pgAudit would have written.
// Entries split into chunks are joined.
func NewCloudLoggingScanner(r io.Reader) *CloudScanner {
	return newCloudScanner(r, cloudLogging, nil)
}

// NewCloudLoggingScannerWithPrefix is like [NewCloudLoggingScanner] for a
// custom log_line_prefix.
func NewCloudLoggingScannerWithPrefix(r io.Reader, prefix string) (*CloudScanner, error) {
	return newCloudScannerWithPrefix(r, cloudLogging, prefix)
}

func (s *CloudScanner) decodeCloudLogging(rec *cloudlog.Record) (bool, error) {
	// The package of the type differs between Cloud SQL and AlloyDB.
	if kind, _ := cloudlog.String(rec.Request["@type"]); strings.HasSuffix(kind, ".PgAuditEntry") {
		return true, s.addAudit(rec)
	}
	return s.decodeText(rec)
}

// addAudit converts a PgAuditEntry.
// https://cloud.google.com/sql/docs/postgres/pg-audit
func (s *CloudScanner) addAudit(rec *cloudlog.Record) error {
	line, repaired, source := rec.Line, rec.Repaired, rec.Source()
	names := [...]string{
		"auditType", "statementId", "substatementId", "auditClass", "command",
		"objectType", "object", "statement", "parameter",
		"user", "database", "databaseSessionId", "chunkIndex", "chunkCount",
	}
	values := make([]string, len(names))
	for i, name := range names {
		v, err := recordValue(rec.Request, name)
		if err != nil {
			return fmt.Errorf("PgAuditEntry: %w", err)
		}
		if v == "" && i < 5 {
			return fmt.Errorf("PgAuditEntry: missing %s", name)
		}
		values[i] = v
	}
	t, err := time.Parse(time.RFC3339Nano, rec.Time)
	if err != nil {
		return fmt.Errorf("timestamp: %w", err)
	}
	if t = t.UTC(); t.IsZero() || t.Year() < 1 || t.Year() > 9999 {
		return errors.New("timestamp is out of range")
	}
	audit, statement, parameter := values[:9], &values[7], &values[8]
	if count := values[13]; count != "" && count != "1" {
		total, err := strconv.ParseInt(count, 10, 64)
		if err != nil {
			return fmt.Errorf("PgAuditEntry: chunkCount: %w", err)
		}
		index, err := strconv.ParseInt(values[12], 10, 64)
		if err != nil {
			return fmt.Errorf("PgAuditEntry: chunkIndex: %w", err)
		}
		key := strings.Join(append([]string{"audit", rec.Stream, count}, append(values[:7:7], values[9:12]...)...), "\x00")
		c, joined, err := s.reader.AddChunk(key, index-1, total, rec, *statement, *parameter)
		if err != nil || c == nil {
			return err
		}
		*statement, *parameter, line, repaired = joined[0], joined[1], c.Line, c.Repaired
		source = c.Source
	}
	// Restore the placeholders pgAudit itself writes.
	switch *parameter {
	case "[none]":
		*parameter = "<none>"
	case "[not logged]":
		*parameter = "<not logged>"
	}
	s.push(Entry{
		Repaired: repaired, Timestamp: t, User: values[9], Dbname: values[10], SessionID: values[11],
		ErrorSeverity: SeverityLog, Message: auditMessage(audit), Source: newSource(source),
	}, line)
	return nil
}
