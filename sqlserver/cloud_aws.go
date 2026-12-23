package sqlserver

import (
	"errors"
	"io"
	"strings"

	"github.com/bored-engineer/dblog/internal/cloudlog"
)

// NewCloudWatchScanner returns a [CloudScanner] for the ErrorLog or AgentLog
// that Amazon RDS for SQL Server publishes to CloudWatch Logs. It reads:
//
//   - The files a CreateExportTask call writes to S3, where a timestamp
//     precedes each event
//   - The JSON output of GetLogEvents and FilterLogEvents
//   - The JSON messages of a subscription filter, such as those Amazon Data
//     Firehose delivers to S3
//
// Unsupported streams are reported by Err.
func NewCloudWatchScanner(r io.Reader, stream string) *CloudScanner {
	return newCloudScanner(r, cloudlog.CloudWatch, stream)
}

// NewCloudWatchAuditScanner is like [NewCloudWatchScanner] for the audit log
// that the SQLSERVER_AUDIT option of RDS publishes, one JSON event per message.
func NewCloudWatchAuditScanner(r io.Reader) *CloudAuditScanner {
	return newCloudAuditScanner(r, cloudlog.CloudWatch, (*CloudAuditScanner).decodeCloudWatch)
}

func (s *CloudAuditScanner) decodeCloudWatch(rec *cloudlog.Record) (bool, error) {
	text := strings.TrimSpace(rec.Text)
	if !rec.HasText {
		return false, nil
	}
	if otherLog(rec.Log, auditLog) {
		s.otherLogs++
		return false, nil
	}
	// Responses name no log group, so anything but an object is another log's.
	if !strings.HasPrefix(text, "{") {
		return false, nil
	}
	e, err := (&AuditScanner{Location: s.Location}).decodeJSONObject([]byte(text), rec.Repaired)
	if err != nil {
		// Statements may contain credentials.
		return false, errors.New("invalid SQL Server audit record")
	}
	s.add(e, rec, text, rec.Line)
	return true, nil
}
