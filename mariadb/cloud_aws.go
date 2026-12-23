package mariadb

import (
	"errors"
	"io"
	"strings"

	"github.com/bored-engineer/dblog/internal/cloudlog"
)

// NewCloudWatchScanner returns a [CloudScanner] for the ErrorLog, GeneralLog or
// SlowLog that Amazon RDS and Aurora publish to CloudWatch Logs. It reads:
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

// NewCloudWatchAuditScanner is like [NewCloudWatchScanner] for the audit log.
func NewCloudWatchAuditScanner(r io.Reader) *CloudAuditScanner {
	return newCloudAuditScanner(r, cloudlog.CloudWatch, (*CloudAuditScanner).decodeCloudWatch)
}

func (s *CloudAuditScanner) decodeCloudWatch(rec *cloudlog.Record) (bool, error) {
	if !rec.HasText {
		return false, nil
	}
	if otherLog(rec.Log, AuditLog) {
		s.otherLogs++
		return false, nil
	}
	var entries []cloudResult[AuditEntry]
	number := int64(-1)
	for line := range strings.SplitSeq(rec.Text, "\n") {
		number++
		line = strings.TrimSuffix(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		e, ok := parseAudit(line, s.Location)
		if !ok {
			// Log lines may contain credentials.
			return false, errors.New("invalid MySQL audit record")
		}
		e.Raw = line
		at := rec.Line
		if rec.Exported {
			at += number
		}
		entries = append(entries, cloudResult[AuditEntry]{e, at})
	}
	for _, e := range entries {
		raw := e.entry.Raw
		e.entry.Raw = ""
		s.add(e.entry, rec, raw, e.line)
	}
	return true, nil
}
