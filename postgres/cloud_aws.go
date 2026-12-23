package postgres

import (
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/bored-engineer/dblog/internal/cloudlog"
)

var cloudWatch = cloudSource{cloudlog.CloudWatch, (*CloudScanner).decodeText}

// NewCloudWatchScanner returns a [CloudScanner] for the stderr logs that
// Amazon RDS and Aurora publish to CloudWatch Logs. It reads:
//
//   - The files a CreateExportTask call writes to S3, where a timestamp
//     precedes each event
//   - The JSON output of GetLogEvents and FilterLogEvents
//   - The JSON messages of a subscription filter, such as those Amazon Data
//     Firehose delivers to S3
//
// It detects the same log_line_prefix settings as [NewTextScanner].
func NewCloudWatchScanner(r io.Reader) *CloudScanner {
	return newCloudScanner(r, cloudWatch, nil)
}

// NewCloudWatchScannerWithPrefix is like [NewCloudWatchScanner] for a custom
// log_line_prefix.
func NewCloudWatchScannerWithPrefix(r io.Reader, prefix string) (*CloudScanner, error) {
	return newCloudScannerWithPrefix(r, cloudWatch, prefix)
}

// rdsLine is the format of the iam-db-auth-error log, and of the Aurora
// instance log, which RDS writes itself in UTC.
var rdsLine = regexp.MustCompile(`^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d,\d{3}) \[(ERROR|WARN|WARNING|INFO)\] ((?s).*)`)

func parseRDSLine(text string) (Entry, bool) {
	m := rdsLine.FindStringSubmatch(strings.TrimRight(text, "\r\n"))
	if m == nil {
		return Entry{}, false
	}
	ts, err := time.Parse("2006-01-02T15:04:05.000", m[1])
	if err != nil {
		return Entry{}, false
	}
	severity := m[2]
	if severity == "WARN" {
		severity = SeverityWarning
	}
	return Entry{Timestamp: ts, ErrorSeverity: severity, Message: m[3]}, true
}

func (s *CloudScanner) decodeText(rec *cloudlog.Record) (bool, error) {
	if !rec.HasText {
		return false, nil
	}
	return s.addText(cloudText{Record: rec})
}
