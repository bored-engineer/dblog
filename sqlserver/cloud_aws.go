package sqlserver

import (
	"io"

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
