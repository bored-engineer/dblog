package sqlserver

import (
	"io"

	"github.com/bored-engineer/dblog/internal/cloudlog"
)

// NewCloudLoggingScanner returns a [CloudScanner] for the ErrorLog or AgentLog
// that Cloud SQL for SQL Server sends to Google Cloud Logging. It reads
// LogEntry objects from:
//
//   - The files a sink writes to Cloud Storage
//   - The output of gcloud logging read --format=json
//   - The JSON output of entries.list
//
// Records are read from "textPayload". Split entries are joined. Unsupported
// streams are reported by Err.
func NewCloudLoggingScanner(r io.Reader, stream string) *CloudScanner {
	return newCloudScanner(r, cloudlog.CloudLogging, stream)
}
