package postgres

import (
	"io"
	"strconv"

	"github.com/bored-engineer/dblog/internal/cloudlog"
)

var azureMonitor = cloudSource{cloudlog.AzureMonitor, (*CloudScanner).decodeAzureMonitor}

// NewAzureMonitorScanner returns a [CloudScanner] for the logs that Azure
// Database for PostgreSQL sends to Azure Monitor. It reads:
//
//   - The PT1H.json files a diagnostic setting writes to a storage account
//   - The messages it sends to Event Hubs, with an array of "records"
//   - Rows of the PGSQLServerLogs and AzureDiagnostics tables as JSON
//     objects, from az monitor log-analytics query or a data export rule
//
// It detects the same log_line_prefix settings as [NewTextScanner]. Fields
// that Azure has parsed, such as the SQLSTATE, complete the entry.
func NewAzureMonitorScanner(r io.Reader) *CloudScanner {
	return newCloudScanner(r, azureMonitor, nil)
}

// NewAzureMonitorScannerWithPrefix is like [NewAzureMonitorScanner] for a
// custom log_line_prefix.
func NewAzureMonitorScannerWithPrefix(r io.Reader, prefix string) (*CloudScanner, error) {
	return newCloudScannerWithPrefix(r, azureMonitor, prefix)
}

func (s *CloudScanner) decodeAzureMonitor(rec *cloudlog.Record) (bool, error) {
	if !rec.HasText {
		return false, nil
	}
	extra := Entry{
		Detail:      rec.Value("detail"),
		Hint:        rec.Value("hint"),
		Context:     rec.Value("context"),
		Statement:   rec.Value("query", "statement"),
		BackendType: rec.Value("backendtype", "backend_type"),
	}
	if isSQLState(rec.Peek("sqlerrcode", "sqlerrorcode")) {
		extra.StateCode = rec.Value("sqlerrcode", "sqlerrorcode")
	}
	if pid, err := strconv.ParseInt(rec.Peek("processid"), 10, 32); err == nil {
		rec.Value("processid")
		extra.Pid = int32(pid)
	}
	rec.Value("timestamp") // The text has it too.
	return s.addText(cloudText{Record: rec, extra: extra})
}
