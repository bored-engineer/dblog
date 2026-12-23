package postgres

import (
	"io"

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

func (s *CloudScanner) decodeText(rec *cloudlog.Record) (bool, error) {
	if !rec.HasText {
		return false, nil
	}
	return s.addText(cloudText{Record: rec})
}
