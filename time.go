package pglog

import (
	"fmt"
	"time"
)

// timestampLayout is used to parse timestamps that include millisecond
// precision, such as the jsonlog/csvlog "timestamp"/"log_time" fields and
// the text log format's %m log_line_prefix escape.
const timestampLayout = "2006-01-02 15:04:05.999 MST"

// timestampLayoutNoMS is used to parse timestamps without millisecond
// precision, such as the jsonlog/csvlog "session_start" field and the text
// log format's %t log_line_prefix escape.
const timestampLayoutNoMS = "2006-01-02 15:04:05 MST"

// parseTimestamp parses s using layout, returning the zero time.Time if s is empty.
func parseTimestamp(s, layout string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(layout, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("failed to parse timestamp %q: %w", s, err)
	}
	return t, nil
}
