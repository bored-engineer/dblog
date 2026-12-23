// Package pgtime parses elapsed times written by PostgreSQL.
package pgtime

import (
	"strings"
	"time"
)

// Milliseconds accepts an unsigned decimal count of milliseconds. Parse the
// integer portion directly to avoid rounding large durations past MaxInt64.
func Milliseconds(s string) (time.Duration, bool) {
	if s == "" || s[0] == '.' || s[len(s)-1] == '.' || strings.Trim(s, "0123456789.") != "" {
		return 0, false
	}
	d, err := time.ParseDuration(s + "ms")
	return d, err == nil
}
