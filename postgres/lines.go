package postgres

import (
	"bufio"

	"github.com/bored-engineer/dblog/internal/cloudlog"
)

const maxRetainedLine = cloudlog.MaxRetained

var errLineTooLong = cloudlog.ErrLineTooLong

// Text logs have already gone through newline detection and may contain
// literal CR bytes.
func readLine(r *bufio.Reader, buf *[]byte, stripCR bool) ([]byte, error) {
	return cloudlog.ReadLine(r, buf, stripCR, maxRecord)
}
