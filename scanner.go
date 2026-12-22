package pglog

import "io"

// Scanner reads PostgreSQL log entries. Call Entry after each successful Scan
// and check Error when Scan returns false.
type Scanner interface {
	Scan() bool
	Entry() Entry
	Error() error
	// Reset discards buffered data and starts reading from r.
	Reset(r io.Reader)
}
