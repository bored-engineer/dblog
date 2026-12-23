package pglog

import (
	"bufio"
	"bytes"
	"io"
)

// maxRecord limits physical lines and buffered records across scanners.
var maxRecord = 64 << 20

var utf8BOM = []byte("\xef\xbb\xbf")

// Scanner reads PostgreSQL log entries. Call Entry after each successful Scan
// and check Err when Scan returns false.
type Scanner interface {
	Scan() bool
	Entry() Entry
	Err() error
	// Line returns the one-based first physical line of the current entry.
	Line() int64
	// Skipped returns how many lines or invalid records the scanner skipped.
	Skipped() int64
	// Reset discards buffered data and starts reading from r.
	Reset(r io.Reader)
}

// stripBOM returns a reader that lazily strips a leading UTF-8 BOM without
// performing I/O during scanner construction.
func stripBOM(r io.Reader) io.Reader {
	return &bomReader{r: bufio.NewReader(r)}
}

type bomReader struct {
	r       *bufio.Reader
	checked bool
}

func (b *bomReader) Read(p []byte) (int, error) {
	if !b.checked {
		b.checked = true
		head, err := b.r.Peek(len(utf8BOM))
		if err != nil && err != io.EOF {
			return 0, err
		}
		if bytes.Equal(head, utf8BOM) {
			_, _ = b.r.Discard(len(utf8BOM))
		}
	}
	return b.r.Read(p)
}
