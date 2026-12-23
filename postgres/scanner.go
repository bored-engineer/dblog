package postgres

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

// stripPreamble skips a leading hole left by copytruncate and an optional
// UTF-8 BOM. Constructors must not block on input.
func stripPreamble(r io.Reader) io.Reader {
	return &preambleReader{r: bufio.NewReader(r)}
}

type preambleReader struct {
	r       *bufio.Reader
	checked bool
}

func (b *preambleReader) Read(p []byte) (int, error) {
	if !b.checked {
		b.checked = true
		// Discard whole buffers of NULs without buffering the entire hole.
		for {
			first, err := b.r.Peek(1)
			if err != nil {
				return 0, err
			}
			if first[0] != 0 {
				break
			}
			data, _ := b.r.Peek(b.r.Buffered())
			_, _ = b.r.Discard(len(data) - len(bytes.TrimLeft(data, "\x00")))
		}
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
