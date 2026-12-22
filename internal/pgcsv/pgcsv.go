// Package pgcsv reads csvlog and pgAudit records without discarding
// carriage returns inside quoted fields.
package pgcsv

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
)

const detectWindow = 64 * 1024

// NormalizeNewlines converts CRLF to LF only if every newline in the
// first 64 KiB is CRLF, as in PostgreSQL logs written on Windows.
func NormalizeNewlines(r io.Reader) io.Reader {
	br := bufio.NewReaderSize(r, detectWindow)
	head, _ := br.Peek(detectWindow)
	if !isCRLF(head) {
		return br
	}
	return &crlfReader{r: br}
}

func isCRLF(data []byte) bool {
	n := 0
	for i, c := range data {
		if c != '\n' {
			continue
		}
		if i == 0 || data[i-1] != '\r' {
			return false
		}
		n++
	}
	return n > 0
}

type crlfReader struct {
	r *bufio.Reader
}

func (c *crlfReader) Read(p []byte) (int, error) {
	for {
		n, err := c.r.Read(p)
		w := 0
		for i := range n {
			if p[i] == '\r' {
				if i+1 < n {
					if p[i+1] == '\n' {
						continue
					}
				} else if next, perr := c.r.Peek(1); perr == nil && next[0] == '\n' {
					continue
				}
			}
			p[w] = p[i]
			w++
		}
		// Only a carriage return was read and dropped: read its line feed.
		if w == 0 && n > 0 && err == nil {
			continue
		}
		return w, err
	}
}

// ErrQuote reports a quote character inside an unquoted field, or one that
// ends a quoted field without a separator after it.
var ErrQuote = errors.New("unexpected quote in field")

// ErrUnterminated reports a quoted field that the input ends inside.
var ErrUnterminated = errors.New("quoted field is not terminated")

// Reader reads CSV records, preserving quoted newlines and skipping blank lines.
type Reader struct {
	r    *bufio.Reader
	line int
	// start is the line the last record started on.
	start int
	field bytes.Buffer
}

// NewReader returns a Reader reading from r.
func NewReader(r io.Reader) *Reader {
	return &Reader{r: bufio.NewReader(r), line: 1}
}

// Line returns the first physical line of the last record, starting at 1.
func (r *Reader) Line() int {
	return r.start
}

// Read returns the next record, or io.EOF when there are no more.
func (r *Reader) Read() ([]string, error) {
	// Skip empty lines.
	for {
		b, err := r.r.ReadByte()
		if err != nil {
			return nil, err
		}
		if b != '\n' {
			_ = r.r.UnreadByte()
			break
		}
		r.line++
	}
	r.start = r.line
	var record []string
	for {
		value, end, err := r.readField()
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", r.line, err)
		}
		record = append(record, value)
		if end {
			return record, nil
		}
	}
}

// readField reads one field and the separator after it, reporting whether
// that ended the record.
func (r *Reader) readField() (value string, end bool, err error) {
	r.field.Reset()
	b, err := r.r.ReadByte()
	if err == io.EOF {
		return "", true, nil
	} else if err != nil {
		return "", false, err
	}
	if b != '"' {
		_ = r.r.UnreadByte()
		for {
			b, err := r.r.ReadByte()
			if err == io.EOF {
				return r.field.String(), true, nil
			} else if err != nil {
				return "", false, err
			}
			switch b {
			case ',':
				return r.field.String(), false, nil
			case '\n':
				r.line++
				return r.field.String(), true, nil
			case '"':
				return "", false, ErrQuote
			}
			r.field.WriteByte(b)
		}
	}
	for {
		chunk, err := r.r.ReadSlice('"')
		if err == bufio.ErrBufferFull {
			r.line += bytes.Count(chunk, []byte{'\n'})
			r.field.Write(chunk)
			continue
		}
		if err == io.EOF {
			return "", false, ErrUnterminated
		} else if err != nil {
			return "", false, err
		}
		r.line += bytes.Count(chunk, []byte{'\n'})
		r.field.Write(chunk[:len(chunk)-1])
		next, err := r.r.ReadByte()
		if err == io.EOF {
			return r.field.String(), true, nil
		} else if err != nil {
			return "", false, err
		}
		switch next {
		case '"':
			r.field.WriteByte('"')
		case ',':
			return r.field.String(), false, nil
		case '\n':
			r.line++
			return r.field.String(), true, nil
		default:
			return "", false, ErrQuote
		}
	}
}

// Split parses s as a single record. It fails if s holds more than one.
func Split(s string) ([]string, error) {
	r := NewReader(bytes.NewReader([]byte(s)))
	record, err := r.Read()
	if err != nil {
		return nil, err
	}
	if _, err := r.r.ReadByte(); err != io.EOF {
		return nil, errors.New("more than one record")
	}
	return record, nil
}

// DiscardLine resynchronizes after a misplaced quote.
func (r *Reader) DiscardLine() error {
	for {
		_, err := r.r.ReadSlice('\n')
		if err == bufio.ErrBufferFull {
			continue
		}
		if err == nil {
			r.line++
		}
		if err == io.EOF {
			return nil
		}
		return err
	}
}
