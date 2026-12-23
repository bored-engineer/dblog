// Package pgcsv reads csvlog and pgAudit records without discarding
// carriage returns inside quoted fields.
package pgcsv

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
)

const detectWindow = 64 * 1024

// NormalizeNewlines converts CRLF to LF only if every newline in the
// first 64 KiB (or, when line 1 exceeds 64 KiB, the first newline) is CRLF,
// as in PostgreSQL logs written on Windows. Detection runs lazily on the
// first Read so constructors do not block, and stops at the first bare LF so
// live LF input is not held back.
func NormalizeNewlines(r io.Reader) io.Reader {
	return &crlfReader{r: bufio.NewReaderSize(r, detectWindow)}
}

type crlfState uint8

const (
	crlfUndecided crlfState = iota
	crlfLF
	crlfCRLF
)

func detectCRLF(r *bufio.Reader) (crlfState, error) {
	found := false
	eof := false
	for off := 0; off < detectWindow; {
		// Peeking one byte past the buffered data performs a single fill.
		if r.Buffered() <= off {
			if _, err := r.Peek(off + 1); err != nil {
				if err != io.EOF {
					return crlfLF, err
				}
				eof = true
				break
			}
		}
		data, _ := r.Peek(r.Buffered())
		for ; off < len(data); off++ {
			if data[off] != '\n' {
				continue
			}
			if off == 0 || data[off-1] != '\r' {
				return crlfLF, nil
			}
			found = true
		}
	}
	if found {
		return crlfCRLF, nil
	}
	if eof {
		return crlfLF, nil
	}
	return crlfUndecided, nil
}

type crlfReader struct {
	r       *bufio.Reader
	checked bool
	state   crlfState
}

func (c *crlfReader) Read(p []byte) (int, error) {
	if !c.checked {
		c.checked = true
		var err error
		c.state, err = detectCRLF(c.r)
		if err != nil {
			return 0, err
		}
	}
	for {
		if c.state == crlfLF {
			return c.r.Read(p)
		}
		n, err := c.r.Read(p)
		if c.state == crlfUndecided {
			if i := bytes.IndexByte(p[:n], '\n'); i >= 0 {
				if i > 0 && p[i-1] == '\r' {
					c.state = crlfCRLF
					w, perr := c.stripCRLF(p, n)
					if perr != nil {
						return w, perr
					}
					if w == 0 && n > 0 && err == nil {
						continue
					}
					return w, err
				}
				c.state = crlfLF
				return n, err
			}
			if err == io.EOF {
				c.state = crlfLF
				return n, err
			}
			if err == nil && n > 0 && p[n-1] == '\r' {
				next, perr := c.r.Peek(1)
				if perr == nil && next[0] == '\n' {
					c.state = crlfCRLF
					n--
					if n == 0 {
						continue
					}
					return n, nil
				}
				if perr == io.EOF {
					c.state = crlfLF
					return n, nil
				}
				if perr != nil {
					return n, perr
				}
			}
			return n, err
		}
		w, perr := c.stripCRLF(p, n)
		if perr != nil {
			return w, perr
		}
		// Only a carriage return was read and dropped: read its line feed.
		if w == 0 && n > 0 && err == nil {
			continue
		}
		return w, err
	}
}

func (c *crlfReader) stripCRLF(p []byte, n int) (int, error) {
	w := 0
	for i := range n {
		if p[i] == '\r' {
			if i+1 < n {
				if p[i+1] == '\n' {
					continue
				}
			} else if next, perr := c.r.Peek(1); perr != nil && perr != io.EOF {
				p[w] = p[i]
				w++
				return w, perr
			} else if perr == nil && next[0] == '\n' {
				continue
			}
		}
		p[w] = p[i]
		w++
	}
	return w, nil
}

// ErrQuote reports a quote character inside an unquoted field, or one that
// ends a quoted field without a separator after it.
var ErrQuote = errors.New("unexpected quote in field")

// ErrUnterminated reports a quoted field that the input ends inside.
var ErrUnterminated = errors.New("quoted field is not terminated")

// ErrRecordTooLong reports a CSV record that exceeds the reader's size limit.
var ErrRecordTooLong = errors.New("CSV record exceeds maximum size")

// Reader reads CSV records, preserving quoted newlines and skipping blank lines.
type Reader struct {
	// MaxRecordSize limits the total bytes buffered for a single record when > 0.
	MaxRecordSize int
	// MaxFields bounds the slice allocation even for a record of empty fields.
	MaxFields int
	// KeepRecord buffers the raw bytes of each record so Rewind can be used.
	KeepRecord bool
	r          source
	line       int64
	// start is the line the last record started on.
	start int64
	field bytes.Buffer
	// eof reports whether the last record ended with the input.
	eof  bool
	crlf bool
}

// AtEOF reports whether the last record ended with the input rather than
// with a newline, so that it may have been cut off.
func (r *Reader) AtEOF() bool { return r.eof }

// CRLF reports whether the last record ended with a CRLF delimiter.
func (r *Reader) CRLF() bool { return r.crlf }

// NewReader returns a Reader reading from r.
func NewReader(r io.Reader) *Reader {
	return &Reader{r: source{r: bufio.NewReader(r)}, line: 1}
}

// Line returns the first physical line of the last record, starting at 1.
func (r *Reader) Line() int64 {
	return r.start
}

// Read returns the next record, or io.EOF when there are no more.
func (r *Reader) Read() ([]string, error) {
	// Blank lines between records are never replayed. Stop saving bytes
	// from the previous record before scanning for the next one.
	for {
		r.r.keep = false
		b, err := r.r.ReadByte()
		if err != nil {
			return nil, err
		}
		if b == '\n' {
			r.line++
			continue
		}
		_ = r.r.UnreadByte()
		record, err := r.readRecord()
		if b == '\r' && r.crlf && len(record) == 1 && record[0] == "" {
			continue // Blank CRLF line, distinct from a quoted empty field.
		}
		return record, err
	}
}

func (r *Reader) readRecord() ([]string, error) {
	r.crlf = false
	r.start = r.line
	r.eof = false
	r.r.startRecord(r.KeepRecord)
	var record []string
	recBytes := 0
	for {
		if r.MaxFields > 0 && len(record) == r.MaxFields {
			return nil, fmt.Errorf("line %d: %w (%d fields allowed)", r.start, ErrRecordTooLong, r.MaxFields)
		}
		remaining := 0
		if r.MaxRecordSize > 0 {
			remaining = r.MaxRecordSize - recBytes
			if remaining < 0 {
				return nil, fmt.Errorf("line %d: %w", r.start, ErrRecordTooLong)
			}
		}
		value, end, err := r.readField(remaining)
		if r.field.Cap() > maxRetainedRecord {
			r.field = bytes.Buffer{}
		}
		if err != nil {
			if errors.Is(err, ErrRecordTooLong) {
				return nil, fmt.Errorf("line %d: %w", r.start, err)
			}
			return nil, fmt.Errorf("line %d: %w", r.line, err)
		}
		recBytes += len(value)
		record = append(record, value)
		if end {
			return record, nil
		}
		// Count the field separator so repeated empty fields cannot bypass MaxRecordSize.
		recBytes++
	}
}

// readField reads one field and the separator after it, reporting whether
// that ended the record. If limit > 0, it fails with ErrRecordTooLong once
// the field exceeds limit bytes.
func (r *Reader) readField(limit int) (value string, end bool, err error) {
	r.field.Reset()
	b, err := r.r.ReadByte()
	if err == io.EOF {
		r.eof = true
		return "", true, nil
	} else if err != nil {
		return "", false, err
	}
	if b != '"' {
		_ = r.r.UnreadByte()
		for {
			b, err := r.r.ReadByte()
			if err == io.EOF {
				r.eof = true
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
			case '\r':
				if err := r.checkCRLF(); err != nil {
					return "", false, err
				}
				if r.crlf {
					return r.field.String(), true, nil
				}
			case '"':
				return "", false, ErrQuote
			}
			if r.MaxRecordSize > 0 && r.field.Len() >= limit {
				return "", false, ErrRecordTooLong
			}
			r.field.WriteByte(b)
		}
	}
	for {
		chunk, err := r.r.ReadSlice('"')
		if err == bufio.ErrBufferFull {
			if r.MaxRecordSize > 0 && r.field.Len()+len(chunk) > limit {
				return "", false, ErrRecordTooLong
			}
			r.line += int64(bytes.Count(chunk, []byte{'\n'}))
			r.field.Write(chunk)
			continue
		}
		if err == io.EOF {
			return "", false, ErrUnterminated
		} else if err != nil {
			return "", false, err
		}
		body := chunk[:len(chunk)-1]
		if r.MaxRecordSize > 0 && r.field.Len()+len(body) > limit {
			return "", false, ErrRecordTooLong
		}
		r.line += int64(bytes.Count(chunk, []byte{'\n'}))
		r.field.Write(body)
		next, err := r.r.ReadByte()
		if err == io.EOF {
			r.eof = true
			return r.field.String(), true, nil
		} else if err != nil {
			return "", false, err
		}
		switch next {
		case '"':
			if r.MaxRecordSize > 0 && r.field.Len() >= limit {
				return "", false, ErrRecordTooLong
			}
			r.field.WriteByte('"')
		case ',':
			return r.field.String(), false, nil
		case '\n':
			r.line++
			return r.field.String(), true, nil
		case '\r':
			if err := r.checkCRLF(); err != nil {
				return "", false, err
			}
			if !r.crlf {
				return "", false, ErrQuote
			}
			return r.field.String(), true, nil
		default:
			return "", false, ErrQuote
		}
	}
}

// checkCRLF consumes an LF after an unquoted CR, leaving any other byte
// for the next read. A bare CR in an unquoted value is data.
func (r *Reader) checkCRLF() error {
	b, err := r.r.ReadByte()
	if err == io.EOF {
		return nil
	}
	if err != nil {
		return err
	}
	if b != '\n' {
		return r.r.UnreadByte()
	}
	r.crlf = true
	r.line++
	return nil
}

// Split parses s as a single record. It fails if s holds more than one.
func Split(s string, maxFields int) ([]string, error) {
	r := NewReader(strings.NewReader(s))
	r.MaxFields = maxFields
	record, err := r.Read()
	if err != nil {
		return nil, err
	}
	if _, err := r.r.ReadByte(); err != io.EOF {
		return nil, errors.New("more than one record")
	}
	return record, nil
}

// Rewind resumes reading at the line after the one the last record started
// on, so an unbalanced quote costs only its own line. It requires KeepRecord.
func (r *Reader) Rewind() error {
	r.r.rewind()
	for {
		_, err := r.r.ReadSlice('\n')
		switch err {
		case bufio.ErrBufferFull:
			continue
		case nil:
			r.line = r.start + 1
			return nil
		case io.EOF:
			return nil
		}
		return err
	}
}

// source is a buffered reader that can return to the start of a record.
type source struct {
	r *bufio.Reader
	// replay holds rewound bytes, which are read before r.
	replay []byte
	pos    int
	// start is the position in replay of the current record, and raw holds
	// its bytes read from r while keep is set.
	start int
	raw   []byte
	keep  bool
	// fromReplay reports where the last ReadByte came from.
	fromReplay bool
}

const maxRetainedRecord = 1 << 20

func (s *source) startRecord(keep bool) {
	s.keep = keep
	if cap(s.raw) > maxRetainedRecord {
		s.raw = nil
	}
	s.raw = s.raw[:0]
	if s.pos == len(s.replay) {
		s.replay, s.pos = nil, 0
	} else if s.pos > 0 && (s.pos >= len(s.replay)/2 || s.pos > maxRetainedRecord) {
		rem := len(s.replay) - s.pos
		if cap(s.replay) > maxRetainedRecord && rem <= maxRetainedRecord {
			s.replay = append([]byte(nil), s.replay[s.pos:]...)
		} else {
			copy(s.replay, s.replay[s.pos:])
			s.replay = s.replay[:rem]
		}
		s.pos = 0
	}
	s.start = s.pos
}

func (s *source) rewind() {
	if len(s.raw) > 0 {
		s.replay = append(s.replay, s.raw...)
		s.raw = s.raw[:0]
	}
	s.pos = s.start
	s.keep = false
}

func (s *source) ReadByte() (byte, error) {
	if s.fromReplay = s.pos < len(s.replay); s.fromReplay {
		s.pos++
		return s.replay[s.pos-1], nil
	}
	b, err := s.r.ReadByte()
	if err == nil && s.keep {
		s.raw = append(s.raw, b)
	}
	return b, err
}

// UnreadByte undoes the successful ReadByte immediately before it.
func (s *source) UnreadByte() error {
	if s.fromReplay {
		s.pos--
		return nil
	}
	if s.keep {
		s.raw = s.raw[:len(s.raw)-1]
	}
	return s.r.UnreadByte()
}

// ReadSlice is like [bufio.Reader.ReadSlice]. It returns bufio.ErrBufferFull
// when delim is not in the bytes at hand and more may follow.
func (s *source) ReadSlice(delim byte) ([]byte, error) {
	if s.pos < len(s.replay) {
		chunk := s.replay[s.pos:]
		if i := bytes.IndexByte(chunk, delim); i >= 0 {
			s.pos += i + 1
			return chunk[:i+1], nil
		}
		s.pos = len(s.replay)
		return chunk, bufio.ErrBufferFull
	}
	chunk, err := s.r.ReadSlice(delim)
	if s.keep {
		s.raw = append(s.raw, chunk...)
	}
	return chunk, err
}
