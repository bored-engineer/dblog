package cloudlog

import (
	"bufio"
	"errors"
	"io"
)

// MaxRetained is the size up to which buffers are reused.
const MaxRetained = 1 << 20

// ErrLineTooLong reports a line over the limit.
var ErrLineTooLong = errors.New("line exceeds maximum size")

// ReadLine consumes one physical line. On overflow it still returns the
// beginning so the caller can identify the affected entry. Text logs have
// already gone through newline detection and may contain literal CR bytes.
func ReadLine(r *bufio.Reader, buf *[]byte, stripCR bool, limit int) ([]byte, error) {
	line := (*buf)[:0]
	defer func() {
		if cap(line) > MaxRetained {
			*buf = nil
		} else {
			*buf = line[:0]
		}
	}()
	for {
		chunk, err := r.ReadSlice('\n')
		if err != nil && err != io.EOF && err != bufio.ErrBufferFull {
			return nil, err
		}
		line = append(line, chunk...)
		switch err {
		case bufio.ErrBufferFull:
			if len(line) <= limit+1 {
				continue
			}
			if err := DiscardLine(r); err != nil {
				return nil, err
			}
		case io.EOF:
			if len(line) == 0 {
				return nil, io.EOF
			}
		case nil:
			line = line[:len(line)-1]
			if stripCR && len(line) > 0 && line[len(line)-1] == '\r' {
				line = line[:len(line)-1]
			}
		}
		if len(line) > limit {
			return line[:limit], ErrLineTooLong
		}
		return line, nil
	}
}

// DiscardLine reads past the end of the current line.
func DiscardLine(r *bufio.Reader) error {
	for {
		_, err := r.ReadSlice('\n')
		if err == bufio.ErrBufferFull {
			continue
		}
		if err == io.EOF {
			return nil
		}
		return err
	}
}
