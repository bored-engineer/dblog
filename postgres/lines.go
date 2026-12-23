package postgres

import (
	"bufio"
	"errors"
	"io"
)

const maxRetainedLine = 1 << 20

var errLineTooLong = errors.New("line exceeds maximum size")

// readLine consumes one physical line. On overflow it still returns the
// beginning so the caller can identify the affected entry. Text logs have
// already gone through newline detection and may contain literal CR bytes.
func readLine(r *bufio.Reader, buf *[]byte, stripCR bool) ([]byte, error) {
	line := (*buf)[:0]
	defer func() {
		if cap(line) > maxRetainedLine {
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
			if len(line) <= maxRecord+1 {
				continue
			}
			if err := discardLine(r); err != nil {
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
		if len(line) > maxRecord {
			return line[:maxRecord], errLineTooLong
		}
		return line, nil
	}
}

func discardLine(r *bufio.Reader) error {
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
