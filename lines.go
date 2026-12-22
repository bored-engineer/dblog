package pglog

import (
	"bufio"
	"io"
)

// lineReader reads physical lines of at most maxRecord bytes.
type lineReader struct {
	r   *bufio.Reader
	buf []byte
}

// next returns the next line without its line ending. It returns
// errLineTooLong, having read past the line, if the line is too long.
func (l *lineReader) next() (string, error) {
	l.buf = l.buf[:0]
	if cap(l.buf) > maxRetainedLine {
		l.buf = nil
	}
	for {
		chunk, err := l.r.ReadSlice('\n')
		l.buf = append(l.buf, chunk...)
		if len(l.buf) > maxRecord+2 {
			if err == bufio.ErrBufferFull {
				if err := discardLine(l.r); err != nil {
					return "", err
				}
			}
			return "", errLineTooLong
		}
		switch err {
		case bufio.ErrBufferFull:
			continue
		case io.EOF:
			if len(l.buf) == 0 {
				return "", io.EOF
			}
		case nil:
			l.buf = l.buf[:len(l.buf)-1]
			if n := len(l.buf); n > 0 && l.buf[n-1] == '\r' {
				l.buf = l.buf[:n-1]
			}
		default:
			return "", err
		}
		return string(l.buf), nil
	}
}
