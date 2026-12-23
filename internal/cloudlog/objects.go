package cloudlog

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// maxDepth is one more than the nesting encoding/json accepts.
const maxDepth = 10001

// Objects splits a stream of JSON objects without decoding them. A damaged
// object does not hide the ones on the following lines.
type Objects struct {
	Input *bufio.Reader
	// Max limits the size of an object.
	Max int
	// Array accepts objects in an array too.
	Array bool
	// Lists names the top-level keys whose arrays hold the records of an API
	// response. Their elements are read one at a time, as they can exceed any
	// buffer together. Header holds the keys before the array while its
	// elements are read.
	Lists  []string
	Header map[string]json.RawMessage
	// Buf holds the current object.
	Buf []byte
	// Line and Offset are the position of the next byte. Lines start at one.
	Line, Offset int64
	// ReadErr is an error from Input itself, other than io.EOF.
	ReadErr error
	inList  bool
	// outer is the envelope to return to after a list.
	envelope, outer envelope
	// lineDone reports whether the last byte read ended its line.
	lineDone bool
}

// Reset starts reading from r with the same settings.
func (o *Objects) Reset(r *bufio.Reader) {
	*o = Objects{Input: r, Max: o.Max, Array: o.Array, Lists: o.Lists, Buf: o.Buf[:0], Line: 1}
	o.Trim()
	if o.Array {
		o.envelope = streamStart
	}
}

// Trim releases Buf if a large object has grown it.
func (o *Objects) Trim() {
	if cap(o.Buf) > MaxRetained {
		o.Buf = nil
	}
}

// Recover resumes at the next line after Next has failed. It returns the error
// if that is not possible.
func (o *Objects) Recover(err error) error {
	if o.ReadErr != nil {
		return o.ReadErr
	}
	if o.envelope == arraySeparator {
		o.envelope = arrayRecovery
	}
	if errors.Is(err, io.ErrUnexpectedEOF) || o.lineDone {
		return nil
	}
	o.Line++
	return DiscardLine(o.Input)
}

type envelope uint8

const (
	objectStream envelope = iota
	streamStart
	arrayStart
	arraySeparator
	arrayRecovery
	arrayElement
	arrayEnd
)

var (
	errListStart = errors.New("start of a record list")
	errListEnd   = errors.New("end of a record list")
)

// Next returns the next object of the input, with the line and byte offset it
// starts at. raw is valid until the following call.
func (o *Objects) Next() (startLine, startOffset int64, raw []byte, err error) {
	for {
		startLine, startOffset, raw, err = o.readElement()
		if err == errListEnd {
			// Read the keys after the array as an object of their own.
			o.envelope, o.inList, o.Header = o.outer, false, nil
			o.Buf = append(o.Buf[:0], `{"":0`...)
			raw, err = o.readBody(startOffset)
			if err == nil && !json.Valid(raw) {
				err = fmt.Errorf("failed to decode JSON object after the list ending at byte offset %d", startOffset)
			}
			if err == nil {
				continue
			}
		}
		if err == errListStart {
			o.Header = nil
			if err = json.Unmarshal(append(o.Buf, "]}"...), &o.Header); err == nil {
				// A list inside another one follows a torn line.
				if !o.inList {
					o.outer = o.envelope
				}
				o.inList, o.envelope = true, arrayStart
				continue
			}
			err = fmt.Errorf("failed to decode JSON object at byte offset %d: %w", startOffset, err)
		}
		if err != nil {
			return 0, 0, nil, err
		}
		return startLine, startOffset, raw, nil
	}
}

// startsList reports whether an array after before, the beginning of an
// object, is the value of one of the keys in lists.
func (o *Objects) startsList(before []byte) bool {
	const space = " \t\r\n"
	before, ok := bytes.CutSuffix(bytes.TrimRight(before, space), []byte(":"))
	if !ok {
		return false
	}
	before = bytes.TrimRight(before, space)
	for _, name := range o.Lists {
		if rest, ok := bytes.CutSuffix(before, []byte(`"`+name+`"`)); ok {
			rest = bytes.TrimRight(rest, space)
			return len(rest) > 0 && (rest[len(rest)-1] == '{' || rest[len(rest)-1] == ',')
		}
	}
	return false
}

func (o *Objects) readElement() (startLine, startOffset int64, raw []byte, err error) {
	var first byte
	for {
		b, err := o.Input.ReadByte()
		if err != nil {
			if err == io.EOF && (o.envelope == arrayStart || o.envelope == arraySeparator || o.envelope == arrayRecovery || o.envelope == arrayElement) {
				o.envelope = arrayEnd
				err = fmt.Errorf("unterminated JSON array at byte offset %d: %w", o.Offset, io.ErrUnexpectedEOF)
			} else if err != io.EOF {
				o.ReadErr = err
			}
			return 0, 0, nil, err
		}
		o.Offset++
		o.lineDone = false
		switch b {
		case ' ', '\t', '\r':
			continue
		case '\n':
			o.Line++
			continue
		}
		switch o.envelope {
		case streamStart:
			if b == '[' {
				o.envelope = arrayStart
				continue
			}
			o.envelope = objectStream
		case arrayStart, arraySeparator, arrayRecovery, arrayElement:
			if b == ']' && o.envelope != arrayElement {
				if o.inList {
					return 0, o.Offset - 1, nil, errListEnd
				}
				o.envelope = arrayEnd
				continue
			}
			// When resuming after a broken line the separator may have
			// been discarded along with the malformed object.
			if o.envelope == arraySeparator || (o.envelope == arrayRecovery && b != '{') {
				if b != ',' {
					return 0, 0, nil, fmt.Errorf("expected ',' or ']' at byte offset %d", o.Offset-1)
				}
				o.envelope = arrayElement
				continue
			}
			o.envelope = arraySeparator
		case arrayEnd:
			return 0, 0, nil, fmt.Errorf("unexpected data after JSON array at byte offset %d", o.Offset-1)
		}
		first = b
		break
	}
	startLine = o.Line
	startOffset = o.Offset - 1
	if first != '{' {
		return 0, 0, nil, fmt.Errorf("failed to decode JSON log entry at byte offset %d: unexpected %q, want '{'", startOffset, first)
	}
	o.Buf = append(o.Buf[:0], first)
	raw, err = o.readBody(startOffset)
	return startLine, startOffset, raw, err
}

// readBody reads the rest of the object whose beginning is in lineBuf.
func (o *Objects) readBody(startOffset int64) ([]byte, error) {
	containers := []byte{'{'}
	inString, escaped := false, false
	for len(containers) > 0 {
		b, err := o.Input.ReadByte()
		if err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			} else {
				o.ReadErr = err
			}
			return nil, fmt.Errorf("failed to decode JSON log entry at byte offset %d: %w", startOffset, err)
		}
		o.Offset++
		o.lineDone = b == '\n'
		if o.lineDone {
			o.Line++
		}
		if len(o.Buf) >= o.Max {
			return nil, fmt.Errorf("JSON log entry at byte offset %d exceeds maximum size", startOffset)
		}
		if b == '[' && !inString && len(containers) == 1 && o.startsList(o.Buf) {
			o.Buf = append(o.Buf, b)
			return nil, errListStart
		}
		o.Buf = append(o.Buf, b)
		switch {
		case inString && b < 0x20:
			// A literal newline is invalid even after a backslash.
			return nil, fmt.Errorf("failed to decode JSON log entry at byte offset %d: control character in string", startOffset)
		case escaped:
			escaped = false
		case inString:
			if b == '\\' {
				escaped = true
			} else if b == '"' {
				inString = false
			}
		case b == '"':
			inString = true
		case b == '{' || b == '[':
			// A nested object must follow ':' inside an object, or '[' / ','
			// inside an array. Leave a new record for the next Scan after a torn line.
			if b == '{' && newJSONRecord(o.Buf[:len(o.Buf)-1], containers[len(containers)-1] == '[') {
				if err := o.Input.UnreadByte(); err != nil {
					o.ReadErr = err
					return nil, err
				}
				o.Offset--
				o.lineDone = true
				return nil, fmt.Errorf("unterminated JSON object at byte offset %d", startOffset)
			}
			containers = append(containers, b)
			if len(containers) > maxDepth {
				return nil, fmt.Errorf("failed to decode JSON log entry at byte offset %d: exceeded max nesting depth", startOffset)
			}
		case b == '}' || b == ']':
			want := byte('{')
			if b == ']' {
				want = '['
			}
			if containers[len(containers)-1] != want {
				return nil, fmt.Errorf("failed to decode JSON log entry at byte offset %d: unexpected %q", startOffset, b)
			}
			containers = containers[:len(containers)-1]
		}
	}
	return o.Buf, nil
}

func newJSONRecord(before []byte, inArray bool) bool {
	tail := bytes.TrimRight(before, " \t\r\n")
	if len(tail) == 0 || bytes.IndexByte(before[len(tail):], '\n') < 0 {
		return false
	}
	last := tail[len(tail)-1]
	if inArray {
		return last != '[' && last != ','
	}
	return last != ':'
}
