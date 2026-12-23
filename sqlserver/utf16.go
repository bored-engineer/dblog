package sqlserver

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/bored-engineer/dblog/internal/nulskip"
)

type textEncoding uint8

const (
	encUnknown textEncoding = iota
	encUTF8
	encUTF16LE
	encUTF16BE
)

// textReader normalizes UTF-16LE, UTF-16BE, and UTF-8 BOM inputs into a UTF-8
// byte stream after dropping any leading NUL hole left by copytruncate.
// Invalid UTF-8 bytes in UTF-8 inputs are preserved untouched so callers can
// detect and repair them per record; invalid UTF-16 code units (unpaired
// surrogates or a trailing odd byte) are replaced with U+FFFD and counted per
// line via takeRepaired.
type textReader struct {
	br       *bufio.Reader
	enc      textEncoding
	err      error
	out      []byte
	pending  uint16 // buffered high surrogate, or 0
	oddByte  byte
	hasOdd   bool
	repaired bool
}

func newTextReader(r io.Reader) *textReader {
	return &textReader{
		br: bufio.NewReaderSize(nulskip.NewReader(r), 64<<10),
	}
}

// takeRepaired reports and clears whether UTF-16 decoding repaired any invalid
// surrogates or truncated code units since the previous call.
func (t *textReader) takeRepaired() bool {
	r := t.repaired
	t.repaired = false
	return r
}

func (t *textReader) detect() error {
	head, err := t.br.Peek(4)
	if err != nil && err != io.EOF && err != bufio.ErrBufferFull {
		if len(head) == 0 {
			return err
		}
	}
	switch {
	case bytes.HasPrefix(head, []byte{0xff, 0xfe}):
		_, _ = t.br.Discard(2)
		t.enc = encUTF16LE
	case bytes.HasPrefix(head, []byte{0xfe, 0xff}):
		_, _ = t.br.Discard(2)
		t.enc = encUTF16BE
	case bytes.HasPrefix(head, []byte{0xef, 0xbb, 0xbf}):
		_, _ = t.br.Discard(3)
		t.enc = encUTF8
	case len(head) >= 4 && head[0] != 0 && head[1] == 0 && head[2] != 0 && head[3] == 0:
		// Truncated or rotated UTF-16LE without a leading BOM.
		t.enc = encUTF16LE
	default:
		t.enc = encUTF8
	}
	return nil
}

func (t *textReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if t.enc == encUnknown {
		if err := t.detect(); err != nil {
			return 0, err
		}
	}
	if t.enc == encUTF8 {
		return t.br.Read(p)
	}
	for len(t.out) == 0 {
		if t.err != nil {
			err := t.err
			t.err = nil
			return 0, err
		}
		var raw [4096]byte
		start := 0
		if t.hasOdd {
			raw[0] = t.oddByte
			t.hasOdd = false
			start = 1
		}
		n, err := t.br.Read(raw[start:])
		total := start + n
		even := total &^ 1
		if total > even {
			t.oddByte = raw[even]
			t.hasOdd = true
		}
		if even > 0 {
			t.decodeUTF16(raw[:even])
		}
		if err != nil {
			if err == io.EOF {
				if t.pending != 0 {
					t.pending = 0
					t.repaired = true
					t.out = utf8.AppendRune(t.out, utf8.RuneError)
				}
				if t.hasOdd {
					t.hasOdd = false
					t.repaired = true
					t.out = utf8.AppendRune(t.out, utf8.RuneError)
				}
			}
			if len(t.out) == 0 {
				return 0, err
			}
			t.err = err
		}
	}
	n := copy(p, t.out)
	if n == len(t.out) {
		t.out = t.out[:0]
	} else {
		t.out = t.out[n:]
	}
	return n, nil
}

func (t *textReader) decodeUTF16(b []byte) {
	order := binary.ByteOrder(binary.LittleEndian)
	if t.enc == encUTF16BE {
		order = binary.BigEndian
	}
	for i := 0; i < len(b); i += 2 {
		u := order.Uint16(b[i:])
		if t.pending != 0 {
			hi := t.pending
			t.pending = 0
			if u >= 0xdc00 && u <= 0xdfff {
				t.out = utf8.AppendRune(t.out, utf16.DecodeRune(rune(hi), rune(u)))
				continue
			}
			t.repaired = true
			t.out = utf8.AppendRune(t.out, utf8.RuneError)
		}
		switch {
		case u >= 0xd800 && u <= 0xdbff:
			t.pending = u
		case u >= 0xdc00 && u <= 0xdfff:
			t.repaired = true
			t.out = utf8.AppendRune(t.out, utf8.RuneError)
		default:
			t.out = utf8.AppendRune(t.out, rune(u))
		}
	}
}
