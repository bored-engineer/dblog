package main

import (
	"bufio"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"strings"

	kzstd "github.com/klauspost/compress/zstd"
	"github.com/pierrec/lz4/v4"
	"github.com/ulikunitz/xz"
)

// compressionSuffixes are stripped before detecting the format; the
// compression itself is detected from the file's first bytes.
var compressionSuffixes = []string{".gz", ".zst", ".bz2", ".xz", ".lz4"}

func openInput(r io.Reader, path string) (io.Reader, func(), error) {
	br := bufio.NewReader(r)
	magic, err := br.Peek(6)
	if err != nil && err != io.EOF {
		return nil, nil, err
	}
	nop := func() {}
	switch {
	case len(magic) == 0 && err == io.EOF:
		// Rotation can leave an empty file under a compressed name.
		return br, nop, nil
	case bytes.HasPrefix(magic, []byte{0x1f, 0x8b}):
		gz, err := gzip.NewReader(br)
		if err != nil {
			return nil, nil, err
		}
		return gz, func() { gz.Close() }, nil
	case bytes.HasPrefix(magic, []byte{0x28, 0xb5, 0x2f, 0xfd}):
		zr, err := kzstd.NewReader(br, kzstd.WithDecoderConcurrency(1))
		if err != nil {
			return nil, nil, err
		}
		return zr, zr.Close, nil
	case bytes.HasPrefix(magic, []byte("BZh")):
		return bzip2.NewReader(br), nop, nil
	case bytes.HasPrefix(magic, []byte{0xfd, '7', 'z', 'X', 'Z', 0}):
		tail := &xzTail{r: br}
		xr, err := xz.NewReader(tail)
		if err != nil {
			return nil, nil, err
		}
		return &xzReader{r: xr, tail: tail}, nop, nil
	case bytes.HasPrefix(magic, lz4Magic):
		return lz4.NewReader(br), nop, nil
	}
	lower := strings.ToLower(path)
	for _, suffix := range compressionSuffixes {
		if strings.HasSuffix(lower, suffix) {
			return nil, nil, fmt.Errorf("file name ends in %s but the contents are not %s-compressed", suffix, strings.TrimPrefix(suffix, "."))
		}
	}
	return br, nop, nil
}

// xzReader rejects truncated files. The decoder takes input that ends between
// two blocks for a complete stream.
type xzReader struct {
	r    io.Reader
	tail *xzTail
}

func (x *xzReader) Read(p []byte) (int, error) {
	n, err := x.r.Read(p)
	if err == io.EOF && !x.tail.isFooter() {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}

const xzFooterLen = 12

// xzTail keeps the last bytes read before any NUL stream padding.
type xzTail struct {
	r    io.Reader
	last []byte
	nuls int
}

func (t *xzTail) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	data := bytes.TrimRight(p[:n], "\x00")
	if len(data) == 0 {
		t.nuls += n
		return n, err
	}
	if len(data) < xzFooterLen {
		t.last = append(t.last, make([]byte, min(t.nuls, xzFooterLen))...)
	} else {
		t.last = t.last[:0]
	}
	t.last = append(t.last, data[max(0, len(data)-xzFooterLen):]...)
	if extra := len(t.last) - xzFooterLen; extra > 0 {
		t.last = t.last[:copy(t.last, t.last[extra:])]
	}
	t.nuls = n - len(data)
	return n, err
}

// isFooter checks the footer's magic bytes and the CRC32 of its other fields.
func (t *xzTail) isFooter() bool {
	f := t.last
	return len(f) == xzFooterLen && string(f[10:]) == "YZ" && crc32.ChecksumIEEE(f[4:10]) == binary.LittleEndian.Uint32(f)
}

var lz4Magic = []byte{0x04, 0x22, 0x4d, 0x18}
