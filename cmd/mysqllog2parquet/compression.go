package main

import (
	"bufio"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"fmt"
	"io"
	"strings"

	kzstd "github.com/klauspost/compress/zstd"
	"github.com/pierrec/lz4/v4"
	"github.com/ulikunitz/xz"
)

func openInput(r io.Reader, path string) (io.Reader, func(), error) {
	br := bufio.NewReader(r)
	magic, err := br.Peek(6)
	if err != nil && err != io.EOF {
		return nil, nil, err
	}
	nop := func() {}
	switch {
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
		xr, err := xz.NewReader(br)
		if err != nil {
			return nil, nil, err
		}
		return xr, nop, nil
	case bytes.HasPrefix(magic, lz4Magic):
		return &lz4Reader{src: br}, nop, nil
	}
	lower := strings.ToLower(path)
	for _, suffix := range compressionSuffixes {
		if strings.HasSuffix(lower, suffix) {
			return nil, nil, fmt.Errorf("file name ends in %s but the contents are not %s-compressed", suffix, strings.TrimPrefix(suffix, "."))
		}
	}
	return br, nop, nil
}

var lz4Magic = []byte{0x04, 0x22, 0x4d, 0x18}

// lz4Reader reads concatenated frames. lz4.Reader stops after the first and
// must not be read again once it reports io.EOF.
type lz4Reader struct {
	src   *bufio.Reader
	frame *lz4.Reader
}

func (r *lz4Reader) Read(p []byte) (int, error) {
	for {
		if r.frame == nil {
			if _, err := r.src.Peek(1); err != nil {
				return 0, err
			}
			r.frame = lz4.NewReader(r.src)
		}
		n, err := r.frame.Read(p)
		if err == io.EOF {
			r.frame, err = nil, nil
		}
		if n > 0 || err != nil || len(p) == 0 {
			return n, err
		}
	}
}
