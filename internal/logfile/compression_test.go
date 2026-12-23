package logfile

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"io"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/klauspost/compress/zstd"
	"github.com/pierrec/lz4/v4"
	"github.com/ulikunitz/xz"
)

const sampleLine = "2026-01-01T00:00:00Z 1 [Note] hello\n"

// The decoder reads a file cut between two blocks or just after a stream
// header as complete, which would let --remove-source delete it.
func TestXZTruncatedAtBoundary(t *testing.T) {
	var x bytes.Buffer
	cfg := xz.WriterConfig{DictCap: 4096, BlockSize: int64(len(sampleLine))}
	w, err := cfg.NewWriter(&x)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(strings.Repeat(sampleLine, 3))); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	full := x.Bytes()
	decode := func(data []byte) (string, error) {
		r, done, err := Open(iotest.OneByteReader(bytes.NewReader(data)), "db.log.xz")
		if err != nil {
			return "", err
		}
		defer done()
		out, err := io.ReadAll(r)
		return string(out), err
	}
	for cut := 1; cut < len(full); cut++ {
		if _, err := decode(full[:cut]); err == nil {
			t.Errorf("accepted %d of %d bytes", cut, len(full))
		}
		if _, err := decode(append(bytes.Clone(full), full[:cut]...)); err == nil {
			t.Errorf("accepted %d of %d bytes in a second stream", cut, len(full))
		}
	}
	padded := append(append(bytes.Clone(full), make([]byte, 8)...), full...)
	if out, err := decode(append(padded, make([]byte, 4)...)); err != nil || out != strings.Repeat(sampleLine, 6) {
		t.Errorf("padded streams: %d bytes, err=%v", len(out), err)
	}
}

func TestTruncatedStreams(t *testing.T) {
	// bzip2 -c of sampleLine. Go only ships a bzip2 reader.
	bzip, err := base64.StdEncoding.DecodeString("QlpoOTFBWSZTWZ9tJl8AAAlfgAAQQAJxEAABBBoCRIQAIAAxTTIxMTEGppoGnqaMkHDtXhDAmhQFFQPqt+zCrImfi7kinChIT7aTL4A=")
	if err != nil {
		t.Fatal(err)
	}
	t.Run("bzip2", func(t *testing.T) { checkTruncation(t, bzip) })
	for _, format := range []string{"gzip", "zstd", "lz4"} {
		t.Run(format, func(t *testing.T) {
			var buf bytes.Buffer
			var w io.WriteCloser
			switch format {
			case "gzip":
				w = gzip.NewWriter(&buf)
			case "lz4":
				w = lz4.NewWriter(&buf)
			case "zstd":
				z, err := zstd.NewWriter(&buf, zstd.WithEncoderConcurrency(1))
				if err != nil {
					t.Fatal(err)
				}
				w = z
			}
			if _, err := io.WriteString(w, sampleLine); err != nil {
				t.Fatal(err)
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			checkTruncation(t, buf.Bytes())
		})
	}
}

func checkTruncation(t *testing.T, full []byte) {
	t.Helper()
	for i := 1; i <= len(full); i++ {
		data := append(bytes.Clone(full), full[:i]...)
		r, done, err := Open(bytes.NewReader(data), "file")
		if err != nil {
			t.Fatal(err)
		}
		out, err := io.ReadAll(r)
		done()
		if i == len(full) {
			if err != nil || string(out) != sampleLine+sampleLine {
				t.Fatalf("complete streams: %q, %v", out, err)
			}
		} else if err == nil {
			t.Errorf("accepted %d of %d bytes in second stream", i, len(full))
		}
	}
}
