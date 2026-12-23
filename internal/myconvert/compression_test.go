package myconvert

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ulikunitz/xz"
)

func TestTruncatedXZKeepsSource(t *testing.T) {
	var buf, stdout, stderr bytes.Buffer
	w, err := (xz.WriterConfig{DictCap: 4096}).NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(w, errorLine); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "error.log.xz")
	// Only the header of the second stream made it to disk.
	data := append(buf.Bytes(), buf.Bytes()[:12]...)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	code := realMain([]string{"--remove-source", path}, &stdout, &stderr)
	if code == 0 || !strings.Contains(stderr.String(), "unexpected EOF") {
		t.Fatalf("exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("source changed or missing: %v", err)
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 1 {
		t.Fatalf("unexpected output: %v %v", files, err)
	}
}
