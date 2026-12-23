package pgconvert

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bored-engineer/dblog/internal/buildinfo"
	"github.com/parquet-go/parquet-go"
)

func verifyFooter(t *testing.T, path string, source []byte) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	pf, err := parquet.OpenFile(f, st.Size())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(pf.Metadata().CreatedBy, repository+" version "+buildinfo.Version) {
		t.Fatal(pf.Metadata().CreatedBy)
	}
	for key, want := range map[string]string{"source.sha256": fmt.Sprintf("%x", sha256.Sum256(source)), "writer.name": repository, "writer.version": buildinfo.Version, "writer.revision": buildinfo.Revision} {
		if got, ok := pf.Lookup(key); !ok || got != want {
			t.Fatalf("%s: got %q, want %q", key, got, want)
		}
	}
}

func TestRerunDigest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db.log")
	dst := path + ".postgres.parquet"
	runFile := func(force bool) error { _, err := runOutput(t, []string{path}, "auto", force); return err }
	writeSource := func(data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	convertFile := func() {
		t.Helper()
		if err := runFile(false); err != nil {
			t.Fatal(err)
		}
	}
	first := []byte(textLine)
	writeSource(first)
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	convertFile()
	verifyFooter(t, dst, first)
	old, err := os.Stat(dst)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.SameFile(old, old)
	convertFile()
	if current, err := os.Stat(dst); err != nil || !os.SameFile(old, current) {
		t.Fatal("unchanged output rewritten", err)
	}
	second := bytes.Clone(first)
	second[len(second)-2] = 'Z'
	writeSource(second)
	if err := os.Chtimes(path, st.ModTime(), st.ModTime()); err != nil {
		t.Fatal(err)
	}
	convertFile()
	verifyFooter(t, dst, second)
	writeSource([]byte("bad input"))
	if err := runFile(false); err == nil {
		t.Fatal("accepted invalid input")
	}
	verifyFooter(t, dst, second)
	writeSource(first)
	if err := os.WriteFile(dst, []byte("unknown"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := runFile(false); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(dst); err != nil || string(b) != "unknown" {
		t.Fatal("overwrote unrecognized output")
	}
	if err := runFile(true); err != nil {
		t.Fatal(err)
	}
	verifyFooter(t, dst, first)

	path += ".gz"
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(first); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	writeSource(buf.Bytes())
	convertFile()
	verifyFooter(t, path+".postgres.parquet", buf.Bytes())
}

func TestKeepMessageProvenance(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db.log")
	data := textLine + "2026-07-18 03:10:56 UTC::@:[1]:LOG:  AUDIT: SESSION,1,1,READ,SELECT,TABLE,t,SELECT,<none>\n"
	put(t, path, data)
	dst := path + ".postgres.parquet"
	if _, err := runOutput(t, []string{path}, "auto", false); err != nil {
		t.Fatal(err)
	}
	verifyFooter(t, dst, []byte(data))
	firstStat, err := os.Stat(dst)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.SameFile(firstStat, firstStat)
	var out bytes.Buffer
	if err := run(t.Context(), []string{path}, options{format: "auto", keepMessage: true}, &out); err != nil {
		t.Fatal(err)
	}
	secondStat, err := os.Stat(dst)
	if err != nil || os.SameFile(firstStat, secondStat) || strings.HasPrefix(out.String(), "skipped ") {
		t.Fatalf("keep-message change did not rebuild output: %q", out.String())
	}
	verifyFooter(t, dst, []byte(data))
}

func TestPrefixRemovalProvenance(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db.log")
	data := "2026-07-18 03:10:56.123 UTC [12] alice@shop LOG:  hello\n"
	put(t, path, data)
	dst := path + ".postgres.parquet"
	var out bytes.Buffer
	if err := run(t.Context(), []string{path}, options{format: "auto", prefix: "%m [%p] %q%u@%d "}, &out); err != nil {
		t.Fatal(err)
	}
	firstStat, err := os.Stat(dst)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.SameFile(firstStat, firstStat)
	out.Reset()
	if err := run(t.Context(), []string{path}, options{format: "auto"}, &out); err != nil {
		t.Fatal(err)
	}
	secondStat, err := os.Stat(dst)
	if err != nil || os.SameFile(firstStat, secondStat) || strings.HasPrefix(out.String(), "skipped ") {
		t.Fatalf("removing --prefix did not rebuild output: %q", out.String())
	}
}
