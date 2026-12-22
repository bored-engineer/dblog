package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"github.com/parquet-go/parquet-go"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
	if !strings.HasPrefix(pf.Metadata().CreatedBy, repository+" version "+version) {
		t.Fatal(pf.Metadata().CreatedBy)
	}
	for key, want := range map[string]string{"source.sha256": fmt.Sprintf("%x", sha256.Sum256(source)), "writer.name": repository, "writer.version": version, "writer.revision": revision} {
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

func TestMissingSibling(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db.log")
	data := textLine + "2026-07-18 03:10:56 UTC::@:[1]:LOG:  AUDIT: SESSION,1,1,READ,SELECT,TABLE,t,SELECT,<none>\n"
	put(t, path, data)
	for _, missing := range []string{"", ".postgres.parquet", ".pgaudit.parquet"} {
		if missing != "" {
			if err := os.Remove(path + missing); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := runOutput(t, []string{path}, "auto", false); err != nil {
			t.Fatal(err)
		}
		for _, suffix := range []string{".postgres.parquet", ".pgaudit.parquet"} {
			verifyFooter(t, path+suffix, []byte(data))
		}
	}
}
