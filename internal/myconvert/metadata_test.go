package myconvert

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
	mysqlparquet "github.com/bored-engineer/dblog/mariadb/parquet"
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
	path := filepath.Join(t.TempDir(), "mysql-error.log")
	dst := path + ".mysql_error.parquet"
	runFile := func(force bool) error {
		return run([]string{path}, options{format: "auto", force: force}, &bytes.Buffer{})
	}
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
	first := []byte(errorLine)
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
	verifyFooter(t, path+".mysql_error.parquet", buf.Bytes())
}

func TestRerunSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server_audit.log")
	data := "20260101 00:00:00,server,user,host,1,0,CONNECT,,,0\n"
	writeFile(t, path, data)
	for _, zone := range []string{"UTC", "+02:00"} {
		loc, err := parseZone(zone)
		if err != nil {
			t.Fatal(err)
		}
		if err := run([]string{path}, options{format: "auto", location: loc}, &bytes.Buffer{}); err != nil {
			t.Fatal(err)
		}
		dst := path + ".mysql_audit.parquet"
		verifyFooter(t, dst, []byte(data))
		rows, err := parquet.ReadFile[mysqlparquet.AuditRow](dst)
		if err != nil || len(rows) != 1 {
			t.Fatal(rows, err)
		}
		want := 0
		if zone != "UTC" {
			want = 22
		}
		if rows[0].Timestamp.UTC().Hour() != want {
			t.Fatal(rows)
		}
	}
}

func TestKeepRawFlagAndProvenance(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mysql-error.log")
	writeFile(t, path, errorLine)
	var stdout, stderr bytes.Buffer
	if code := realMain([]string{path}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	dst := path + ".mysql_error.parquet"
	rows, err := parquet.ReadFile[mysqlparquet.ErrorRow](dst)
	if err != nil || len(rows) != 1 || rows[0].Raw != "" {
		t.Fatalf("default raw: %+v err=%v", rows, err)
	}
	firstStat, err := os.Stat(dst)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.SameFile(firstStat, firstStat)
	stdout.Reset()
	stderr.Reset()
	if code := realMain([]string{"--keep-raw", path}, &stdout, &stderr); code != 0 {
		t.Fatalf("keep-raw exit %d: %s", code, stderr.String())
	}
	secondStat, err := os.Stat(dst)
	if err != nil || os.SameFile(firstStat, secondStat) || strings.HasPrefix(stdout.String(), "skipped ") {
		t.Fatalf("keep-raw change did not rebuild output: %q", stdout.String())
	}
	rows, err = parquet.ReadFile[mysqlparquet.ErrorRow](dst)
	if err != nil || len(rows) != 1 || rows[0].Raw != strings.TrimSpace(errorLine) {
		t.Fatalf("keep-raw: %+v err=%v", rows, err)
	}
}
