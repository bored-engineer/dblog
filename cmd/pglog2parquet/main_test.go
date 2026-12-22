package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/parquet-go/parquet-go"
)

func put(t *testing.T, path, data string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}
func read(t *testing.T, path string) []row {
	t.Helper()
	rows, err := parquet.ReadFile[row](path + ".postgres.parquet")
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func TestDirectory(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "postgresql.log.2026-07-18-03")
	const prefix = "2026-07-18 03:10:56 UTC::@:[1333]:LOG:  "
	const msg = "AUDIT: SESSION,4294967297,2,READ,SELECT,TABLE,public.t,\"SELECT 1,2\",<none>,0"
	put(t, path, prefix+"ready\n"+prefix+msg+"\n"+prefix+"AUDIT: malformed\n")
	sub := filepath.Join(root, "log")
	if err := os.Mkdir(sub, 0700); err != nil {
		t.Fatal(err)
	}
	json := filepath.Join(sub, "postgres.json")
	put(t, json, `{"timestamp":"2026-07-18 03:10:56.123 UTC","user":"alice","pid":1333,"remote_port":65535,"txid":4294967295,"query_id":-12345678901,"session_start":"2026-07-18 03:00:00 UTC","message":"hello"}`)
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := io.WriteString(gz, "2026-07-18 03:10:56 UTC,alice,db,123,,,,,,,,LOG,00000,hello\n"); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	csv := filepath.Join(sub, "postgres.csv.gz")
	put(t, csv, buf.String())
	for range 2 {
		if err := run(context.Background(), []string{root}, options{format: "auto", force: false}, io.Discard); err != nil {
			t.Fatal(err)
		}
	}
	rows := read(t, path)
	if len(rows) != 2 || rows[0].SessionStart != nil || rows[1].Message != "AUDIT: malformed" {
		t.Fatal(rows)
	}
	audits, err := parquet.ReadFile[auditRow](path + ".pgaudit.parquet")
	if err != nil || len(audits) != 1 {
		t.Fatal(audits, err)
	}
	a := audits[0]
	if a.PID != 1333 || a.Rows == nil || *a.Rows != 0 || a.StatementID != 4294967297 || a.Statement != "SELECT 1,2" {
		t.Fatalf("%+v", a)
	}
	r := read(t, json)[0]
	if r.RemotePort != 65535 || r.TXID != 4294967295 || r.QueryID != -12345678901 || r.Timestamp.Nanosecond() != 123000000 || r.SessionStart == nil || r.SessionStart.Hour() != 3 {
		t.Fatal(r)
	}
	if r := read(t, csv)[0]; r.Message != "hello" || r.User != "alice" {
		t.Fatal(r)
	}
	if _, err := os.Stat(path + ".postgres.parquet.postgres.parquet"); !os.IsNotExist(err) {
		t.Fatal("reprocessed output")
	}
}

func TestFailedReplacement(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "db.json")
	put(t, path, `{"timestamp":"2026-07-18 03:10:56 UTC","pid":1} {`)
	put(t, path+".postgres.parquet", "previous")
	if err := run(context.Background(), []string{dir}, options{format: "auto", force: true}, io.Discard); err == nil {
		t.Fatal("accepted truncated input")
	}
	if b, err := os.ReadFile(path + ".postgres.parquet"); err != nil || string(b) != "previous" {
		t.Fatal(string(b), err)
	}
	if ls, err := os.ReadDir(dir); err != nil || len(ls) != 2 {
		t.Fatal(ls, err)
	}
	put(t, path, `{"timestamp":"2026-07-18 03:10:56 UTC","remote_port":65536}`)
	if err := run(context.Background(), []string{dir}, options{format: "auto", force: true}, io.Discard); err == nil {
		t.Fatal("wrapped port")
	}
}

func TestAuditOnlyAndRetry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db.json")
	const audit = `{"timestamp":"2026-07-18 03:10:56.123 UTC","pid":123,"user":"alice","line_num":4,"txid":4294967295,"query_id":-42,"message":"AUDIT: OBJECT,1,2,READ,SELECT,TABLE,public.t,select,<none>"}`
	const normal = `{"timestamp":"2026-07-18 03:10:57 UTC","pid":123,"message":"normal"}`
	runOne := func(force bool) {
		t.Helper()
		if err := run(context.Background(), []string{path}, options{format: "auto", force: force}, io.Discard); err != nil {
			t.Fatal(err)
		}
	}
	pg, au := path+".postgres.parquet", path+".pgaudit.parquet"
	put(t, path, audit)
	runOne(false)
	if _, err := os.Stat(pg); !os.IsNotExist(err) {
		t.Fatal("unexpected ordinary file")
	}
	a, err := parquet.ReadFile[auditRow](au)
	if err != nil || len(a) != 1 || a[0].LineNum != 4 || a[0].TXID != 4294967295 || a[0].QueryID != -42 || a[0].Rows != nil || a[0].User != "alice" {
		t.Fatal(a, err)
	}
	old, _ := os.Stat(au)
	put(t, path, audit+"\n"+normal)
	runOne(false)
	now, err := os.Stat(au)
	if err != nil || os.SameFile(old, now) || len(read(t, path)) != 1 {
		t.Fatal("failed to refresh both streams")
	}
	put(t, path, normal)
	runOne(false)
	if _, err := os.Stat(au); !os.IsNotExist(err) {
		t.Fatal("stale audit file")
	}
}
