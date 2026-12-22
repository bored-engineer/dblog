package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/parquet-go/parquet-go"
)

func TestDirectoryFilterAndProvenance(t *testing.T) {
	root, dst := t.TempDir(), t.TempDir()
	dir := filepath.Join(root, "nested")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	const prefix = "2026-07-18 03:10:56 UTC,alice,db,123,,,,,,,,LOG,00000,"
	put(t, filepath.Join(dir, "db.csv.1"), "bad\n"+prefix+"\"two\nlines\"\n"+prefix+"\"AUDIT: SESSION,1,2,READ,SELECT,TABLE,public.t,SELECT 1,<none>,0\"\n")
	put(t, filepath.Join(dir, "other.json"), "broken")
	var out bytes.Buffer
	o := options{format: "csv", dir: dst, skipInvalid: true}
	if err := run(context.Background(), []string{root}, o, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "1 invalid skipped") {
		t.Fatal(out.String())
	}
	const rel = "nested/db.csv.1"
	path := filepath.Join(dst, rel)
	rows := read(t, path)
	if len(rows) != 1 || rows[0].LogFile != rel || rows[0].LogLine != 2 {
		t.Fatal(rows)
	}
	audit, err := parquet.ReadFile[auditRow](path + ".pgaudit.parquet")
	if err != nil || len(audit) != 1 || audit[0].LogFile != rel || audit[0].LogLine != 4 {
		t.Fatal(audit, err)
	}
	o.skipInvalid = false
	if err := run(context.Background(), []string{root}, o, io.Discard); err == nil {
		t.Fatal("reused output with different skip policy")
	}
}

func TestStdin(t *testing.T) {
	dir := t.TempDir()
	f, err := os.CreateTemp(t.TempDir(), "in")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err = f.WriteString("bad\n" + `{"timestamp":"2026-07-18 03:10:56 UTC","pid":1}`); err != nil {
		t.Fatal(err)
	}
	if _, err = f.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	old := os.Stdin
	os.Stdin = f
	defer func() { os.Stdin = old }()
	o := options{format: "json", dir: dir, skipInvalid: true}
	if err := run(context.Background(), []string{"-"}, o, io.Discard); err != nil {
		t.Fatal(err)
	}
	rows := read(t, filepath.Join(dir, "stdin"))
	if len(rows) != 1 || rows[0].LogFile != "stdin" || rows[0].LogLine != 2 {
		t.Fatal(rows)
	}
}

func TestOutputRoots(t *testing.T) {
	dir := t.TempDir()
	for _, paths := range [][]string{{"a/db", "b/db"}, {"-", "db"}, {"..", "db"}} {
		if err := validateInputs(paths, dir); err == nil {
			t.Fatalf("accepted %v", paths)
		}
	}
	for _, name := range []string{"one", "two"} {
		sub := filepath.Join(dir, name)
		if err := os.Mkdir(sub, 0700); err != nil {
			t.Fatal(err)
		}
		put(t, filepath.Join(sub, "db.log"), textLine)
	}
	dst := t.TempDir()
	paths := []string{filepath.Join(dir, "one"), filepath.Join(dir, "two")}
	if err := run(context.Background(), paths, options{format: "auto", dir: dst}, io.Discard); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"one", "two"} {
		if _, err := os.Stat(filepath.Join(dst, name, "db.log.postgres.parquet")); err != nil {
			t.Fatal(err)
		}
	}
}

func TestInterruptedStdin(t *testing.T) {
	readEnd, writeEnd, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer readEnd.Close()
	defer writeEnd.Close()
	old := os.Stdin
	os.Stdin = readEnd
	defer func() { os.Stdin = old }()
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	err = fromStdin(ctx, "json", dir, func(string) error { return io.ErrUnexpectedEOF })
	if err != context.DeadlineExceeded {
		t.Fatal(err)
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) > 0 {
		t.Fatal(files, err)
	}
}
