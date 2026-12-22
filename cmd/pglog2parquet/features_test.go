package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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
	if len(rows) != 2 || rows[0].LogFile != rel || rows[0].LogLine != 2 || rows[0].PGAudit != nil {
		t.Fatal(rows)
	}
	if rows[1].LogFile != rel || rows[1].LogLine != 4 || rows[1].PGAudit == nil || rows[1].Message != "" {
		t.Fatal(rows[1])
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
	var out bytes.Buffer
	if err := run(context.Background(), []string{"-"}, o, &out); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), ".pglog2parquet.tmp") || !strings.Contains(out.String(), "stdin: 1 invalid skipped") {
		t.Fatalf("unexpected stdin output: %q", out.String())
	}
	rows := read(t, filepath.Join(dir, "stdin"))
	if len(rows) != 1 || rows[0].LogFile != "stdin" || rows[0].LogLine != 2 {
		t.Fatal(rows)
	}
}

func TestMultiStreamBzip2(t *testing.T) {
	bz, err := hex.DecodeString("425a683931415926535985ce25270000075f80001040027bd04884860a162040102000228c91e8d35183486d429a3401a0003c44a710431919029d1d1ea4256ec6c5ab82a82eae281eeda0cdf8bb9229c284842e712938")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "multi.log.bz2")
	put(t, path, string(bz)+string(bz))
	if _, err := runOutput(t, []string{path}, "auto", false); err != nil {
		t.Fatal(err)
	}
	if rows := read(t, path); len(rows) != 2 {
		t.Fatalf("got %d rows, want 2", len(rows))
	}
	// Rerun must see matching SHA-256 and skip cleanly.
	out, err := runOutput(t, []string{path}, "auto", false)
	if err != nil || !strings.HasPrefix(out, "skipped ") {
		t.Fatalf("rerun: out=%q err=%v", out, err)
	}
	// Trailing non-bzip2 data after a valid stream must fail.
	corrupt := filepath.Join(t.TempDir(), "corrupt.log.bz2")
	put(t, corrupt, string(bz)+"trailing garbage")
	if _, err := runOutput(t, []string{corrupt}, "auto", false); err == nil {
		t.Fatal("corrupt bzip2 accepted")
	}
}

func TestEmptyFilesAndRealMain(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "a.log")
	empty := filepath.Join(dir, "empty.log")
	put(t, good, textLine)
	put(t, empty, "")
	out, err := runOutput(t, []string{dir}, "auto", false)
	if err != nil || !strings.Contains(out, "empty.log (empty)") {
		t.Fatalf("out=%q err=%v", out, err)
	}
	if exists(empty + ".postgres.parquet") {
		t.Fatal("created output for empty file")
	}
	// Emptying a previously converted file must not destroy its output.
	put(t, good, "")
	if _, err := runOutput(t, []string{good}, "auto", false); err == nil || !strings.Contains(err.Error(), "previous output retained") {
		t.Fatalf("got %v", err)
	}
	if !exists(good + ".postgres.parquet") {
		t.Fatal("deleted previous output on empty input")
	}

	if _, err := os.Stat("/dev/null"); err == nil {
		if _, err := runOutput(t, []string{"/dev/null"}, "text", false); err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("/dev/null: got %v", err)
		}
	}

	valid := filepath.Join(t.TempDir(), "db.log")
	put(t, valid, textLine)
	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{nil, 2, "Usage"},
		{[]string{"-h"}, 0, "Usage"},
		{[]string{"--help"}, 0, "Usage"},
		{[]string{"--bogus"}, 2, "unknown flag"},
		{[]string{"--format", "bogus", valid}, 2, `unknown --format "bogus"`},
		{[]string{"--prefix", "%m %Z", valid}, 2, "unsupported log_line_prefix"},
		{[]string{"--timezone", "Mars/Olympus", valid}, 2, "Mars/Olympus"},
		{[]string{filepath.Join(dir, "missing.log")}, 1, "missing.log"},
		{[]string{valid}, 0, ""},
	} {
		var stdout, stderr bytes.Buffer
		if code := realMain(tc.args, &stdout, &stderr); code != tc.code || !strings.Contains(stderr.String(), tc.want) {
			t.Fatalf("%v: exit %d, stderr %q", tc.args, code, stderr.String())
		}
	}

	custom := filepath.Join(t.TempDir(), "custom.log")
	outDir := t.TempDir()
	put(t, custom, "1784344256.123 [77] alice/shop LOG:  statement: SELECT 1\n")
	var stdout, stderr bytes.Buffer
	if code := realMain([]string{custom, "--prefix", "%n [%p] %u/%d ", "--keep-message", "-o", outDir}, &stdout, &stderr); code != 0 {
		t.Fatalf("custom prefix exit %d: %s", code, stderr.String())
	}
	rows := read(t, filepath.Join(outDir, "custom.log"))
	if len(rows) != 1 || rows[0].PID != 77 || rows[0].User != "alice" || rows[0].Dbname != "shop" || rows[0].Message != "statement: SELECT 1" || rows[0].StatementLog == nil || rows[0].StatementLog.SQL != "SELECT 1" {
		t.Fatalf("%+v", rows)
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
