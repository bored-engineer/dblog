package main

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	mysqlparquet "github.com/bored-engineer/mysqllog/parquet"
	"github.com/parquet-go/parquet-go"
)

const auditEvent = `{"timestamp":"2026-01-01 03:04:05","id":0,"class":"audit","event":"startup","connection_id":0}`

func TestDetectRotatedNames(t *testing.T) {
	for name, want := range map[string]string{
		"mysqld.log-20261221":                  "error",
		"mysqld.log-20261221.gz":               "error",
		"error.log-20261221-1766275200":        "error",
		"host.err-20261221":                    "error",
		"host.err-old":                         "error",
		"slow.log.old":                         "slow",
		"db01-slow.log-20261221":               "slow",
		"audit_filter.log":                     "audit",
		"audit_filter.20260101T000000-1.log":   "audit",
		"audit.20260101T000000.log":            "audit",
		"audit.20260101T000000.log.gz":         "audit",
		"audit.20260101T000000.xml":            "audit",
		"audit.20260101T000000.json":           "json",
		"audit.20260101T000000.log.1234-1.enc": "",
		"notes-2026":                           "",
		"syslog":                               "",
	} {
		if got := detect(name); got != want {
			t.Errorf("detect(%s) = %q, want %q", name, got, want)
		}
	}
}

func TestJSONSniffing(t *testing.T) {
	pretty := "[\n  {\n    " + strings.ReplaceAll(strings.Trim(auditEvent, "{}"), ",", ",\n    ") + "\n  }"
	for _, tc := range []struct{ name, data, suffix string }{
		{"one-line audit", "[\n" + auditEvent + "\n]\n", ".mysql_audit.parquet"},
		{"pretty audit", pretty + "\n]\n", ".mysql_audit.parquet"},
		{"active pretty audit", pretty + ",\n", ".mysql_audit.parquet"},
	} {
		for _, explicit := range []bool{false, true} {
			dir := t.TempDir()
			path := filepath.Join(dir, "a.json")
			writeFile(t, path, tc.data)
			arg := dir
			if explicit {
				arg = path
			}
			if err := run([]string{arg}, options{format: "auto"}, io.Discard); err != nil {
				t.Fatalf("%s explicit=%v: %v", tc.name, explicit, err)
			}
			rows, err := parquet.ReadFile[mysqlparquet.AuditRow](path + tc.suffix)
			if err != nil || len(rows) != 1 || rows[0].Operation != "startup" {
				t.Fatal(tc.name, rows, err)
			}
		}
	}
	// A first line cut short by rotation must be reported, not hidden.
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "err.json"), "cut short\"}\n{\"msg\":\"a\"}\n")
	if err := run([]string{dir}, options{format: "auto"}, io.Discard); err == nil || !strings.Contains(err.Error(), "line 1") {
		t.Fatal(err)
	}
	// Unrelated documents are still skipped.
	dir = t.TempDir()
	writeFile(t, filepath.Join(dir, "a.json"), "{\n \"items\": [\n  {\"msg\": \"x\"}\n ]\n}\n")
	writeFile(t, filepath.Join(dir, "b.json"), "[\n {\n  \"timestamp\": \"2026-01-01 00:00:00\",\n  \"event\": \"x\"\n }\n]\n")
	writeFile(t, filepath.Join(dir, "error.log"), errorLine)
	var out bytes.Buffer
	if err := run([]string{dir}, options{format: "auto"}, &out); err != nil || strings.Count(out.String(), "not a MySQL JSON log") != 2 {
		t.Fatal(err, out.String())
	}
}

func TestRemoveSourceKeepsIncomplete(t *testing.T) {
	dir := t.TempDir()
	text, audit := filepath.Join(dir, "error.log"), filepath.Join(dir, "audit.json")
	writeFile(t, text, "unrecognized\n"+errorLine)
	writeFile(t, audit, "[\n"+auditEvent+"\n]\ngarbage")
	// The second run finds current output and must reach the same decision.
	for range 2 {
		var out bytes.Buffer
		if err := run([]string{dir}, options{format: "auto", removeSource: true, skipInvalid: true}, &out); err != nil {
			t.Fatal(err)
		}
		if strings.Count(out.String(), "kept ") != 2 {
			t.Fatal(out.String())
		}
		for _, path := range []string{text, audit} {
			if _, err := os.Stat(path); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestRemoveSourceRechecksInput(t *testing.T) {
	path := filepath.Join(t.TempDir(), "error.log")
	writeFile(t, path, errorLine)
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	before, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	_ = os.SameFile(before, before)
	writeFile(t, path, errorLine+errorLine)
	if err := removeSource(f, before); err == nil || !strings.Contains(err.Error(), "source kept") {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
}

func TestOverlappingInputs(t *testing.T) {
	for _, jobs := range []int{1, 4} {
		dir := t.TempDir()
		path := filepath.Join(dir, "error.log")
		writeFile(t, path, errorLine)
		var out bytes.Buffer
		if err := run([]string{dir, path, path}, options{format: "auto", jobs: jobs, removeSource: true}, &out); err != nil {
			t.Fatal(err)
		}
		if strings.Count(out.String(), "(1 records)") != 1 {
			t.Fatal(out.String())
		}
	}
}

func TestPublishWithoutHardLinks(t *testing.T) {
	defer func() { link, beforePublish = os.Link, nil }()
	link = func(string, string) error { return errors.ErrUnsupported }
	dir := t.TempDir()
	path := filepath.Join(dir, "error.log")
	dst := path + ".mysql_error.parquet"
	writeFile(t, path, errorLine)
	if err := run([]string{path}, options{format: "auto"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	if rows, err := parquet.ReadFile[mysqlparquet.ErrorRow](dst); err != nil || len(rows) != 1 {
		t.Fatal(rows, err)
	}
	if err := os.Remove(dst); err != nil {
		t.Fatal(err)
	}
	beforePublish = func(_, dst string) { writeFile(t, dst, "other") }
	if err := run([]string{path}, options{format: "auto"}, io.Discard); !errors.Is(err, fs.ErrExist) {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(dst); err != nil || string(b) != "other" {
		t.Fatal(string(b), err)
	}
	if got := names(t, dir); len(got) != 2 {
		t.Fatal(got)
	}
	if err := publish(filepath.Join(dir, "missing"), filepath.Join(dir, "new")); err == nil || slices.Contains(names(t, dir), "new") {
		t.Fatal("failed publish left a placeholder", err)
	}
}

func TestDryRunAndIgnoredFiles(t *testing.T) {
	dir, dst := t.TempDir(), filepath.Join(t.TempDir(), "out")
	path := filepath.Join(dir, "error.log")
	writeFile(t, path, errorLine)
	writeFile(t, filepath.Join(dir, "notes.txt"), "x")
	var stdout, stderr bytes.Buffer
	if code := realMain([]string{"--dry-run", "--remove-source", "-o", dst, dir}, &stdout, &stderr); code != 0 {
		t.Fatal(stderr.String())
	}
	for _, want := range []string{path + " -> " + filepath.Join(dst, "error.log.mysql_error.parquet"), "ignored " + filepath.Join(dir, "notes.txt")} {
		if !strings.Contains(stdout.String(), want) {
			t.Fatalf("missing %q in %q", want, stdout.String())
		}
	}
	if _, err := os.Stat(dst); !errors.Is(err, fs.ErrNotExist) || len(names(t, dir)) != 2 {
		t.Fatal("dry run wrote files", err)
	}
	if err := run([]string{"-"}, options{format: "error", dryRun: true}, io.Discard); err == nil {
		t.Fatal("accepted stdin")
	}
	stdout.Reset()
	if code := realMain([]string{dir}, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "ignored 1 files") {
		t.Fatal(code, stdout.String())
	}
}

func TestVersionFlag(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := realMain([]string{"--version"}, &stdout, &stderr); code != 0 || !strings.HasPrefix(stdout.String(), "mysqllog2parquet "+version) {
		t.Fatal(code, stdout.String(), stderr.String())
	}
}

func TestAuditKeepRaw(t *testing.T) {
	const line = "20260101 00:00:00,server,user,host,1,0,CONNECT,,,0"
	path := filepath.Join(t.TempDir(), "server_audit.log")
	writeFile(t, path, line+"\n")
	for _, keep := range []bool{false, true} {
		if err := run([]string{path}, options{format: "auto", keepRaw: keep}, io.Discard); err != nil {
			t.Fatal(err)
		}
		rows, err := parquet.ReadFile[mysqlparquet.AuditRow](path + ".mysql_audit.parquet")
		if err != nil || len(rows) != 1 || (rows[0].Raw == line) != keep {
			t.Fatal(keep, rows, err)
		}
	}
}
