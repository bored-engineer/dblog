package myconvert

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bored-engineer/dblog/internal/logfile"
	mysqlparquet "github.com/bored-engineer/dblog/mariadb/parquet"
	"github.com/klauspost/compress/zstd"
	"github.com/parquet-go/parquet-go"
)

func TestJSONDiscovery(t *testing.T) {
	dir, dst := t.TempDir(), t.TempDir()
	writeFile(t, filepath.Join(dir, "big.json"), `{"msg":"`+strings.Repeat("x", 1100000)+`"}`)
	writeFile(t, filepath.Join(dir, "partial.json.1"), "broken\n"+`{"msg":"ok"}`)
	writeFile(t, filepath.Join(dir, "package.json"), "{\n  \"name\": \"pkg\"\n}\n")
	var out bytes.Buffer
	o := options{format: "auto", dir: dst, skipInvalid: true}
	if err := run([]string{dir}, o, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "1 invalid skipped") || !strings.Contains(out.String(), "package.json (not a MySQL JSON log)") {
		t.Fatal(out.String())
	}
	for _, name := range []string{"big.json", "partial.json.1"} {
		rows, err := parquet.ReadFile[mysqlparquet.ErrorRow](filepath.Join(dst, name+".mysql_error.parquet"))
		if err != nil || len(rows) != 1 {
			t.Fatalf("%s: %v (%d rows)", name, err, len(rows))
		}
	}
	for _, name := range []string{"broken.json", "audit.log"} {
		path := filepath.Join(dir, name)
		writeFile(t, path, "broken\n")
		if err := run([]string{path}, o, io.Discard); err == nil || !strings.Contains(err.Error(), "1 invalid skipped") {
			t.Fatalf("got %v", err)
		}
	}
}

func TestCompressionAndRepair(t *testing.T) {
	dir := t.TempDir()
	z, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	b, err := base64.StdEncoding.DecodeString("QlpoOTFBWSZTWVDBMFgAAAlfgAAQQAJxEAABBBoiAIQAIAAxQ00wADU9IDT1NGkLEO3EHCVEQjUiNNfpn0/F3JFOFCQUMEwWAA==")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "error.log.2.bz2"), string(b))
	writeFile(t, filepath.Join(dir, "host.err.zst"), string(z.EncodeAll([]byte(errorLine), nil)))
	writeFile(t, filepath.Join(dir, "mysqld.log"), strings.TrimSpace(errorLine)+"\xff")
	var out bytes.Buffer
	if err := run([]string{dir}, options{format: "auto"}, &out); err != nil {
		t.Fatal(err)
	}
	if strings.Count(out.String(), "(1 records)") != 3 || !strings.Contains(out.String(), "invalid UTF-8") {
		t.Fatal(out.String())
	}
	rows, err := parquet.ReadFile[mysqlparquet.ErrorRow](filepath.Join(dir, "mysqld.log.mysql_error.parquet"))
	if err != nil || len(rows) != 1 || !strings.Contains(rows[0].Message, "�") {
		t.Fatalf("%v %v", rows, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := run([]string{dir}, options{ctx: ctx, format: "auto"}, io.Discard); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestStdin(t *testing.T) {
	dir := t.TempDir()
	file, err := os.CreateTemp(t.TempDir(), "in")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if _, err = file.WriteString(errorLine); err != nil {
		t.Fatal(err)
	}
	if _, err = file.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	old := os.Stdin
	os.Stdin = file
	defer func() { os.Stdin = old }()
	if err := run([]string{"-"}, options{format: "error", dir: dir}, io.Discard); err != nil {
		t.Fatal(err)
	}
	rows, err := parquet.ReadFile[mysqlparquet.ErrorRow](filepath.Join(dir, "stdin.mysql_error.parquet"))
	if err != nil || len(rows) != 1 || rows[0].File != "stdin" {
		t.Fatalf("%v %v", rows, err)
	}
	badFile, err := os.CreateTemp(t.TempDir(), "bad")
	if err != nil {
		t.Fatal(err)
	}
	defer badFile.Close()
	badFile.WriteString("garbage\n")
	badFile.Seek(0, 0)
	os.Stdin = badFile
	if err := run([]string{"-"}, options{format: "error", dir: dir}, io.Discard); err == nil || strings.Contains(err.Error(), logfile.TempPrefix) || !strings.HasPrefix(err.Error(), "stdin:") {
		t.Fatalf("unexpected stdin error: %v", err)
	}
}

func TestDetectEdgeCasesAndMultiStreamBzip2(t *testing.T) {
	if got := detect("error.log.gz.gz"); got != "" {
		t.Fatalf("detect(error.log.gz.gz) = %q, want empty", got)
	}
	if got := detect("db01-slow.log"); got != "slow" {
		t.Fatalf("detect(db01-slow.log) = %q, want slow", got)
	}
	if got := detect("db01-slow.log.1.gz"); got != "slow" {
		t.Fatalf("detect(db01-slow.log.1.gz) = %q, want slow", got)
	}
	b, err := base64.StdEncoding.DecodeString("QlpoOTFBWSZTWVDBMFgAAAlfgAAQQAJxEAABBBoiAIQAIAAxQ00wADU9IDT1NGkLEO3EHCVEQjUiNNfpn0/F3JFOFCQUMEwWAA==")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "error.log.bz2")
	writeFile(t, path, string(b)+string(b))
	if err := run([]string{path}, options{format: "auto"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	rows, err := parquet.ReadFile[mysqlparquet.ErrorRow](path + ".mysql_error.parquet")
	if err != nil || len(rows) != 2 {
		t.Fatalf("got %d rows, err=%v", len(rows), err)
	}
	var out bytes.Buffer
	if err := run([]string{path}, options{format: "auto"}, &out); err != nil || !strings.HasPrefix(out.String(), "skipped ") {
		t.Fatalf("rerun: out=%q err=%v", out.String(), err)
	}
	corrupt := filepath.Join(t.TempDir(), "error.log.bz2")
	writeFile(t, corrupt, string(b)+"trailing garbage")
	if err := run([]string{corrupt}, options{format: "auto"}, io.Discard); err == nil {
		t.Fatal("corrupt bzip2 accepted")
	}
}

func TestEnterpriseAndPerconaAuditDiscovery(t *testing.T) {
	dir, dst := t.TempDir(), t.TempDir()
	writeFile(t, filepath.Join(dir, "audit_log.json"), "[\n"+
		`{"timestamp":"2026-01-01 03:04:05","id":1,"class":"general","event":"status","connection_id":9,"account":{"user":"app","host":"10.0.0.1"},"general_data":{"command":"Query","sql_command":"select","query":"SELECT 1","status":0}}`+"\n]\n")
	writeFile(t, filepath.Join(dir, "percona.jsonl"),
		`{"audit_record":{"name":"Query","record":"4_2026-01-01T00:00:00","timestamp":"2026-01-01T03:04:05 UTC","command_class":"select","connection_id":"3","status":0,"sqltext":"SELECT 2","user":"root","db":"shop"}}`+"\n")
	writeFile(t, filepath.Join(dir, "audit_log.xml"),
		`<AUDIT><AUDIT_RECORD NAME="Query" RECORD="8_2026-01-01T00:00:00" TIMESTAMP="2026-01-01T03:04:05Z" COMMAND_CLASS="insert" CONNECTION_ID="5" STATUS="0" SQLTEXT="INSERT INTO t VALUES (1)" USER="app" DB="shop"/></AUDIT>`)
	if err := run([]string{dir}, options{format: "auto", dir: dst}, io.Discard); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		file, obj, cmd string
	}{
		{"audit_log.json", "SELECT 1", "select"},
		{"percona.jsonl", "SELECT 2", "select"},
		{"audit_log.xml", "INSERT INTO t VALUES (1)", "insert"},
	} {
		rows, err := parquet.ReadFile[mysqlparquet.AuditRow](filepath.Join(dst, tc.file+".mysql_audit.parquet"))
		if err != nil || len(rows) != 1 || rows[0].Object != tc.obj || rows[0].SQLCommand != tc.cmd {
			t.Fatalf("%s: rows=%+v err=%v", tc.file, rows, err)
		}
	}
}

func TestOutputRoots(t *testing.T) {
	dir := t.TempDir()
	for _, paths := range [][]string{{"a/db", "b/db"}, {"-", "db"}, {"..", "db"}} {
		if err := logfile.ValidateInputs(paths, dir); err == nil {
			t.Fatalf("accepted %v", paths)
		}
	}
	for _, name := range []string{"one", "two"} {
		sub := filepath.Join(dir, name)
		if err := os.Mkdir(sub, 0700); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(sub, "error.log"), errorLine)
	}
	dst := t.TempDir()
	paths := []string{filepath.Join(dir, "one"), filepath.Join(dir, "two")}
	if err := run(paths, options{format: "auto", dir: dst}, io.Discard); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"one", "two"} {
		if _, err := os.Stat(filepath.Join(dst, name, "error.log.mysql_error.parquet")); err != nil {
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
	err = logfile.FromStdin(ctx, "json", dir, os.Stdin, func(string) error { return io.ErrUnexpectedEOF })
	if err != context.DeadlineExceeded {
		t.Fatal(err)
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) > 0 {
		t.Fatal(files, err)
	}
}

func TestRemoveSourceAndParallelJobs(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := realMain([]string{"--jobs", "0", t.TempDir()}, &stdout, &stderr); code != 2 || !strings.Contains(stderr.String(), "invalid --jobs") {
		t.Fatalf("exit=%d stderr=%q", code, stderr.String())
	}

	dir := t.TempDir()
	for i := range 10 {
		writeFile(t, filepath.Join(dir, fmt.Sprintf("host-%02d.err", i)), errorLine)
	}
	bad := filepath.Join(dir, "bad.err")
	writeFile(t, bad, "not a mysql error log\n")
	empty := filepath.Join(dir, "empty.err")
	writeFile(t, empty, "")

	stdout.Reset()
	stderr.Reset()
	code := realMain([]string{"-j", "4", "--remove-source", "--remove-active", dir}, &stdout, &stderr)
	if code != 1 || !strings.Contains(stderr.String(), "bad.err") {
		t.Fatalf("exit=%d stderr=%q", code, stderr.String())
	}
	for i := range 10 {
		src := filepath.Join(dir, fmt.Sprintf("host-%02d.err", i))
		if _, err := os.Stat(src); !os.IsNotExist(err) {
			t.Errorf("%s was not removed", src)
		}
		rows, err := parquet.ReadFile[mysqlparquet.ErrorRow](src + ".mysql_error.parquet")
		if err != nil || len(rows) != 1 || rows[0].Message != "a" {
			t.Errorf("%s: rows=%+v err=%v", src, rows, err)
		}
	}
	if _, err := os.Stat(bad); err != nil {
		t.Fatalf("failed source file should be kept: %v", err)
	}
	if _, err := os.Stat(empty); err != nil {
		t.Fatalf("empty source file should be kept: %v", err)
	}

	// Already-converted file should be removed when rerun with --remove-source.
	rerun := filepath.Join(t.TempDir(), "mysql-error.log")
	writeFile(t, rerun, errorLine)
	if err := run([]string{rerun}, options{format: "auto"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := realMain([]string{"--remove-source", "--remove-active", rerun}, &stdout, &stderr); code != 0 {
		t.Fatalf("rerun exit=%d stderr=%q", code, stderr.String())
	}
	if _, err := os.Stat(rerun); !os.IsNotExist(err) {
		t.Fatal("rerun with --remove-source did not remove already-current source")
	}
	if _, err := os.Stat(rerun + ".mysql_error.parquet"); err != nil {
		t.Fatal(err)
	}
}

func TestStdinCleanupKeepsReplacement(t *testing.T) {
	dir := t.TempDir()
	in, err := os.CreateTemp(t.TempDir(), "in")
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	old := os.Stdin
	os.Stdin = in
	defer func() { os.Stdin = old }()
	var replaced string
	err = logfile.FromStdin(context.Background(), "json", dir, os.Stdin, func(path string) error {
		replaced = path
		if err := os.Rename(path, path+".moved"); err != nil {
			return err
		}
		return os.WriteFile(path, []byte("other"), 0600)
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(replaced); err != nil || string(got) != "other" {
		t.Fatal(string(got), err)
	}
}
