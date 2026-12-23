package pgconvert

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bored-engineer/dblog/internal/logfile"
	pgparquet "github.com/bored-engineer/dblog/postgres/parquet"
	"github.com/parquet-go/parquet-go"
)

func TestRemoveSourceKeepsRepairedInput(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db.log")
	put(t, path, strings.Replace(textLine, "hello", "caf\xe9", 1))
	// The second run finds the output current and must also keep it.
	for range 2 {
		code, out, errOut := runMain("--remove-source", path)
		if code != 0 || !strings.Contains(out, "source kept, malformed Unicode was replaced") || !exists(path) {
			t.Fatalf("exit=%d out=%q err=%q", code, out, errOut)
		}
	}
}

func TestMismatchedPrefix(t *testing.T) {
	other := "2026-07-18 03:10:56.123 UTC [2] [user=a,db=b] ERROR:  boom\n"
	dir := t.TempDir()
	path := filepath.Join(dir, "db.log")
	put(t, path, textLine+other+other)
	code, _, errOut := runMain(path)
	if code != 1 || !strings.Contains(errOut, "2 lines look like PostgreSQL records") || !strings.Contains(errOut, "--prefix") || exists(path+".postgres.parquet") {
		t.Fatalf("exit=%d err=%q", code, errOut)
	}
	assertNoTemps(t, dir)
	if code, out, errOut := runMain("--skip-invalid", path); code != 0 || !strings.Contains(out, "2 of them look like") || len(read(t, path)) != 1 {
		t.Fatalf("exit=%d out=%q err=%q", code, out, errOut)
	}
	if code, out, _ := runMain("--skip-invalid", path); code != 0 || !strings.Contains(out, "existing output lacks 2 lines") {
		t.Fatalf("exit=%d out=%q", code, out)
	}

	// A minority is only reported, and other programs' output never counts.
	put(t, path, textLine+textLine+other+strings.Repeat("* curl trace\n", 9))
	if code, out, errOut := runMain("--force", path); code != 0 || !strings.Contains(out, "1 of them look like") {
		t.Fatalf("exit=%d out=%q err=%q", code, out, errOut)
	}

	// An unsupported prefix interleaved with a curl marker still counts as mismatched.
	put(t, path, textLine+textLine+"* "+other)
	if code, out, errOut := runMain("--force", path); code != 0 || !strings.Contains(out, "1 of them look like") {
		t.Fatalf("exit=%d out=%q err=%q", code, out, errOut)
	}
}

func TestInterleavedCurlOutput(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "postgresql.log")
	const p = "2026-07-18 03:10:56 UTC:10.0.0.1(54321):alice@mydb:[1334]:"
	log := strings.Join([]string{
		"* Connected to rdsauthproxy (127.0.0.1) port 1108",
		"> POST /authenticateRequest HTTP/1.1",
		"Host: rdsauthproxy:1108",
		"< HTTP/1.1 200 OK",
		"* " + p + "LOG:  execute s1: SELECT * FROM users WHERE id = $1",
		p + "DETAIL:  parameters: $1 = '42'",
		"Connection #0 to host rdsauthproxy left intact",
		"< " + p + "LOG:  AUDIT: SESSION,1,1,DDL,CREATE TABLE,,,CREATE TABLE t (id int),<not logged>",
		"Content-Length: 0",
	}, "\n") + "\n"
	put(t, path, log)

	code, out, errOut := runMain(path)
	if code != 0 {
		t.Fatalf("exit=%d out=%q err=%q", code, out, errOut)
	}
	if !strings.Contains(out, "skipped 6 unrecognized lines") || strings.Contains(out, "look like PostgreSQL") {
		t.Fatalf("unexpected output: %q", out)
	}
	rows := read(t, path)
	if len(rows) != 2 {
		t.Fatalf("got %d rows, want 2: %+v", len(rows), rows)
	}
	if rows[0].LogLine != 5 || rows[0].StatementLog == nil || rows[0].StatementLog.Kind != "execute" ||
		len(rows[0].StatementLog.Parameters) != 1 || rows[0].StatementLog.Parameters[0].Value != "42" {
		t.Errorf("row 0: %+v (stmt=%+v)", rows[0], rows[0].StatementLog)
	}
	if rows[1].LogLine != 8 || rows[1].PGAudit == nil || rows[1].PGAudit.Command != "CREATE TABLE" {
		t.Errorf("row 1: %+v (audit=%+v)", rows[1], rows[1].PGAudit)
	}
}

func TestEmptyCompressedInput(t *testing.T) {
	dir := t.TempDir()
	for _, suffix := range logfile.CompressionSuffixes {
		put(t, filepath.Join(dir, "db.log"+suffix), "")
	}
	code, out, errOut := runMain(dir)
	if code != 0 || strings.Count(out, "(empty)") != len(logfile.CompressionSuffixes) {
		t.Fatalf("exit=%d out=%q err=%q", code, out, errOut)
	}
}

func TestSyslogAndCloud(t *testing.T) {
	dir := t.TempDir()
	data, err := os.ReadFile(filepath.Join("..", "..", "postgres", "testdata", "versions", "pg18", "syslog"))
	if err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(dir, "messages.log"), string(data))
	put(t, filepath.Join(dir, "cloud.json"), `{"textPayload":"2026-07-18 03:10:56 UTC <bob> LOG:  hi"}`+"\n")
	if code, out, errOut := runMain("--format", "syslog", dir); code != 0 || strings.Contains(out, "cloud") {
		t.Fatalf("exit=%d out=%q err=%q", code, out, errOut)
	}
	kinds, failed := map[string]bool{}, 0
	for _, r := range read(t, filepath.Join(dir, "messages.log")) {
		if r.Event != nil {
			kinds[r.Event.Kind] = true
			if r.Message == "" {
				t.Errorf("%s event without its message", r.Event.Kind)
			}
			if r.Event.Kind == "deadlock" && len(r.Event.Waits) != 2 {
				t.Errorf("%+v", r.Event)
			}
		}
		if r.Connection != nil && r.Connection.FailureReason != "" {
			failed++
			if r.Message == "" {
				t.Error("failed connection without its message")
			}
		}
	}
	if len(kinds) != 9 || failed < 5 {
		t.Errorf("kinds=%v failed=%d", kinds, failed)
	}

	if code, _, errOut := runMain("--format", "cloud-logging", dir); code != 1 || !strings.Contains(errOut, "log_line_prefix") {
		t.Fatalf("exit=%d err=%q", code, errOut)
	}
	if code, _, errOut := runMain("--format", "cloud-logging", "--prefix", "%t <%u> ", dir); code != 0 {
		t.Fatalf("exit=%d err=%q", code, errOut)
	}
	if rows := read(t, filepath.Join(dir, "cloud.json")); len(rows) != 1 || rows[0].User != "bob" {
		t.Errorf("%+v", rows)
	}
}

func TestOutputFailures(t *testing.T) {
	newOutput := func(t *testing.T) *output {
		o := &output{path: filepath.Join(t.TempDir(), "x.parquet")}
		if err := o.add(pgparquet.Row{}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(o.cleanup)
		return o
	}
	source := &sourceReader{ctx: context.Background(), sum: sha256.New()}

	t.Run("create", func(t *testing.T) {
		o := &output{path: filepath.Join(t.TempDir(), "missing", "x.parquet")}
		if err := o.add(pgparquet.Row{}); err == nil {
			t.Error("created a file in a missing directory")
		}
	})
	t.Run("write", func(t *testing.T) {
		o := newOutput(t)
		o.tmp.Close()
		if err := o.finish(metadata{}, source); err == nil {
			t.Error("finished without writing")
		}
	})
	t.Run("flush", func(t *testing.T) {
		old := flushBytes
		flushBytes = 0
		t.Cleanup(func() { flushBytes = old })
		o := newOutput(t)
		o.tmp.Close()
		err := o.flushIfNeeded()
		// The writer may hold the error back until it is closed.
		if err == nil && o.finish(metadata{}, source) == nil {
			t.Error("flushed to a closed file")
		}
	})
	t.Run("replaced before finish", func(t *testing.T) {
		o := newOutput(t)
		path := o.tmp.Name()
		if err := o.tmp.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path, path+".moved"); err != nil {
			t.Fatal(err)
		}
		put(t, path, "someone else")
		o.cleanup()
		if got, err := os.ReadFile(path); err != nil || string(got) != "someone else" {
			t.Fatal(err, string(got))
		}
	})
	t.Run("changed source", func(t *testing.T) {
		o := newOutput(t)
		if err := o.finish(metadata{}, &sourceReader{sum: sha256.New(), expected: "other"}); err == nil {
			t.Error("accepted a changed source")
		}
	})
	t.Run("rename", func(t *testing.T) {
		o := newOutput(t)
		if err := o.finish(metadata{}, source); err != nil {
			t.Fatal(err)
		}
		os.Remove(o.tmp.Name())
		if err := o.publish(context.Background(), "", nil, nil, &bytes.Buffer{}); err == nil || exists(o.path) {
			t.Errorf("err=%v", err)
		}
	})
	t.Run("not a file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "db.log")
		put(t, path, textLine)
		if err := os.Mkdir(path+".postgres.parquet", 0700); err != nil {
			t.Fatal(err)
		}
		if code, _, errOut := runMain(path); code != 1 || !strings.Contains(errOut, "not a regular file") {
			t.Errorf("exit=%d err=%q", code, errOut)
		}
	})
}

func TestReadFailures(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db.log")
	put(t, path, textLine)
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	r := &sourceReader{ctx: context.Background(), file: f, sum: sha256.New()}
	if err := r.preflight(); !errors.Is(err, os.ErrClosed) {
		t.Errorf("preflight: %v", err)
	}
	for _, kind := range []string{"text", "csv", "json", "syslog", "cloudwatch", "cloud-logging", "azure-monitor", "cloudnativepg"} {
		var o output
		if _, err := writeParquet(context.Background(), r, kind, "db.log", options{}, &o); !errors.Is(err, os.ErrClosed) {
			t.Errorf("%s: %v", kind, err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r.ctx = ctx
	if _, err := r.Read(make([]byte, 1)); !errors.Is(err, context.Canceled) {
		t.Errorf("read: %v", err)
	}
}

func TestAmbiguousJSONRemoval(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.json.1")
	const pg = `{"timestamp":"2026-07-18 03:10:56 UTC","pid":1,"error_severity":"LOG","message":"hello"}`
	put(t, path, pg+"\n"+`{"timestamp":"2026-07-18 03:10:56 UTC","message":"app","payload":"important"}`)
	for range 2 {
		if code, out, errOut := runMain("--remove-source", path); code != 0 || !exists(path) || !strings.Contains(out, "--format json") {
			t.Fatal(code, out, errOut)
		}
	}
	if code, out, errOut := runMain("--format", "json", "--remove-source", path); code != 0 || exists(path) {
		t.Fatal(code, out, errOut)
	}
	path = filepath.Join(t.TempDir(), "postgres.json.1")
	put(t, path, pg)
	if code, out, errOut := runMain("--remove-source", path); code != 0 || exists(path) {
		t.Fatal(code, out, errOut)
	}
}

func TestRemovalKeepsUnpairedSurrogates(t *testing.T) {
	for format, data := range map[string]string{
		"json":          `{"timestamp":"2026-01-01 12:00:00 UTC","message":"bad\ud800"}`,
		"cloudnativepg": `{"record":{"log_time":"2026-01-01 12:00:00 UTC","message":"bad\uDC00"}}`,
	} {
		path := filepath.Join(t.TempDir(), "db.json.1")
		put(t, path, data)
		for range 2 {
			code, out, errOut := runMain("--format", format, "--remove-source", path)
			got, err := os.ReadFile(path)
			if code != 0 || err != nil || string(got) != data || !strings.Contains(out, "source kept") {
				t.Errorf("%s: exit=%d out=%s err=%s %v", format, code, out, errOut, err)
				break
			}
			if rows := read(t, path); len(rows) != 1 || rows[0].Message != "bad\uFFFD" {
				t.Fatal(rows)
			}
		}
	}
}

func TestRemovalValidUnicode(t *testing.T) {
	for format, data := range map[string]string{
		"json":          `{"timestamp":"2026-01-01 12:00:00 UTC","message":"\uD83D\ude00 \\ud800 \ufffd"}`,
		"cloudnativepg": `{"record":{"log_time":"2026-01-01 12:00:00 UTC","message":"\uD83D\ude00 \\ud800 \ufffd"}}`,
	} {
		path := filepath.Join(t.TempDir(), "db.json.1")
		put(t, path, data)
		if code, out, errOut := runMain("--format", format, "--remove-source", path); code != 0 || exists(path) {
			t.Errorf("%s: exit=%d out=%s err=%s", format, code, out, errOut)
		}
		if rows := read(t, path); len(rows) != 1 || rows[0].Message != `😀 \ud800 �` {
			t.Fatal(rows)
		}
	}
}

func TestCloudWatchObjects(t *testing.T) {
	const event = "2026-07-18T03:10:56.000Z 2026-07-18 03:10:56 UTC::@:[99]:LOG:  hi\n"
	dir := t.TempDir()
	names := []string{
		"task/db.0/000000",
		"2026/07/18/03/logs-1-2026-07-18-03-10-56-0a1b2c3d-0a1b-0a1b-0a1b-0a1b2c3d4e5f",
		"events.json",
	}
	for _, name := range names {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		put(t, path, event)
	}
	put(t, filepath.Join(dir, "aws-logs-write-test"), "Permission Check Successful")
	if code, out, errOut := runMain("--format", "cloudwatch", dir); code != 0 || !strings.Contains(out, "ignored 1 files") {
		t.Fatalf("exit=%d out=%q err=%q", code, out, errOut)
	}
	for _, name := range names {
		if rows := read(t, filepath.Join(dir, filepath.FromSlash(name))); len(rows) != 1 || rows[0].PID != 99 {
			t.Errorf("%s: %+v", name, rows)
		}
	}
	if code, _, errOut := runMain("--format", "cloud", dir); code == 0 || !strings.Contains(errOut, "cloudwatch") {
		t.Errorf("exit=%d err=%q", code, errOut)
	}
}

func TestSourceFlags(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db.log")
	put(t, path, textLine)
	set := []string{"--source-service", "self-hosted", "--source-server", "db1", "--source-attribute", "env=prod", path}
	want := pgparquet.Source{Service: "self-hosted", Server: "db1", Attributes: `{"env":"prod"}`}
	// Each change of the flags rebuilds the output. Repeating them does not.
	for i, tc := range []struct {
		args []string
		set  bool
		skip bool
	}{{[]string{path}, false, false}, {set, true, false}, {set, true, true}, {[]string{path}, false, false}} {
		code, out, errOut := runMain(tc.args...)
		if code != 0 || strings.Contains(out, "skipped") != tc.skip {
			t.Fatalf("run %d: exit=%d out=%q err=%q", i, code, out, errOut)
		}
		rows, err := parquet.ReadFile[pgparquet.Row](path + outputSuffix)
		if err != nil || len(rows) != 1 {
			t.Fatal(rows, err)
		}
		if s := rows[0].Source; tc.set != (s != nil) || s != nil && *s != want {
			t.Errorf("run %d: source %+v", i, s)
		}
	}
	if code, _, errOut := runMain("--source-server", "", path); code == 0 || !strings.Contains(errOut, "--source-server") {
		t.Errorf("accepted an empty server: %q", errOut)
	}
}
