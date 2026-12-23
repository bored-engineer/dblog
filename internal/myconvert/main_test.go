package myconvert

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/bored-engineer/dblog/internal/logfile"
	mysqlparquet "github.com/bored-engineer/dblog/mariadb/parquet"
	"github.com/parquet-go/parquet-go"
)

func TestDirectory(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"mysql-error-running.log.2026-01-01.1": "2026-01-01T03:04:05.123456Z 0 [Warning] [MY-010068] [Server] test\n",
		"mysql-general.log":                    "Time Id Command Argument\n2026-01-01T03:04:05Z 42 Query\tSELECT 1\n",
		"mysql-slowquery.log":                  "# Time: 2026-01-01T01:02:04Z\n# Query_time: 0.000001 Lock_time: 0 Rows_sent: 0 Rows_examined: 100\nSELECT 1;\n",
		"server_audit.log.01":                  "20261221 08:55:31,server,user,host,27,51,QUERY,,'SELECT 1,2',0,,\n",
		"audit.log.0.2026-12-21-08-57.2.gz":    "1767225600123456,server,user,host,27,51,QUERY,,'SELECT 1,2',0\n",
	}
	for name, data := range files {
		path := filepath.Join(dir, name)
		if filepath.Ext(name) == ".gz" {
			f, err := os.Create(path)
			if err != nil {
				t.Fatal(err)
			}
			w := gzip.NewWriter(f)
			if _, err := io.WriteString(w, data); err != nil {
				t.Fatal(err)
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
		} else if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		if err := run([]string{dir}, options{format: "auto"}, io.Discard); err != nil {
			t.Fatal(err)
		}
	}
	for name := range files {
		path := filepath.Join(dir, name)
		switch detect(name) {
		case "audit":
			rows, err := parquet.ReadFile[mysqlparquet.AuditRow](path + ".mysql_audit.parquet")
			if err != nil || len(rows) != 1 || rows[0].Object != "'SELECT 1,2'" || rows[0].ReturnCode != 0 {
				t.Fatal(name, rows, err)
			}
		case "slow":
			rows, err := parquet.ReadFile[mysqlparquet.SlowRow](path + ".mysql_slow.parquet")
			if err != nil || len(rows) == 0 {
				t.Fatal(name, err)
			}
			e := rows[0]
			if e.RowsSent == nil || *e.RowsSent != 0 || e.QueryTimeUS == nil || *e.QueryTimeUS != 1 {
				t.Fatal(e)
			}
		case "general":
			rows, err := parquet.ReadFile[mysqlparquet.GeneralRow](path + ".mysql_general.parquet")
			if err != nil || len(rows) != 1 || rows[0].Command != "Query" || rows[0].Raw != "" || rows[0].ThreadID == nil || *rows[0].ThreadID != 42 {
				t.Fatal(name, rows, err)
			}
		case "error":
			rows, err := parquet.ReadFile[mysqlparquet.ErrorRow](path + ".mysql_error.parquet")
			if err != nil || len(rows) == 0 || rows[0].Timestamp.Nanosecond() != 123456000 {
				t.Fatal(name, rows, err)
			}
		}
	}
	for _, tc := range []struct {
		file       string
		has, lacks string
	}{
		{"mysql-error-running.log.2026-01-01.1.mysql_error.parquet", "err_symbol", "query_time_us"},
		{"mysql-general.log.mysql_general.parquet", "command", "err_symbol"},
		{"mysql-slowquery.log.mysql_slow.parquet", "query_time_us", "err_symbol"},
	} {
		f, err := os.Open(filepath.Join(dir, tc.file))
		if err != nil {
			t.Fatal(err)
		}
		st, err := f.Stat()
		if err != nil {
			f.Close()
			t.Fatal(err)
		}
		pf, err := parquet.OpenFile(f, st.Size())
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := pf.Schema().Lookup(tc.has); !ok {
			t.Errorf("%s: missing expected column %q", tc.file, tc.has)
		}
		if _, ok := pf.Schema().Lookup(tc.lacks); ok {
			t.Errorf("%s: unexpectedly contains column %q", tc.file, tc.lacks)
		}
	}
	for _, tc := range []struct {
		file, col    string
		present, abs any
	}{
		{"mysql-error-running.log.2026-01-01.1.mysql_error.parquet", "error_code", "MY-010068", "MY-999999"},
		{"mysql-general.log.mysql_general.parquet", "thread_id", int64(42), int64(99999)},
		{"server_audit.log.01.mysql_audit.parquet", "username", "user", "nobody"},
	} {
		f, err := os.Open(filepath.Join(dir, tc.file))
		if err != nil {
			t.Fatal(err)
		}
		st, err := f.Stat()
		if err != nil {
			f.Close()
			t.Fatal(err)
		}
		pf, err := parquet.OpenFile(f, st.Size())
		if err != nil {
			f.Close()
			t.Fatal(err)
		}
		col, ok := pf.Schema().Lookup(tc.col)
		if !ok {
			f.Close()
			t.Fatalf("%s: missing column %q", tc.file, tc.col)
		}
		bf := pf.RowGroups()[0].ColumnChunks()[col.ColumnIndex].BloomFilter()
		if bf == nil {
			f.Close()
			t.Fatalf("%s: missing bloom filter for %q", tc.file, tc.col)
		}
		if hit, err := bf.Check(parquet.ValueOf(tc.present)); err != nil || !hit {
			f.Close()
			t.Fatalf("%s %s present %v: hit=%v err=%v", tc.file, tc.col, tc.present, hit, err)
		}
		if hit, err := bf.Check(parquet.ValueOf(tc.abs)); err != nil || hit {
			f.Close()
			t.Fatalf("%s %s absent %v: hit=%v err=%v", tc.file, tc.col, tc.abs, hit, err)
		}
		f.Close()
	}
}
func TestMalformedAudit(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "copy")
	if err := os.WriteFile(path, []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{path}, options{format: "audit"}, io.Discard); err == nil {
		t.Fatal("accepted invalid audit data")
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 1 {
		t.Fatal(files, err)
	}
}

func TestJSONConversion(t *testing.T) {
	const event = `{"time":"2026-01-01T03:04:05.123456+02:00","thread":0,"prio":2,"err_code":10068,"subsystem":"Server","msg":"bad\nvalue","extra":7}`
	for _, name := range []string{"mysql-error.log.00.json", "host.err.01.json.gz", "error.jsonl", "error.ndjson", "custom"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, name)
			format, root := "auto", dir
			if name == "custom" {
				format, root = "json", path
			}
			if filepath.Ext(name) == ".gz" {
				f, err := os.Create(path)
				if err != nil {
					t.Fatal(err)
				}
				gz := gzip.NewWriter(f)
				if _, err := io.WriteString(gz, event); err != nil {
					t.Fatal(err)
				}
				if err := gz.Close(); err != nil {
					t.Fatal(err)
				}
				if err := f.Close(); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(path, []byte(event), 0600); err != nil {
				t.Fatal(err)
			}
			if err := run([]string{root}, options{format: format}, io.Discard); err != nil {
				t.Fatal(err)
			}
			rows, err := parquet.ReadFile[mysqlparquet.ErrorRow](path + ".mysql_error.parquet")
			if err != nil || len(rows) != 1 {
				t.Fatal(rows, err)
			}
			e := rows[0]
			if e.ThreadID != "0" || e.Code != "MY-010068" || e.Timestamp.UTC().Hour() != 1 || e.Timestamp.Nanosecond() != 123456000 || e.Raw != "" || e.Message != "bad\nvalue" || e.Severity != "Warning" || e.Component != "Server" {
				t.Fatal(e)
			}
		})
	}
}

func TestTruncatedJSON(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mysql-error.log.00.json")
	if err := os.WriteFile(path, []byte("{\"msg\":\"ok\"}\n{"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{dir}, options{format: "auto"}, io.Discard); err == nil {
		t.Fatal("accepted truncated input")
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 1 {
		t.Fatal(files, err)
	}
}

func TestInlineLocationAndDiagnostics(t *testing.T) {
	root := t.TempDir()
	sub := filepath.Join(root, "db")
	if err := os.Mkdir(sub, 0700); err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(sub, "mysql-error.log.00.json")
	const event = `{"msg":"test","err_code":10068,"err_symbol":"ER_TEST","SQL_state":"01000","source_file":"server.cc","source_line":71,"function":"start","prio":0}`
	if err := os.WriteFile(name, []byte("\n"+event+"\n\n{\"msg\":\"other\"}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{root}, options{format: "auto"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	// Read through a flat projection independent of the embedded writer type.
	type projected struct {
		File       string `parquet:"log_file"`
		Line       int64  `parquet:"log_line"`
		ErrSymbol  string `parquet:"err_symbol,optional"`
		Code       string `parquet:"error_code,optional"`
		SQLState   string `parquet:"sql_state,optional"`
		SourceFile string `parquet:"source_file,optional"`
		SourceLine *int32 `parquet:"source_line"`
		Function   string `parquet:"function,optional"`
		Priority   *int32 `parquet:"prio"`
	}
	rows, err := parquet.ReadFile[projected](name + ".mysql_error.parquet")
	if err != nil || len(rows) != 2 {
		t.Fatal(rows, err)
	}
	e := rows[0]
	if e.File != "db/mysql-error.log.00.json" || e.Line != 2 || e.ErrSymbol != "ER_TEST" || e.Code != "MY-010068" || e.SQLState != "01000" || e.SourceFile != "server.cc" || e.SourceLine == nil || *e.SourceLine != 71 || e.Function != "start" || e.Priority == nil || *e.Priority != 0 {
		t.Fatalf("%+v", e)
	}
	if e := rows[1]; e.Line != 4 || e.Priority != nil || e.SourceLine != nil || e.ErrSymbol != "" || e.Function != "" {
		t.Fatalf("%+v", e)
	}
}

func TestTextAndAuditLocations(t *testing.T) {
	dir := t.TempDir()
	text := filepath.Join(dir, "mysql-general.log")
	audit := filepath.Join(dir, "server_audit.log.01")
	if err := os.WriteFile(text, []byte("Header\n2026-01-01T03:04:05Z 42 Query\tSELECT\n 1\n2026-01-01T03:04:06Z 42 Quit\t\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(audit, []byte("\n20261221 08:55:31,server,user,host,27,51,QUERY,,'SELECT 1,2',0,,\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := run([]string{text, audit}, options{format: "auto"}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "skipped 1 unrecognized lines") {
		t.Fatalf("missing skipped unrecognized lines notice: %s", out.String())
	}
	entries, err := parquet.ReadFile[mysqlparquet.GeneralRow](text + ".mysql_general.parquet")
	if err != nil || len(entries) != 2 || entries[0].Line != 2 || entries[1].Line != 4 || entries[0].File != "mysql-general.log" || entries[0].Raw != "" {
		t.Fatal(entries, err)
	}
	audits, err := parquet.ReadFile[mysqlparquet.AuditRow](audit + ".mysql_audit.parquet")
	if err != nil || len(audits) != 1 || audits[0].Line != 2 || audits[0].File != "server_audit.log.01" {
		t.Fatal(audits, err)
	}
}

func writeFile(t *testing.T, path, data string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}

func names(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

const errorLine = "2026-01-01T00:00:00Z 1 [Note] a\n"

func TestEmptyAndUnrelatedFiles(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "mysql-error.log"), errorLine)
	writeFile(t, filepath.Join(dir, "mysql-error.log.2026-01-01.1"), "")
	writeFile(t, filepath.Join(dir, "mysql-slowquery.log.1"), "\n\n")
	writeFile(t, filepath.Join(dir, "package.json"), `{"name":"pkg"}`)
	writeFile(t, filepath.Join(dir, "array.json"), `[1]`)
	writeFile(t, filepath.Join(dir, "empty.json"), "")
	writeFile(t, filepath.Join(dir, logfile.TempPrefix+"leftover"), errorLine)
	var out bytes.Buffer
	if err := run([]string{dir}, options{format: "auto"}, &out); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(names(t, dir), " ")
	if strings.Count(got, ".parquet") != 1 || !strings.Contains(got, "mysql-error.log.mysql_error.parquet") {
		t.Fatal(got)
	}
	for _, want := range []string{"package.json (not a MySQL JSON log)", "array.json (not a MySQL JSON log)", "empty.json (empty)", "mysql-error.log.2026-01-01.1 (empty)", "mysql-slowquery.log.1 (empty)"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing %q in:\n%s", want, out.String())
		}
	}
}

func TestUnreadableDirectoryContinues(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("directory permissions are not enforced")
	}
	dir := t.TempDir()
	locked := filepath.Join(dir, "a-locked")
	if err := os.Mkdir(locked, 0); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(locked, 0700)
	writeFile(t, filepath.Join(dir, "mysql-error.log"), errorLine)
	err := run([]string{dir}, options{format: "auto"}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), locked) {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "mysql-error.log.mysql_error.parquet")); err != nil {
		t.Fatal("later file not converted:", err)
	}
}

func TestSymlinkedArguments(t *testing.T) {
	dir := t.TempDir()
	logs := filepath.Join(dir, "logs")
	if err := os.Mkdir(logs, 0700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(logs, "mysql-error.log"), errorLine)
	writeFile(t, filepath.Join(dir, "custom"), errorLine)
	for _, link := range [][2]string{{logs, "dirlink"}, {filepath.Join(dir, "custom"), "filelink"}} {
		if err := os.Symlink(link[0], filepath.Join(dir, link[1])); err != nil {
			t.Skip(err)
		}
	}
	if err := run([]string{filepath.Join(dir, "dirlink")}, options{format: "auto"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	rows, err := parquet.ReadFile[mysqlparquet.ErrorRow](filepath.Join(logs, "mysql-error.log.mysql_error.parquet"))
	if err != nil || len(rows) != 1 || rows[0].File != "mysql-error.log" {
		t.Fatal(rows, err)
	}
	if err := run([]string{filepath.Join(dir, "filelink")}, options{format: "error"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "filelink.mysql_error.parquet")); err != nil {
		t.Fatal(err)
	}
	// Links inside a walked directory are not followed.
	if err := os.Symlink(filepath.Join(dir, "custom"), filepath.Join(logs, "mysql-general.log")); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{logs}, options{format: "general"}, io.Discard); err == nil || !strings.Contains(err.Error(), "no matching") {
		t.Fatal(err)
	}
}

func TestWrongFormatRejected(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "x")
	writeFile(t, path, "garbage\nmore\n")
	for _, format := range []string{"error", "general", "slow"} {
		err := run([]string{path}, options{format: format}, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "no "+format+" log records recognized") {
			t.Fatal(format, err)
		}
	}
	banner := filepath.Join(dir, "mysql-general.log")
	writeFile(t, banner, "/usr/sbin/mysqld, Version: 8.0.40 (MySQL Community Server - GPL). started with:\nTcp port: 3306  Unix socket: /tmp/mysql.sock\nTime                 Id Command    Argument\n")
	var out bytes.Buffer
	if err := run([]string{banner}, options{format: "auto"}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "(empty)") || len(names(t, dir)) != 2 {
		t.Fatalf("banner-only: out=%q files=%v", out.String(), names(t, dir))
	}
}

func TestCorruptGzip(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "mysql-error.log.gz"), "not gzip")
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	io.WriteString(gz, errorLine)
	gz.Close()
	writeFile(t, filepath.Join(dir, "mysql-error.log.1.gz"), buf.String()[:buf.Len()-4])
	writeFile(t, filepath.Join(dir, "x.json.gz"), "not gzip")
	err := run([]string{dir}, options{format: "auto"}, io.Discard)
	if err == nil || strings.Count(err.Error(), "\n") != 2 {
		t.Fatal(err)
	}
	if got := names(t, dir); len(got) != 3 {
		t.Fatal(got)
	}
}

func TestForceReplaces(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mysql-error.log")
	writeFile(t, path, errorLine)
	if err := run([]string{dir}, options{format: "auto"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := run([]string{dir}, options{format: "auto"}, &out); err != nil || !strings.HasPrefix(out.String(), "skipped") {
		t.Fatal(err, out.String())
	}
	writeFile(t, path, errorLine+errorLine)
	if err := run([]string{dir}, options{format: "auto"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(path + ".mysql_error.parquet")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.SameFile(before, before)
	if err := run([]string{dir}, options{format: "auto", force: true}, io.Discard); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(path + ".mysql_error.parquet")
	if err != nil || os.SameFile(before, after) {
		t.Fatal("force did not replace output", err)
	}
	rows, err := parquet.ReadFile[mysqlparquet.ErrorRow](path + ".mysql_error.parquet")
	if err != nil || len(rows) != 2 || len(names(t, dir)) != 2 {
		t.Fatal(rows, err, names(t, dir))
	}
}

func TestPublishFailures(t *testing.T) {
	defer func() { beforePublish = nil }()
	dir := t.TempDir()
	path := filepath.Join(dir, "mysql-error.log")
	writeFile(t, path, errorLine)
	beforePublish = func(_, _ string) {
		f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		f.WriteString(errorLine)
		f.Close()
	}
	if err := run([]string{path}, options{format: "auto"}, io.Discard); err == nil || !strings.Contains(err.Error(), "input changed") {
		t.Fatal(err)
	}
	// Another writer creating the output first must not be overwritten.
	beforePublish = func(_, dst string) { writeFile(t, dst, "other") }
	if err := run([]string{path}, options{format: "auto"}, io.Discard); !errors.Is(err, fs.ErrExist) {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(path + ".mysql_error.parquet"); err != nil || string(data) != "other" {
		t.Fatal(string(data), err)
	}
	if got := names(t, dir); len(got) != 2 {
		t.Fatal("temporary file left behind:", got)
	}
}

func TestSkipInvalidFlag(t *testing.T) {
	dir := t.TempDir()
	audit := filepath.Join(dir, "server_audit.log")
	writeFile(t, audit, "broken\n20261221 08:55:31,server,user,host,27,51,QUERY,,'SELECT 1',0\n")
	jsonLog := filepath.Join(dir, "mysql-error.log.00.json")
	writeFile(t, jsonLog, "{\"msg\":\"a\"}\nbroken\n")
	if err := run([]string{dir}, options{format: "auto"}, io.Discard); err == nil || strings.Count(err.Error(), "line") != 2 {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := run([]string{dir}, options{format: "auto", skipInvalid: true}, &out); err != nil || strings.Count(out.String(), "(1 records, 1 invalid skipped)") != 2 {
		t.Fatal(err, out.String())
	}
	rows, err := parquet.ReadFile[mysqlparquet.AuditRow](audit + ".mysql_audit.parquet")
	if err != nil || len(rows) != 1 || rows[0].Line != 2 {
		t.Fatal(rows, err)
	}
}

func TestRealMain(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mysql-error.log")
	writeFile(t, path, errorLine)
	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{nil, 2, "Usage"},
		{[]string{"--format", "nope", path}, 2, `unknown --format "nope"`},
		{[]string{"--bogus"}, 2, "unknown flag"},
		{[]string{"-h"}, 0, ""},
		{[]string{"--help"}, 0, ""},
		{[]string{filepath.Join(dir, "missing")}, 1, "missing"},
		{[]string{filepath.Join(dir)}, 0, ""},
	} {
		var stdout, stderr bytes.Buffer
		if code := realMain(tc.args, &stdout, &stderr); code != tc.code || !strings.Contains(stderr.String(), tc.want) {
			t.Fatalf("%v: exit %d, stderr %q", tc.args, code, stderr.String())
		}
	}
}

func TestTimezoneFlag(t *testing.T) {
	dir := t.TempDir()
	errLog := filepath.Join(dir, "mysql-error.log")
	slowLog := filepath.Join(dir, "mysql-slowquery.log")
	audit := filepath.Join(dir, "server_audit.log")
	writeFile(t, errLog, "2016-01-01 12:00:00 1234 [Note] legacy\n2016-01-01T12:00:00Z 1 [Note] rfc\n")
	writeFile(t, slowLog, "# Time: 160101 12:00:00\n# User@Host: a[a] @ h []\nSET timestamp=1;\nSELECT 1;\n# User@Host: b[b] @ h []\nSELECT 2;\n")
	writeFile(t, audit, "20160101 12:00:00,h,u,host,1,2,CONNECT,,,0\n")
	outDir := t.TempDir()
	var stdout, stderr bytes.Buffer
	if code := realMain([]string{dir, "--timezone", "+02:00", "-o", outDir}, &stdout, &stderr); code != 0 {
		t.Fatal(code, stderr.String())
	}
	tenUTC := time.Date(2016, 1, 1, 10, 0, 0, 0, time.UTC)
	errRows, err := parquet.ReadFile[mysqlparquet.ErrorRow](filepath.Join(outDir, "mysql-error.log.mysql_error.parquet"))
	if err != nil || len(errRows) != 2 || !errRows[0].Timestamp.Equal(tenUTC) || !errRows[1].Timestamp.Equal(tenUTC.Add(2*time.Hour)) {
		t.Fatal(errRows, err)
	}
	slowRows, err := parquet.ReadFile[mysqlparquet.SlowRow](filepath.Join(outDir, "mysql-slowquery.log.mysql_slow.parquet"))
	if err != nil || len(slowRows) != 2 || !slowRows[0].Timestamp.Equal(tenUTC) || !slowRows[1].Timestamp.Equal(tenUTC) || slowRows[1].Message != "SELECT 2;" {
		t.Fatal(slowRows, err)
	}
	audits, err := parquet.ReadFile[mysqlparquet.AuditRow](filepath.Join(outDir, "server_audit.log.mysql_audit.parquet"))
	if err != nil || len(audits) != 1 || !audits[0].Timestamp.Equal(tenUTC) {
		t.Fatal(audits, err)
	}
}

func TestParseZone(t *testing.T) {
	for _, tc := range []struct {
		in     string
		offset int
		ok     bool
	}{
		{"UTC", 0, true},
		{"+05:30", 5*3600 + 30*60, true},
		{"-08:00", -8 * 3600, true},
		{"Asia/Tokyo", 9 * 3600, true},
		{"+24:00", 0, false},
		{"+05:60", 0, false},
		{"Not/AZone", 0, false},
		{"", 0, false},
	} {
		loc, err := parseZone(tc.in)
		if (err == nil) != tc.ok {
			t.Fatal(tc.in, err)
		}
		if err != nil {
			if !strings.Contains(err.Error(), "--timezone") {
				t.Fatal(err)
			}
			continue
		}
		if _, offset := time.Date(2016, 1, 1, 0, 0, 0, 0, loc).Zone(); offset != tc.offset {
			t.Fatal(tc.in, offset)
		}
	}
	var stdout, stderr bytes.Buffer
	if code := realMain([]string{"--timezone", "Mars/Olympus", t.TempDir()}, &stdout, &stderr); code != 2 || !strings.Contains(stderr.String(), "invalid --timezone") {
		t.Fatal(code, stderr.String())
	}
	dir := t.TempDir()
	errLog := filepath.Join(dir, "mysql-error.log")
	writeFile(t, errLog, "2016-01-01 12:00:00 1234 [Note] legacy\n")
	stdout.Reset()
	stderr.Reset()
	if code := realMain([]string{"--timezone", "-08:00", errLog}, &stdout, &stderr); code != 0 {
		t.Fatal(code, stderr.String())
	}
	rows, err := parquet.ReadFile[mysqlparquet.ErrorRow](errLog + ".mysql_error.parquet")
	want := time.Date(2016, 1, 1, 20, 0, 0, 0, time.UTC)
	if err != nil || len(rows) != 1 || !rows[0].Timestamp.Equal(want) {
		t.Fatal(rows, err)
	}
}
