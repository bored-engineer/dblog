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
	"github.com/pierrec/lz4/v4"
	"github.com/ulikunitz/xz"
)

const auditEvent = `{"timestamp":"2026-01-01 03:04:05","id":0,"class":"audit","event":"startup","connection_id":0}`

func TestDetectRotatedNames(t *testing.T) {
	for name, want := range map[string]string{
		"mysqld.log-20261221":                  "error",
		"mariadbd.log-20261221":                "error",
		"mysql_error.log":                      "error",
		"mysql_general.log":                    "general",
		"mysql_slow.log":                       "slow",
		"slow_query.log":                       "slow",
		"slowquery.log":                        "slow",
		"mysqld.log-20261221.gz":               "error",
		"error.log-20261221-1766275200":        "error",
		"host.err-20261221":                    "error",
		"host.err-old":                         "error",
		"slow.log.old":                         "slow",
		"db01-slow.log-20261221":               "slow",
		"audit.csv.2.gz":                       "audit",
		"audit_log.csv":                        "audit",
		"audit_filter.xml":                     "audit",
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
	prettyPercona := "{\n  \"audit_record\": {\n    \"name\": \"Query\",\n    \"record\": \"1_2026-01-01T00:00:00\",\n    \"timestamp\": \"2026-01-01T03:04:05 UTC\",\n    \"sqltext\": \"SELECT 1\"\n  }\n}\n"
	mariadbJSON := `{"timestamp":"20260606 12:00:00","serverhost":"db-01","username":"root","host":"localhost","connectionid":42,"queryid":1,"operation":"QUERY","database":"shop","object":"SELECT 1","retcode":0}` + "\n"
	for _, tc := range []struct{ name, data, suffix, wantOp string }{
		{"one-line audit", "[\n" + auditEvent + "\n]\n", ".mysql_audit.parquet", "startup"},
		{"pretty audit", pretty + "\n]\n", ".mysql_audit.parquet", "startup"},
		{"active pretty audit", pretty + ",\n", ".mysql_audit.parquet", "startup"},
		{"pretty percona audit", prettyPercona, ".mysql_audit.parquet", "Query"},
		{"mariadb json audit", mariadbJSON, ".mysql_audit.parquet", "QUERY"},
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
			if err != nil || len(rows) != 1 || rows[0].Operation != tc.wantOp {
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
	// Unrelated documents are still skipped, including null-valued keys and single-line files exceeding sniffLimit.
	dir = t.TempDir()
	writeFile(t, filepath.Join(dir, "a.json"), "{\n \"items\": [\n  {\"msg\": \"x\"}\n ]\n}\n")
	writeFile(t, filepath.Join(dir, "b.json"), "[\n {\n  \"timestamp\": \"2026-01-01 00:00:00\",\n  \"event\": \"x\"\n }\n]\n")
	writeFile(t, filepath.Join(dir, "null_msg.json"), `{"msg": null, "audit_record": null}`+"\n")
	writeFile(t, filepath.Join(dir, "huge.json"), `{"blob":"`+strings.Repeat("x", 2048)+`"}`)
	writeFile(t, filepath.Join(dir, "error.log"), errorLine)
	defer func(v int) { sniffLimit = v }(sniffLimit)
	sniffLimit = 1024
	var out bytes.Buffer
	if err := run([]string{dir}, options{format: "auto"}, &out); err != nil || strings.Count(out.String(), "not a MySQL JSON log") != 4 {
		t.Fatal(err, out.String())
	}
	// --format json on a directory must sniff so JSON audit and unrelated JSON files are skipped.
	dir = t.TempDir()
	writeFile(t, filepath.Join(dir, "error.json"), `{"time":"2026-01-01T00:00:00.000000Z","prio":2,"msg":"ok"}`+"\n")
	writeFile(t, filepath.Join(dir, "audit.json"), "[\n"+auditEvent+"\n]\n")
	writeFile(t, filepath.Join(dir, "other.json"), `{"msg": null}`+"\n")
	if err := run([]string{dir}, options{format: "json"}, io.Discard); err != nil {
		t.Fatalf("--format json directory walk: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "error.json.mysql_error.parquet")); err != nil {
		t.Fatalf("missing error.json output: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "audit.json.mysql_error.parquet")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("audit.json should not be converted as error log: %v", err)
	}
	// A single-line audit array longer than sniffLimit still falls back to AuditScanner.
	dir = t.TempDir()
	array := "[" + strings.Repeat(auditEvent+",", 20) + auditEvent + "]"
	writeFile(t, filepath.Join(dir, "minified.json"), array)
	if err := run([]string{dir}, options{format: "auto"}, io.Discard); err != nil {
		t.Fatalf("minified audit array: %v", err)
	}
	rows, err := parquet.ReadFile[mysqlparquet.AuditRow](filepath.Join(dir, "minified.json.mysql_audit.parquet"))
	if err != nil || len(rows) != 21 {
		t.Fatalf("minified rows=%d err=%v", len(rows), err)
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
		if err := run([]string{dir}, options{format: "auto", removeSource: true, removeActive: true, skipInvalid: true}, &out); err != nil {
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
		audit := filepath.Join(dir, "audit.json")
		writeFile(t, path, errorLine)
		writeFile(t, audit, "[\n"+auditEvent+"\n]\n")
		var out bytes.Buffer
		if err := run([]string{dir, path, path, audit, audit}, options{format: "auto", jobs: jobs, removeSource: true, removeActive: true}, &out); err != nil {
			t.Fatal(err)
		}
		if strings.Count(out.String(), "(1 records)") != 2 {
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
	writeFile(t, filepath.Join(dir, ".hidden"), "x")
	var stdout, stderr bytes.Buffer
	if code := realMain([]string{"--dry-run", "--remove-source", "-o", dst, dir}, &stdout, &stderr); code != 0 {
		t.Fatal(stderr.String())
	}
	for _, want := range []string{path + " -> " + filepath.Join(dst, "error.log.mysql_error.parquet"), "ignored " + filepath.Join(dir, "notes.txt")} {
		if !strings.Contains(stdout.String(), want) {
			t.Fatalf("missing %q in %q", want, stdout.String())
		}
	}
	if strings.Contains(stdout.String(), ".hidden") {
		t.Fatalf("hidden file reported as ignored: %q", stdout.String())
	}
	if _, err := os.Stat(dst); !errors.Is(err, fs.ErrNotExist) || len(names(t, dir)) != 3 {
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

func TestRemoveSourceKeepsSymlink(t *testing.T) {
	dir := t.TempDir()
	realPath := filepath.Join(dir, "real.log")
	writeFile(t, realPath, errorLine)
	linkPath := filepath.Join(dir, "error.log")
	if err := os.Symlink(realPath, linkPath); err != nil {
		t.Skip(err)
	}
	for range 2 {
		var out bytes.Buffer
		if err := run([]string{linkPath}, options{format: "auto", removeSource: true, removeActive: true}, &out); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), "symbolic link") {
			t.Fatalf("expected symlink notice, got %q", out.String())
		}
		if _, err := os.Lstat(linkPath); err != nil {
			t.Fatal("symlink was removed:", err)
		}
	}
}

func TestXZAndLZ4(t *testing.T) {
	dir := t.TempDir()
	var x, l bytes.Buffer
	for _, msg := range []string{"part0", "part1"} {
		line := strings.Replace(errorLine, "a\n", msg+"\n", 1)
		xw, err := xz.NewWriter(&x)
		if err != nil {
			t.Fatal(err)
		}
		lw := lz4.NewWriter(&l)
		for _, w := range []interface {
			Write([]byte) (int, error)
			Close() error
		}{xw, lw} {
			if _, err := w.Write([]byte(line)); err != nil {
				t.Fatal(err)
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
		}
	}
	for name, data := range map[string]string{"error.log.xz": x.String(), "error.log.1.lz4": l.String()} {
		path := filepath.Join(dir, name)
		writeFile(t, path, data)
		if err := run([]string{path}, options{format: "auto"}, io.Discard); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		rows, err := parquet.ReadFile[mysqlparquet.ErrorRow](path + ".mysql_error.parquet")
		if err != nil || len(rows) != 2 || !strings.Contains(rows[0].Message, "part0") || !strings.Contains(rows[1].Message, "part1") {
			t.Fatalf("%s: %+v err=%v", name, rows, err)
		}
		cut := filepath.Join(dir, "cut-"+name)
		writeFile(t, cut, data[:len(data)-5])
		if err := run([]string{cut}, options{format: "error"}, io.Discard); err == nil {
			t.Fatalf("%s: truncated input accepted", name)
		}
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
