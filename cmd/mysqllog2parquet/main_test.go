package main

import (
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/bored-engineer/mysqllog"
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
		if err := run([]string{dir}, "auto", false, io.Discard); err != nil {
			t.Fatal(err)
		}
	}
	for name := range files {
		path := filepath.Join(dir, name)
		if detect(name) == "audit" {
			rows, err := parquet.ReadFile[mysqllog.AuditEntry](path + ".mysql_audit.parquet")
			if err != nil || len(rows) != 1 || rows[0].Object != "'SELECT 1,2'" || rows[0].ReturnCode != 0 {
				t.Fatal(name, rows, err)
			}
			continue
		}
		rows, err := parquet.ReadFile[mysqllog.Entry](path + ".mysql.parquet")
		if err != nil || len(rows) == 0 {
			t.Fatal(name, err)
		}
		e := rows[0]
		switch detect(name) {
		case "slow":
			if e.RowsSent == nil || *e.RowsSent != 0 || e.QueryTimeUS == nil || *e.QueryTimeUS != 1 {
				t.Fatal(e)
			}
		case "general":
			if len(rows) != 2 || !e.Timestamp.IsZero() || rows[1].Command != "Query" {
				t.Fatal(rows)
			}
		case "error":
			if e.Timestamp.Nanosecond() != 123456000 || e.RowsSent != nil {
				t.Fatal(e)
			}
		}
	}
}
func TestMalformedAudit(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "copy")
	if err := os.WriteFile(path, []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{path}, "audit", false, io.Discard); err == nil {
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
			if err := run([]string{root}, format, false, io.Discard); err != nil {
				t.Fatal(err)
			}
			rows, err := parquet.ReadFile[mysqllog.Entry](path + ".mysql.parquet")
			if err != nil || len(rows) != 1 {
				t.Fatal(rows, err)
			}
			e := rows[0]
			if e.Stream != mysqllog.ErrorLog || e.ThreadID != "0" || e.Code != "MY-010068" || e.Timestamp.UTC().Hour() != 1 || e.Timestamp.Nanosecond() != 123456000 || e.Raw != event || e.Message != "bad\nvalue" || e.Severity != "Warning" || e.Component != "Server" {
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
	if err := run([]string{dir}, "auto", false, io.Discard); err == nil {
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
	if err := run([]string{root}, "auto", false, io.Discard); err != nil {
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
	rows, err := parquet.ReadFile[projected](name + ".mysql.parquet")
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
	if err := run([]string{text, audit}, "auto", false, io.Discard); err != nil {
		t.Fatal(err)
	}
	entries, err := parquet.ReadFile[record](text + ".mysql.parquet")
	if err != nil || len(entries) != 3 || entries[0].Line != 1 || entries[1].Line != 2 || entries[2].Line != 4 || entries[1].File != "mysql-general.log" {
		t.Fatal(entries, err)
	}
	audits, err := parquet.ReadFile[auditRecord](audit + ".mysql_audit.parquet")
	if err != nil || len(audits) != 1 || audits[0].Line != 2 || audits[0].File != "server_audit.log.01" {
		t.Fatal(audits, err)
	}
}
