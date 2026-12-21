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
