package myconvert

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	mysqlparquet "github.com/bored-engineer/dblog/mariadb/parquet"
	"github.com/parquet-go/parquet-go"
)

func runCommand(args ...string) (string, error) {
	cmd := NewCommand()
	var out bytes.Buffer
	cmd.SetArgs(args)
	cmd.SetOut(&out)
	cmd.SetErr(io.Discard)
	err := cmd.Execute()
	return out.String(), err
}

func TestCloudDirectory(t *testing.T) {
	const general = "2026-07-18T03:10:56.000Z 2026-07-18T03:10:56.000000Z\t   12 Query\tSELECT 1,\n2\n"
	dir := t.TempDir()
	objects := filepath.Join(dir, "task", "db.0")
	if err := os.MkdirAll(objects, 0700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(objects, "000000"), general)
	writeFile(t, filepath.Join(dir, "events.json"), `{"events":[{"message":"2026-07-18T03:10:56.000000Z\t   12 Query\tSELECT 1,\n2"}]}`)
	writeFile(t, filepath.Join(dir, "aws-logs-write-test"), "Permission Check Successful")
	for i, want := range []string{"(1 records)", "skipped"} {
		out, err := runCommand("--cloud", "cloudwatch", "--format", "general", dir)
		if err != nil || strings.Count(out, want) != 2 || !strings.Contains(out, "ignored 1 files") {
			t.Fatalf("run %d: %v\n%s", i, err, out)
		}
	}
	for _, path := range []string{filepath.Join(objects, "000000"), filepath.Join(dir, "events.json")} {
		rows, err := parquet.ReadFile[mysqlparquet.GeneralRow](path + ".mysql_general.parquet")
		if err != nil || len(rows) != 1 || rows[0].Message != "SELECT 1,\n2" || rows[0].Source == nil || rows[0].Source.Service != "cloudwatch" || rows[0].Line != 1 {
			t.Errorf("%s: %+v %v", path, rows, err)
		}
	}
	// The same input means something else without the envelope.
	if out, err := runCommand("--format", "general", filepath.Join(objects, "000000")); err == nil && strings.Contains(out, "skipped "+objects) {
		t.Errorf("reused the output of another format: %s", out)
	}
}

func TestCloudAuditAndSlow(t *testing.T) {
	dir := t.TempDir()
	audit, slow := filepath.Join(dir, "audit.json.1"), filepath.Join(dir, "PT1H.json")
	writeFile(t, audit, `{"protoPayload":{"request":{"@type":"type.googleapis.com/google.cloud.sql.audit.v1.MysqlAuditEntry","date":"2026-07-18T03:10:56Z","cmd":"select","query":"SELECT 1"}}}`)
	writeFile(t, slow, `{"time":"2026-07-18T03:10:56Z","properties":{"query_time":"1.5","sql_text":"SELECT 1"}}`+"\n"+`{"properties":{}}`)
	if out, err := runCommand("--cloud", "cloud-logging", "--format", "audit", "--keep-raw", "--remove-source", audit); err != nil {
		t.Fatal(err, out)
	}
	rows, err := parquet.ReadFile[mysqlparquet.AuditRow](audit + ".mysql_audit.parquet")
	if err != nil || len(rows) != 1 || rows[0].Source == nil || rows[0].Source.Service != "cloud-logging" || rows[0].Object != "SELECT 1" || !strings.HasPrefix(rows[0].Raw, "{") {
		t.Errorf("%+v %v", rows, err)
	}
	if _, err := os.Stat(audit); !os.IsNotExist(err) {
		t.Errorf("source kept: %v", err)
	}
	out, err := runCommand("--cloud", "azure-monitor", "--format", "slow", "--remove-source", "--remove-active", slow)
	if err != nil || !strings.Contains(out, "skipped 1 unrecognized") {
		t.Errorf("%v %s", err, out)
	}
	if _, err := os.Stat(slow); err != nil {
		t.Errorf("removed a source with skipped records: %v", err)
	}
	if rows, err := parquet.ReadFile[mysqlparquet.SlowRow](slow + ".mysql_slow.parquet"); err != nil || len(rows) != 1 || *rows[0].QueryTimeUS != 1500000 {
		t.Errorf("%+v %v", rows, err)
	}
}

func TestCloudFlags(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.json")
	writeFile(t, path, `{"events":[{"message":"nothing"}]}`)
	for _, args := range [][]string{
		{"--cloud", "other", "--format", "slow"}, {"--cloud", "cloudwatch"}, {"--cloud", "cloudwatch", "--format", "json"},
		{"--cloud", "azure-monitor", "--format", "error"}, {"--cloud", "cloudwatch", "--format", "error"},
	} {
		if _, err := runCommand(append(args, path)...); err == nil {
			t.Errorf("accepted %v", args)
		}
	}
}

func TestSourceFlags(t *testing.T) {
	dir := t.TempDir()
	flags := []string{"--source-service", "self-hosted", "--source-server", "db1", "--source-attribute", "env=prod"}
	want := mysqlparquet.Source{Service: "self-hosted", Server: "db1", Attributes: `{"env":"prod"}`}
	check := func(name string, got *mysqlparquet.Source, want mysqlparquet.Source) {
		t.Helper()
		if got == nil || *got != want {
			t.Errorf("%s: got %+v, want %+v", name, got, want)
		}
	}
	for format, data := range map[string]string{
		"error":   "2026-07-18T03:10:56.000000Z 12 [Note] [MY-1] [Server] ready\n",
		"general": "2026-07-18T03:10:56.000000Z\t   12 Query\tSELECT 1\n",
		"slow":    "# Time: 2026-07-18T03:10:56Z\n# Query_time: 1 Lock_time: 0 Rows_sent: 0 Rows_examined: 1\nSELECT 1;\n",
		"audit":   "20260718 03:10:56,h,u,l,1,2,QUERY,d,'SELECT 1',0\n",
		"json":    `{"time":"2026-07-18T03:10:56Z","prio":0,"err_code":1,"msg":"ready"}` + "\n",
	} {
		path := filepath.Join(dir, format+".x")
		writeFile(t, path, data)
		if out, err := runCommand(append(flags, "--format", format, path)...); err != nil {
			t.Fatal(err, out)
		}
		matches, _ := filepath.Glob(path + ".mysql_*.parquet")
		if len(matches) != 1 {
			t.Fatalf("%s: %v", format, matches)
		}
		type row struct {
			Source *mysqlparquet.Source `parquet:"source,optional"`
		}
		rows, err := parquet.ReadFile[row](matches[0])
		if err != nil || len(rows) != 1 {
			t.Fatalf("%s: %+v %v", format, rows, err)
		}
		check(format, rows[0].Source, want)
	}

	// Values from the input are replaced, and the others kept.
	path := filepath.Join(dir, "cloud.json")
	writeFile(t, path, `{"insertId":"7","resource":{"labels":{"database_id":"old"}},"protoPayload":{"request":{"@type":".MysqlAuditEntry","date":"2026-07-18T03:10:56Z","cmd":"select"}}}`)
	args := []string{"--cloud", "cloud-logging", "--format", "audit", path}
	read := func() *mysqlparquet.Source {
		t.Helper()
		rows, err := parquet.ReadFile[mysqlparquet.AuditRow](path + ".mysql_audit.parquet")
		if err != nil || len(rows) != 1 {
			t.Fatal(rows, err)
		}
		return rows[0].Source
	}
	const original = `"protoPayload":{"request":{"@type":".MysqlAuditEntry"}},"resource":{"labels":{"database_id":"old"}}}`
	// Each change of the flags rebuilds the output.
	for _, tc := range []struct {
		flags []string
		want  mysqlparquet.Source
	}{
		{nil, mysqlparquet.Source{Service: "cloud-logging", Server: "old", EventID: "7", Attributes: "{" + original}},
		{flags[2:], mysqlparquet.Source{Service: "cloud-logging", Server: "db1", EventID: "7", Attributes: `{"env":"prod",` + original}},
		{nil, mysqlparquet.Source{Service: "cloud-logging", Server: "old", EventID: "7", Attributes: "{" + original}},
	} {
		if out, err := runCommand(append(tc.flags, args...)...); err != nil {
			t.Fatal(err, out)
		}
		check("cloud", read(), tc.want)
	}
	if _, err := runCommand("--source-attribute", "x", path); err == nil {
		t.Error("accepted an attribute without a value")
	}
}
