package msconvert

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/bored-engineer/dblog/internal/cli"
	"github.com/bored-engineer/dblog/internal/logfile"
	msparquet "github.com/bored-engineer/dblog/sqlserver/parquet"
	"github.com/parquet-go/parquet-go"
)

func realMain(args []string, stdout, stderr io.Writer) int {
	return cli.Execute(context.Background(), NewCommand(), args, os.Stdin, stdout, stderr)
}

func runCommand(args ...string) (string, error) {
	cmd := NewCommand()
	var out bytes.Buffer
	cmd.SetArgs(args)
	cmd.SetOut(&out)
	cmd.SetErr(io.Discard)
	err := cmd.Execute()
	return out.String(), err
}

func writeFile(t *testing.T, path, data string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}

func encodeUTF16LE(s string) []byte {
	var buf bytes.Buffer
	buf.Write([]byte{0xff, 0xfe})
	for _, u := range utf16.Encode([]rune(s)) {
		var b [2]byte
		binary.LittleEndian.PutUint16(b[:], u)
		buf.Write(b[:])
	}
	return buf.Bytes()
}

const (
	sampleError = "2026-07-18 14:23:05.12 Logon       Error: 18456, Severity: 14, State: 8.\r\n" +
		"2026-07-18 14:23:05.12 Logon       Login failed for user 'sa'. Reason: Password did not match. [CLIENT: 10.0.0.5]\r\n"
	sampleAgent = "2026-07-18 14:23:11 - ! [298] SQLServer Error: 15404, Denied. [SQLSTATE 42000]\n"
	sampleAudit = `{"event_time":"2026-07-18T14:23:07Z","action_id":"SL  ","succeeded":true,"session_id":52,"server_principal_name":"app","database_name":"shop","statement":"SELECT 1"}` + "\n"
)

func TestDirectoryDiscoveryUTF16AndBloomFilters(t *testing.T) {
	dir := t.TempDir()
	// Windows UTF-16LE rotated ERRORLOG.1
	if err := os.WriteFile(filepath.Join(dir, "ERRORLOG.1"), encodeUTF16LE(sampleError), 0600); err != nil {
		t.Fatal(err)
	}
	// Compressed SQLAGENT.2.gz
	{
		f, err := os.Create(filepath.Join(dir, "SQLAGENT.2.gz"))
		if err != nil {
			t.Fatal(err)
		}
		gz := gzip.NewWriter(f)
		if _, err := io.WriteString(gz, sampleAgent); err != nil {
			t.Fatal(err)
		}
		if err := gz.Close(); err != nil || f.Close() != nil {
			t.Fatal("close gzip")
		}
	}
	writeFile(t, filepath.Join(dir, "audit.json"), sampleAudit)
	writeFile(t, filepath.Join(dir, "package.json"), `{"name":"unrelated"}`)
	writeFile(t, filepath.Join(dir, "trace.xel"), "binary-xel-ignored")

	var out bytes.Buffer
	if err := run([]string{dir}, options{format: "auto"}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "package.json (not a SQL Server JSON log)") || !strings.Contains(out.String(), "ignored 1 files") {
		t.Fatalf("unexpected output:\n%s", out.String())
	}

	errRows, err := parquet.ReadFile[msparquet.ErrorRow](filepath.Join(dir, "ERRORLOG.1.sqlserver_error.parquet"))
	if err != nil || len(errRows) != 1 || *errRows[0].ErrorNumber != 18456 || errRows[0].Logon == nil || errRows[0].Logon.User != "sa" {
		t.Fatalf("errRows: %+v err=%v", errRows, err)
	}
	agentRows, err := parquet.ReadFile[msparquet.AgentRow](filepath.Join(dir, "SQLAGENT.2.gz.sqlserver_agent.parquet"))
	if err != nil || len(agentRows) != 1 || agentRows[0].Severity != "ERROR" || *agentRows[0].MessageID != 298 || *agentRows[0].ErrorNumber != 15404 {
		t.Fatalf("agentRows: %+v err=%v", agentRows, err)
	}
	auditRows, err := parquet.ReadFile[msparquet.AuditRow](filepath.Join(dir, "audit.json.sqlserver_audit.parquet"))
	if err != nil || len(auditRows) != 1 || auditRows[0].ActionID != "SL" || auditRows[0].ServerPrincipalName != "app" {
		t.Fatalf("auditRows: %+v err=%v", auditRows, err)
	}

	// Verify Bloom filter on error_number.
	f, err := os.Open(filepath.Join(dir, "ERRORLOG.1.sqlserver_error.parquet"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	pf, err := parquet.OpenFile(f, st.Size())
	if err != nil {
		t.Fatal(err)
	}
	col, ok := pf.Schema().Lookup("error_number")
	if !ok {
		t.Fatal("missing error_number column")
	}
	bf := pf.RowGroups()[0].ColumnChunks()[col.ColumnIndex].BloomFilter()
	if bf == nil {
		t.Fatal("missing bloom filter on error_number")
	}
	if hit, err := bf.Check(parquet.ValueOf(int32(18456))); err != nil || !hit {
		t.Fatalf("bloom filter missed 18456: hit=%v err=%v", hit, err)
	}
	if hit, err := bf.Check(parquet.ValueOf(int32(99999))); err != nil || hit {
		t.Fatalf("bloom filter false positive: hit=%v err=%v", hit, err)
	}
}

func TestCloudCLI(t *testing.T) {
	dir := t.TempDir()
	cwDir := filepath.Join(dir, "cw")
	if err := os.MkdirAll(cwDir, 0700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(cwDir, "000000"), "2026-07-18T14:23:05.000Z 2026-07-18 14:23:05.12 Server      SQL Server ready.\n")
	if out, err := runCommand("--cloud", "cloudwatch", "--format", "error", cwDir); err != nil || !strings.Contains(out, "(1 records)") {
		t.Fatalf("cw: err=%v out=%s", err, out)
	}
	rows, err := parquet.ReadFile[msparquet.ErrorRow](filepath.Join(cwDir, "000000.sqlserver_error.parquet"))
	if err != nil || len(rows) != 1 || rows[0].Source == nil || rows[0].Source.Service != "cloudwatch" {
		t.Fatalf("cw rows: %+v err=%v", rows, err)
	}

	azAudit := filepath.Join(dir, "PT1H.json")
	writeFile(t, azAudit, `{"records":[{"time":"2026-07-18T14:23:07Z","category":"SQLSecurityAuditEvents","properties":{"action_id":"SL  ","succeeded":"true","session_id":52,"statement":"SELECT 1"}}]}`)
	if _, err := runCommand("--cloud", "azure-monitor", "--format", "audit", "--keep-raw", "--source-server", "sql-prod-01", "--source-attribute", "env=prod", azAudit); err != nil {
		t.Fatal(err)
	}
	arows, err := parquet.ReadFile[msparquet.AuditRow](azAudit + ".sqlserver_audit.parquet")
	if err != nil || len(arows) != 1 || arows[0].ActionID != "SL" || arows[0].Raw == "" || arows[0].Source.Service != "azure-monitor" ||
		arows[0].Source.Server != "sql-prod-01" || !strings.Contains(arows[0].Source.Attributes, `"env":"prod"`) {
		t.Fatalf("az audit rows: %+v source=%+v err=%v", arows, arows[0].Source, err)
	}

	for _, bad := range [][]string{
		{"--cloud", "other", "--format", "error", azAudit},
		{"--cloud", "cloudwatch", "--format", "audit", azAudit},
		{"--cloud", "cloud-logging", "--format", "audit", azAudit},
		{"--cloud", "azure-monitor", "--format", "agent", azAudit},
		{"--cloud", "cloudwatch", azAudit},
		{"--source-attribute", "missing_equals", azAudit},
	} {
		if _, err := runCommand(bad...); err == nil {
			t.Errorf("accepted invalid flags %v", bad)
		}
	}

	// Verify --source-* flags on plain error, agent, and audit inputs, plus
	// cache invalidation when --source-* flags change.
	flags := []string{"--source-service", "self-hosted", "--source-server", "sql01", "--source-attribute", "env=prod"}
	wantSource := msparquet.Source{Service: "self-hosted", Server: "sql01", Attributes: `{"env":"prod"}`}
	for format, payload := range map[string]string{
		"error": sampleError,
		"agent": sampleAgent,
		"audit": sampleAudit,
	} {
		p := filepath.Join(dir, "plain-"+format+".1")
		writeFile(t, p, payload)
		if out, err := runCommand(append(flags, "--format", format, p)...); err != nil {
			t.Fatalf("%s: %v\n%s", format, err, out)
		}
		type sourceOnly struct {
			Source *msparquet.Source `parquet:"source,optional"`
		}
		rows, err := parquet.ReadFile[sourceOnly](p + outputSuffix(format))
		if err != nil || len(rows) != 1 || rows[0].Source == nil || *rows[0].Source != wantSource {
			t.Fatalf("%s source: got %+v, want %+v (err=%v)", format, rows, wantSource, err)
		}
	}
	// Rerunning azAudit without --source-* must rebuild and restore the envelope server.
	if _, err := runCommand("--cloud", "azure-monitor", "--format", "audit", azAudit); err != nil {
		t.Fatal(err)
	}
	arows, err = parquet.ReadFile[msparquet.AuditRow](azAudit + ".sqlserver_audit.parquet")
	if err != nil || len(arows) != 1 || arows[0].Source == nil || arows[0].Source.Server != "" || strings.Contains(arows[0].Source.Attributes, `"env"`) {
		t.Fatalf("restored cloud source: %+v err=%v", arows, err)
	}
}

func TestRemoveSourceArchivePreservationAndUTF16Safety(t *testing.T) {
	dir := t.TempDir()
	active := filepath.Join(dir, "ERRORLOG")
	rotated := filepath.Join(dir, "ERRORLOG.1")
	writeFile(t, active, sampleError)
	writeFile(t, rotated, sampleError)

	var out bytes.Buffer
	if err := run([]string{dir}, options{format: "auto", removeSource: true}, &out); err != nil {
		t.Fatal(err)
	}
	// Active ERRORLOG is kept without --remove-active; rotated ERRORLOG.1 is removed.
	if _, err := os.Stat(active); err != nil {
		t.Fatalf("active ERRORLOG was removed without --remove-active: %v", err)
	}
	if _, err := os.Stat(rotated); !os.IsNotExist(err) {
		t.Fatalf("rotated ERRORLOG.1 was not removed: %v", err)
	}

	// Rewriting ERRORLOG.1 preserves the previous archive under its digest prefix.
	second := "2026-07-18 15:00:00.00 Server      Second rotated log.\n"
	writeFile(t, rotated, second)
	out.Reset()
	if err := run([]string{rotated}, options{format: "auto", removeSource: true}, &out); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(sampleError))
	archive := fmt.Sprintf("%s.%x.sqlserver_error.parquet", rotated, sum[:6])
	if _, err := os.Stat(archive); err != nil {
		t.Fatalf("expected preserved archive %s: %v (out=%s)", archive, err, out.String())
	}

	// Damaged UTF-16LE file must NOT be removed by --remove-source.
	damaged := filepath.Join(dir, "ERRORLOG.2")
	badUTF16 := append(encodeUTF16LE("2026-07-18 15:00:00.00 Server      ok "), 0x00, 0xd8, '\n', 0x00)
	if err := os.WriteFile(damaged, badUTF16, 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := run([]string{damaged}, options{format: "auto", removeSource: true}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "kept ") {
		t.Fatalf("expected kept notice: %s", out.String())
	}
	if _, err := os.Stat(damaged); err != nil {
		t.Fatalf("damaged UTF-16 source should be kept: %v", err)
	}
}

func TestStdinTimezoneAndExitCodes(t *testing.T) {
	dir := t.TempDir()
	var stdout, stderr bytes.Buffer
	if code := cli.Execute(context.Background(), NewCommand(), []string{"--format", "agent", "--timezone", "-05:00", "-o", dir, "-"}, strings.NewReader(sampleAgent), &stdout, &stderr); code != 0 {
		t.Fatalf("stdin exit=%d stderr=%s", code, stderr.String())
	}
	rows, err := parquet.ReadFile[msparquet.AgentRow](filepath.Join(dir, "stdin.sqlserver_agent.parquet"))
	if err != nil || len(rows) != 1 || rows[0].Timestamp.Hour() != 19 || rows[0].File != "stdin" {
		t.Fatalf("stdin rows: %+v err=%v", rows, err)
	}

	stdout.Reset()
	stderr.Reset()
	if code := realMain([]string{"--format", "nope", dir}, &stdout, &stderr); code != 2 {
		t.Fatalf("expected exit 2, got %d", code)
	}
	stdout.Reset()
	stderr.Reset()
	if code := realMain([]string{filepath.Join(dir, "missing")}, &stdout, &stderr); code != 1 {
		t.Fatalf("expected exit 1, got %d", code)
	}

	// Verify directory sync failure keeps source and publish collision returns fs.ErrExist.
	defer func() {
		syncDir = logfile.SyncDir
		beforePublish = nil
	}()
	rot := filepath.Join(dir, "ERRORLOG.3")
	writeFile(t, rot, sampleError)
	syncDir = func(string) error { return errors.New("sync boom") }
	if err := run([]string{rot}, options{format: "auto", removeSource: true}, io.Discard); err == nil {
		t.Fatal("expected sync failure")
	}
	syncDir = logfile.SyncDir
	_ = os.Remove(rot + ".sqlserver_error.parquet")
	beforePublish = func(_, dst string) { writeFile(t, dst, "collision") }
	if err := run([]string{rot}, options{format: "auto"}, io.Discard); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("expected fs.ErrExist, got %v", err)
	}
}

func FuzzInput(f *testing.F) {
	f.Add(uint8(0), false, []byte(sampleError))
	f.Add(uint8(1), false, []byte(sampleAgent))
	f.Add(uint8(2), true, []byte(sampleAudit))
	f.Add(uint8(0), false, encodeUTF16LE(sampleError))
	f.Fuzz(func(t *testing.T, kindIdx uint8, skip bool, data []byte) {
		formats := []string{"error", "agent", "audit"}
		format := formats[int(kindIdx)%len(formats)]
		dir := t.TempDir()
		path := filepath.Join(dir, "input.1")
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		_ = run([]string{path}, options{
			format:       format,
			skipInvalid:  skip,
			removeSource: true,
		}, io.Discard)
	})
}
