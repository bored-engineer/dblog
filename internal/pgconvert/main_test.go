package pgconvert

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"

	pgparquet "github.com/bored-engineer/dblog/postgres/parquet"
	"github.com/parquet-go/parquet-go"
)

func put(t *testing.T, path, data string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}
func read(t *testing.T, path string) []pgparquet.Row {
	t.Helper()
	rows, err := parquet.ReadFile[pgparquet.Row](path + ".postgres.parquet")
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func TestDirectory(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "postgresql.log.2026-07-18-03")
	const prefix = "2026-07-18 03:10:56 UTC::@:[1333]:LOG:  "
	const msg = "AUDIT: SESSION,4294967297,2,READ,SELECT,TABLE,public.t,\"SELECT 1,2\",<none>,0"
	put(t, path, prefix+"ready\n"+prefix+msg+"\n"+prefix+"AUDIT: malformed\n")
	sub := filepath.Join(root, "log")
	if err := os.Mkdir(sub, 0700); err != nil {
		t.Fatal(err)
	}
	json := filepath.Join(sub, "postgres.json")
	put(t, json, `{"timestamp":"2026-07-18 03:10:56.123 UTC","user":"alice","pid":1333,"remote_port":65535,"txid":4294967295,"query_id":-12345678901,"session_start":"2026-07-18 03:00:00 UTC","message":"hello"}`)
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := io.WriteString(gz, "2026-07-18 03:10:56 UTC,alice,db,123,,,,,,,,LOG,00000,hello\n"); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	csv := filepath.Join(sub, "postgres.csv.gz")
	put(t, csv, buf.String())
	for range 2 {
		if err := run(context.Background(), []string{root}, options{format: "auto", force: false}, io.Discard); err != nil {
			t.Fatal(err)
		}
	}
	rows := read(t, path)
	if len(rows) != 3 || rows[0].SessionStart != nil || rows[0].Message != "ready" || rows[0].PGAudit != nil {
		t.Fatalf("%+v", rows)
	}
	if rows[1].Message != "" || rows[1].PGAudit == nil {
		t.Fatalf("expected parsed pgaudit with nulled message: %+v", rows[1])
	}
	a := rows[1].PGAudit
	if rows[1].PID != 1333 || a.Rows == nil || *a.Rows != 0 || a.StatementID != 4294967297 || a.Statement != "SELECT 1,2" {
		t.Fatalf("%+v", a)
	}
	if rows[2].Message != "AUDIT: malformed" || rows[2].PGAudit != nil {
		t.Fatalf("malformed audit should remain in message: %+v", rows[2])
	}
	if _, err := os.Stat(path + ".pgaudit.parquet"); !os.IsNotExist(err) {
		t.Fatal("unexpected separate .pgaudit.parquet output")
	}
	r := read(t, json)[0]
	if r.RemotePort != 65535 || r.TXID != 4294967295 || r.QueryID != -12345678901 || r.Timestamp.Nanosecond() != 123000000 || r.SessionStart == nil || r.SessionStart.Hour() != 3 {
		t.Fatal(r)
	}
	if r := read(t, csv)[0]; r.Message != "hello" || r.User != "alice" {
		t.Fatal(r)
	}
	if _, err := os.Stat(path + ".postgres.parquet.postgres.parquet"); !os.IsNotExist(err) {
		t.Fatal("reprocessed output")
	}
	for name, want := range map[string]string{
		"postgresql.log.20260718T031056":  "text",
		"postgresql.csv.20260718T031056":  "csv",
		"postgresql.json.20260718T031056": "json",
	} {
		if got := detect(name); got != want {
			t.Errorf("detect(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestFailedReplacement(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "db.json")
	put(t, path, `{"timestamp":"2026-07-18 03:10:56 UTC","pid":1} {`)
	put(t, path+".postgres.parquet", "previous")
	if err := run(context.Background(), []string{dir}, options{format: "auto", force: true}, io.Discard); err == nil {
		t.Fatal("accepted truncated input")
	}
	if b, err := os.ReadFile(path + ".postgres.parquet"); err != nil || string(b) != "previous" {
		t.Fatal(string(b), err)
	}
	if ls, err := os.ReadDir(dir); err != nil || len(ls) != 2 {
		t.Fatal(ls, err)
	}
	put(t, path, `{"timestamp":"2026-07-18 03:10:56 UTC","remote_port":65536}`)
	if err := run(context.Background(), []string{dir}, options{format: "auto", force: true}, io.Discard); err == nil {
		t.Fatal("wrapped port")
	}
}

func TestStructuredNestedStructsAndKeepMessage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db.json")
	lines := []string{
		`{"timestamp":"2026-07-18 03:10:56.123 UTC","pid":123,"user":"alice","dbname":"shop","error_severity":"LOG","line_num":4,"txid":4294967295,"query_id":-42,"message":"AUDIT: OBJECT,1,2,READ,SELECT,TABLE,public.t,select,<none>"}`,
		`{"timestamp":"2026-07-18 03:10:57.000 UTC","pid":123,"user":"alice","dbname":"shop","error_severity":"LOG","message":"duration: 12.500 ms  plan:\n{\"Query Text\": \"SELECT 1\", \"Plan\": {\"Node Type\": \"Result\"}}"}`,
		`{"timestamp":"2026-07-18 03:10:58.000 UTC","pid":123,"user":"alice","dbname":"shop","error_severity":"LOG","message":"duration: 1.250 ms  execute s1: SELECT $1, $2","detail":"parameters: $1 = 'hi', $2 = NULL"}`,
		`{"timestamp":"2026-07-18 03:10:59.000 UTC","pid":123,"error_severity":"LOG","message":"connection authorized: user=alice database=shop application_name=psql SSL enabled (protocol=TLSv1.3, cipher=TLS_AES_256_GCM_SHA384, bits=256)"}`,
		`{"timestamp":"2026-07-18 03:10:59.500 UTC","pid":124,"error_severity":"LOG","message":"connection received: host=10.0.0.1 port=54321"}`,
		`{"timestamp":"2026-07-18 03:11:00.000 UTC","pid":123,"error_severity":"LOG","message":"ordinary message"}`,
	}
	put(t, path, joinLines(lines))

	if err := run(context.Background(), []string{path}, options{format: "auto"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	rows := read(t, path)
	if len(rows) != 6 {
		t.Fatalf("got %d rows, want 6", len(rows))
	}
	if rows[0].Message != "" || rows[0].PGAudit == nil || rows[0].PGAudit.AuditType != "OBJECT" || rows[0].PGAudit.StatementID != 1 || rows[0].PGAudit.Rows != nil {
		t.Fatalf("pgaudit row: %+v", rows[0])
	}
	if rows[1].Message != "" || rows[1].AutoExplain == nil || rows[1].AutoExplain.DurationUS != 12500 || rows[1].AutoExplain.Format != "json" || rows[1].AutoExplain.QueryText != "SELECT 1" || rows[1].AutoExplain.Plan == "" {
		t.Fatalf("autoexplain row: %+v", rows[1])
	}
	if rows[2].Message != "" || rows[2].Detail != "" || rows[2].StatementLog == nil || rows[2].StatementLog.Kind != "execute" || rows[2].StatementLog.DurationUS == nil || *rows[2].StatementLog.DurationUS != 1250 || rows[2].StatementLog.StatementName != "s1" || len(rows[2].StatementLog.Parameters) != 2 || rows[2].StatementLog.Parameters[0].Value != "hi" || !rows[2].StatementLog.Parameters[1].Null {
		t.Fatalf("statement_log row: %+v", rows[2])
	}
	if rows[3].Message != "" || rows[3].Connection == nil || rows[3].Connection.Event != "authorized" || rows[3].Connection.User != "alice" || rows[3].Connection.SSL == nil || !*rows[3].Connection.SSL || rows[3].Connection.SSLProtocol != "TLSv1.3" || rows[3].Connection.SSLBits != 256 || rows[3].Connection.GSS == nil || *rows[3].Connection.GSS {
		t.Fatalf("connection row: %+v", rows[3])
	}
	if rows[4].Message != "" || rows[4].Connection == nil || rows[4].Connection.Event != "received" || rows[4].Connection.SSL != nil || rows[4].Connection.GSS != nil || rows[4].Connection.RemotePort != 54321 {
		t.Fatalf("connection received row: %+v", rows[4])
	}
	if rows[5].Message != "ordinary message" || rows[5].PGAudit != nil || rows[5].AutoExplain != nil || rows[5].StatementLog != nil || rows[5].Connection != nil {
		t.Fatalf("ordinary row: %+v", rows[5])
	}

	f, err := os.Open(path + ".postgres.parquet")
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
	rg := pf.RowGroups()[0]
	for _, tc := range []struct {
		col          []string
		present, abs any
	}{
		{[]string{"user"}, "alice", "nobody"},
		{[]string{"pid"}, int32(123), int32(99999)},
		{[]string{"query_id"}, int64(-42), int64(9999999)},
		{[]string{"pgaudit", "object_name"}, "public.t", "public.missing"},
	} {
		col, ok := pf.Schema().Lookup(tc.col...)
		if !ok {
			f.Close()
			t.Fatalf("missing column %v", tc.col)
		}
		bf := rg.ColumnChunks()[col.ColumnIndex].BloomFilter()
		if bf == nil {
			f.Close()
			t.Fatalf("missing bloom filter for %v", tc.col)
		}
		if hit, err := bf.Check(parquet.ValueOf(tc.present)); err != nil || !hit {
			f.Close()
			t.Fatalf("%v present %v: hit=%v err=%v", tc.col, tc.present, hit, err)
		}
		if hit, err := bf.Check(parquet.ValueOf(tc.abs)); err != nil || hit {
			f.Close()
			t.Fatalf("%v absent %v: hit=%v err=%v", tc.col, tc.abs, hit, err)
		}
	}
	f.Close()

	if err := run(context.Background(), []string{path}, options{format: "auto", keepMessage: true}, io.Discard); err != nil {
		t.Fatal(err)
	}
	kept := read(t, path)
	if len(kept) != 6 {
		t.Fatalf("got %d rows, want 6", len(kept))
	}
	for i := range 5 {
		if kept[i].Message == "" {
			t.Errorf("row %d: message was cleared under keepMessage=true", i)
		}
	}
	if kept[2].Detail != "parameters: $1 = 'hi', $2 = NULL" {
		t.Errorf("row 2: detail %q was not kept under keepMessage=true", kept[2].Detail)
	}
}

func joinLines(ss []string) string {
	var b bytes.Buffer
	for _, s := range ss {
		b.WriteString(s)
		b.WriteByte('\n')
	}
	return b.String()
}
