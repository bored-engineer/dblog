package parquet

import (
	"bytes"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/bored-engineer/dblog/postgres"
	"github.com/bored-engineer/dblog/postgres/pgaudit"
	goparquet "github.com/parquet-go/parquet-go"
	"github.com/parquet-go/parquet-go/encoding/thrift"
	"github.com/parquet-go/parquet-go/format"
)

func TestNewRowRangesAndUTF8(t *testing.T) {
	ts := postgres.Entry{Timestamp: time.Date(2026, 7, 18, 3, 10, 56, 0, time.UTC)}
	for _, tc := range []struct {
		name  string
		entry func(e *postgres.Entry)
		want  string
	}{
		{"missing timestamp", func(e *postgres.Entry) { *e = postgres.Entry{} }, "missing log timestamp"},
		{"negative pid", func(e *postgres.Entry) { e.Pid = -1 }, "pid -1"},
		{"negative line_num", func(e *postgres.Entry) { e.LineNum = -1 }, "line_num -1"},
		{"negative leader pid", func(e *postgres.Entry) { e.LeaderPid = -1 }, "leader_pid -1"},
		{"cursor position", func(e *postgres.Entry) { e.CursorPosition = -2 }, "cursor_position"},
		{"internal position", func(e *postgres.Entry) { e.InternalPosition = -3 }, "internal_position"},
		{"file line", func(e *postgres.Entry) { e.FileLineNum = -4 }, "file_line_num"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := ts
			tc.entry(&e)
			if _, _, err := NewRow(e, "db.log", 1, Options{}); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}

	e := ts
	e.Message = "caf\xe9 \xff ok"
	r, repaired, err := NewRow(e, "bad\xffname.log", 7, Options{})
	if err != nil || !repaired || r.Message != "caf\uFFFD \uFFFD ok" || r.LogFile != "bad\uFFFDname.log" || r.LogLine != 7 {
		t.Fatalf("r=%+v repaired=%v err=%v", r, repaired, err)
	}
}

func TestRoundTripWriterOptions(t *testing.T) {
	e := postgres.Entry{
		Timestamp:     time.Date(2026, 7, 18, 3, 10, 56, 0, time.UTC),
		User:          "alice",
		Dbname:        "shop",
		Pid:           42,
		ErrorSeverity: postgres.SeverityLog,
		Message:       "AUDIT: SESSION,1,1,DDL,CREATE TABLE,TABLE,public.t,CREATE TABLE t (id int),<none>",
	}
	r, _, err := NewRow(e, "db.log", 1, Options{})
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	w := goparquet.NewGenericWriter[Row](&buf, WriterOptions()...)
	if _, err := w.Write([]Row{r}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	pf, err := goparquet.OpenFile(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	reader := goparquet.NewGenericReader[Row](pf)
	defer reader.Close()
	got := make([]Row, 1)
	if n, err := reader.Read(got); n != 1 && err != nil {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if got[0].Message != "" || got[0].PGAudit == nil || got[0].PGAudit.Class != pgaudit.ClassDDL || got[0].PGAudit.AuditType != pgaudit.AuditTypeSession {
		t.Fatalf("%+v", got[0])
	}
}

func TestNewRowStructured(t *testing.T) {
	newRow := func(t *testing.T, message, detail string, keep bool) Row {
		t.Helper()
		r, _, err := NewRow(postgres.Entry{Timestamp: time.Unix(1784344256, 0).UTC(), ErrorSeverity: "LOG", Message: message, Detail: detail}, "db.log", 1, Options{KeepMessage: keep})
		if err != nil {
			t.Fatal(err)
		}
		if (r.Message != "") != keep {
			t.Errorf("message %q with KeepMessage=%v", r.Message, keep)
		}
		return r
	}

	r := newRow(t, "duration: 1.250 ms  execute s1/p1: SELECT $1, $2", "Parameters: $1 = 'hi'..., $2 = NULL", false)
	if r.Detail != "" {
		t.Errorf("fully parsed parameter detail was not cleared: %q", r.Detail)
	}
	s := r.StatementLog
	if s == nil || s.Kind != "execute" || *s.DurationUS != 1250 || s.StatementName != "s1" || s.PortalName != "p1" || s.SQL != "SELECT $1, $2" ||
		len(s.Parameters) != 2 || s.Parameters[0] != (StatementParam{Name: "$1", Value: "hi", Truncated: true}) || s.Parameters[1] != (StatementParam{Name: "$2", Null: true}) {
		t.Errorf("%+v", s)
	}
	if kept := newRow(t, "duration: 1.250 ms  execute s1/p1: SELECT $1, $2", "Parameters: $1 = 'hi'..., $2 = NULL", true); kept.Detail != "Parameters: $1 = 'hi'..., $2 = NULL" {
		t.Errorf("detail not kept under KeepMessage=true: %q", kept.Detail)
	}
	if prep := newRow(t, "statement: EXECUTE p(1);", "prepare: PREPARE p (int) AS SELECT $1;", false); prep.Detail != "" || prep.StatementLog.PreparedSQL != "PREPARE p (int) AS SELECT $1;" {
		t.Errorf("prepare detail not cleared: detail=%q stmt=%+v", prep.Detail, prep.StatementLog)
	}
	if partial := newRow(t, "execute s1: SELECT $1", "Parameters: $1 = 'unclosed", false); partial.Detail != "Parameters: $1 = 'unclosed" {
		t.Errorf("partially parsed detail was cleared: %q", partial.Detail)
	}
	s = newRow(t, `fastpath function call: "lo_open" (OID 952)`, "", true).StatementLog
	if s == nil || s.Kind != "fastpath" || s.DurationUS != nil || s.FunctionName != "lo_open" || s.FunctionOID != 952 {
		t.Errorf("%+v", s)
	}
	a := newRow(t, "duration: 2.000 ms  plan:\nQuery Text: SELECT 1\nResult  (cost=0.00..0.01 rows=1 width=4)", "", false).AutoExplain
	if a == nil || a.DurationUS != 2000 || a.Format != "text" || a.QueryText != "SELECT 1" || a.Plan == "" {
		t.Errorf("%+v", a)
	}
	c := newRow(t, "connection authorized: user=u database=d application_name=a GSS (authenticated=yes, encrypted=no, delegated_credentials=no, principal=u@R)", "", false).Connection
	if c == nil || c.User != "u" || *c.SSL || !*c.GSS || !*c.GSSAuthenticated || *c.GSSEncrypted || c.GSSPrincipal != "u@R" {
		t.Errorf("%+v", c)
	}
	c = newRow(t, `connection authenticated: user="u" method=trust (/pg_hba.conf:7)`, "", false).Connection
	if c == nil || c.HBALine != 7 || c.SSL != nil || c.GSS != nil {
		t.Errorf("%+v", c)
	}
	c = newRow(t, "disconnection: session time: 0:00:01.500 user=u database=d host=h port=5", "", false).Connection
	if c == nil || *c.SessionTimeUS != 1500000 || c.RemotePort != 5 {
		t.Errorf("%+v", c)
	}
}

func TestSkipLongTextStatistics(t *testing.T) {
	schema := goparquet.SchemaOf(new(Row))
	wantSkipped := make(map[string]bool, len(longTextColumns))
	for _, path := range longTextColumns {
		col, ok := schema.Lookup(path...)
		if !ok || !col.Node.Leaf() {
			t.Fatalf("longTextColumns path %v is not a leaf column in Row", path)
		}
		wantSkipped[strings.Join(path, ".")] = true
	}

	// Build a large, highly compressible payload (200 KiB) so any uncompressed
	// copy in page headers or the footer would dominate the output size.
	big := strings.Repeat("SELECT 1; -- padding ", 10000)
	var rows []Row
	for i := range 20 {
		ts := time.Date(2026, 7, 18, 3, 10, i, 0, time.UTC)
		rows = append(rows, Row{
			LogFile:       "postgresql.log",
			LogLine:       int64(i + 1),
			Timestamp:     ts,
			User:          "alice",
			Dbname:        "mydb",
			ErrorSeverity: postgres.SeverityLog,
			Message:       big,
			Detail:        big,
			Hint:          big,
			InternalQuery: big,
			Context:       big,
			Statement:     big,
			Backtrace:     big,
			Source:        &Source{Service: "cloudwatch", Attributes: big},
			PGAudit: &PGAudit{
				AuditType: pgaudit.AuditTypeSession,
				Class:     pgaudit.ClassRead,
				Command:   "SELECT",
				Statement: big,
				Parameter: big,
			},
			AutoExplain: &AutoExplain{
				Format:          "text",
				QueryText:       big,
				QueryParameters: big,
				Plan:            big,
			},
			StatementLog: &StatementLog{
				Kind:          "execute",
				StatementName: big, PortalName: big,
				SQL:         big,
				PreparedSQL: big,
				Parameters: []StatementParam{
					{Name: "$1", Value: big},
				},
			},
		})
	}

	var buf bytes.Buffer
	w := goparquet.NewGenericWriter[Row](&buf, WriterOptions()...)
	if _, err := w.Write(rows); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	// 20 rows x 18 columns x 200 KiB ≈ 70 MiB raw, highly compressible with zstd.
	// Without SkipPageStatistics+SkipPageBounds, uncompressed bounds alone exceed
	// tens of megabytes; with them, the entire file is well under 1 MiB.
	if buf.Len() >= len(big) {
		t.Errorf("parquet size = %d bytes, expected smaller than a single uncompressed value (%d bytes)", buf.Len(), len(big))
	}

	data := buf.Bytes()
	pf, err := goparquet.OpenFile(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}

	wantKept := map[string]bool{
		"log_line":           false,
		"timestamp":          false,
		"user":               false,
		"dbname":             false,
		"pgaudit.class":      false,
		"statement_log.kind": false,
	}
	seenSkipped := 0

	rg := pf.Metadata().RowGroups[0]
	for colIdx, col := range rg.Columns {
		key := strings.Join(col.MetaData.PathInSchema, ".")
		stats := col.MetaData.Statistics

		// Decode every page header in this column chunk.
		start := col.MetaData.DataPageOffset
		if col.MetaData.DictionaryPageOffset > 0 && col.MetaData.DictionaryPageOffset < start {
			start = col.MetaData.DictionaryPageOffset
		}
		r := bytes.NewReader(data[start : start+col.MetaData.TotalCompressedSize])
		var proto thrift.CompactProtocol
		dec := thrift.NewDecoder(proto.NewReader(r))
		dataPages := 0
		hasPageStats := false
		for r.Len() > 0 {
			var hdr format.PageHeader
			if err := dec.Decode(&hdr); err != nil {
				t.Fatalf("%s: decode page header: %v", key, err)
			}
			var ps format.Statistics
			switch {
			case hdr.DataPageHeader.Valid:
				dataPages++
				ps = hdr.DataPageHeader.V.Statistics
			case hdr.DataPageHeaderV2.Valid:
				dataPages++
				ps = hdr.DataPageHeaderV2.V.Statistics
			}
			if len(ps.MinValue) > 0 || len(ps.MaxValue) > 0 || len(ps.Min) > 0 || len(ps.Max) > 0 {
				hasPageStats = true
			}
			if _, err := io.CopyN(io.Discard, r, int64(hdr.CompressedPageSize)); err != nil {
				t.Fatalf("%s: skip page body: %v", key, err)
			}
		}

		if wantSkipped[key] {
			seenSkipped++
			if dataPages == 0 {
				t.Errorf("%s: expected at least one data page", key)
			}
			if hasPageStats {
				t.Errorf("%s: data page header still contains min/max statistics", key)
			}
			if len(stats.MinValue) > 0 || len(stats.MaxValue) > 0 || len(stats.Min) > 0 || len(stats.Max) > 0 {
				t.Errorf("%s: column chunk footer still contains min/max bounds (%d/%d bytes)", key, len(stats.MinValue), len(stats.MaxValue))
			}
			if idx, err := pf.RowGroups()[0].ColumnChunks()[colIdx].ColumnIndex(); err == nil && idx != nil {
				t.Errorf("%s: expected nil column index for skipped bounds", key)
			}
		} else if _, ok := wantKept[key]; ok {
			wantKept[key] = true
			if !hasPageStats {
				t.Errorf("%s: expected data page statistics to be kept", key)
			}
			if len(stats.MinValue) == 0 || len(stats.MaxValue) == 0 {
				t.Errorf("%s: expected footer min/max statistics to be kept", key)
			}
		}
	}
	if seenSkipped != len(longTextColumns) {
		t.Errorf("checked %d skipped columns, want %d", seenSkipped, len(longTextColumns))
	}
	for k, seen := range wantKept {
		if !seen {
			t.Errorf("did not find kept column %s", k)
		}
	}

	// Verify all rows round-trip without losing any data.
	reader := goparquet.NewGenericReader[Row](pf)
	defer reader.Close()
	got := make([]Row, len(rows))
	n, err := reader.Read(got)
	if n != len(rows) || (err != nil && err != io.EOF) {
		t.Fatalf("read n=%d err=%v", n, err)
	}
	if got[0].Message != big || got[0].Detail != big || got[0].StatementLog.StatementName != big || got[0].StatementLog.PortalName != big || got[0].StatementLog.Parameters[0].Value != big || got[0].AutoExplain.Plan != big || got[0].PGAudit.Parameter != big {
		t.Fatal("round-tripped long text values did not match")
	}

	// Verify dictionary fallback to PLAIN when unique SQL values exceed
	// DictionaryMaxBytes(1<<20), and that stats/bounds remain omitted.
	var uniqueRows []Row
	for i := range 8 {
		sql := strings.Repeat("SELECT /*unique*/ ", 11000) + string(rune('A'+i))
		uniqueRows = append(uniqueRows, Row{
			LogFile:      "postgresql.log",
			LogLine:      int64(i + 1),
			Timestamp:    time.Date(2026, 7, 18, 3, 10, i, 0, time.UTC),
			PGAudit:      &PGAudit{AuditType: pgaudit.AuditTypeSession, Class: pgaudit.ClassRead, Command: "SELECT", Statement: sql},
			StatementLog: &StatementLog{Kind: "execute", SQL: sql, PreparedSQL: sql},
		})
	}
	buf.Reset()
	w = goparquet.NewGenericWriter[Row](&buf, WriterOptions()...)
	if _, err := w.Write(uniqueRows); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	pf, err = goparquet.OpenFile(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	for _, col := range pf.Metadata().RowGroups[0].Columns {
		key := strings.Join(col.MetaData.PathInSchema, ".")
		if wantSkipped[key] {
			st := col.MetaData.Statistics
			if len(st.MinValue) > 0 || len(st.MaxValue) > 0 {
				t.Errorf("after dict fallback, %s still has footer bounds", key)
			}
		}
	}
	r2 := goparquet.NewGenericReader[Row](pf)
	defer r2.Close()
	gotUnique := make([]Row, len(uniqueRows))
	if n, err := r2.Read(gotUnique); n != len(uniqueRows) || (err != nil && err != io.EOF) {
		t.Fatalf("read unique n=%d err=%v", n, err)
	}
	for i := range uniqueRows {
		if gotUnique[i].StatementLog.SQL != uniqueRows[i].StatementLog.SQL || gotUnique[i].PGAudit.Statement != uniqueRows[i].PGAudit.Statement {
			t.Fatalf("row %d did not round-trip after dictionary fallback", i)
		}
	}
}

func TestMalformedStructuredFieldsKeepOriginal(t *testing.T) {
	for _, detail := range []string{"Parameters: $1, $2 = 'x'", "Parameters: $1 = NULL, $2, $3 = 'x'", "Parameters: $1 = 'ok', $2 = 'cut..."} {
		r, _, err := NewRow(postgres.Entry{Timestamp: time.Unix(1, 0), Message: "execute p: SELECT $1", Detail: detail}, "db.log", 1, Options{})
		if err != nil || r.Detail != detail {
			t.Errorf("lost detail %q: %q %v", detail, r.Detail, err)
		}
	}
	for _, msg := range []string{
		"duration: 1. ms  statement: SELECT 1",
		"connection ready: setup total=.5 ms",
		"connection authorized: user=",
		"connection authorized: user=u database=db application_name=x application_name=y",
		"replication connection authorized: user= application_name=client",
		"connection authorized: user=alice database=",
		"disconnection: session time: 0:00:01.123 user= database=db host=h",
		"disconnection: session time: 0:00:01.+12 user=u database=db host=h",
		"connection received: host=db port=65536",
		"connection received: host= port=42",
		"disconnection: session time: 0:00:01.123 user=u database=db host=h port=",
		`connection authenticated: identity="alice" method=trust (/tmp/hba.conf:1`,
	} {
		r, _, err := NewRow(postgres.Entry{Timestamp: time.Unix(1, 0), Message: msg}, "db.log", 1, Options{})
		if err != nil || r.Message != msg || r.Connection != nil {
			t.Errorf("parsed malformed message %q as %+v: %v", msg, r.Connection, err)
		}
	}
}
