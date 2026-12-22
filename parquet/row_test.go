package parquet

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/bored-engineer/pglog"
	"github.com/bored-engineer/pglog/pgaudit"
	goparquet "github.com/parquet-go/parquet-go"
)

func TestNewRowRangesAndUTF8(t *testing.T) {
	ts := pglog.Entry{Timestamp: time.Date(2026, 7, 18, 3, 10, 56, 0, time.UTC)}
	for _, tc := range []struct {
		name  string
		entry func(e *pglog.Entry)
		want  string
	}{
		{"missing timestamp", func(e *pglog.Entry) { *e = pglog.Entry{} }, "missing log timestamp"},
		{"negative pid", func(e *pglog.Entry) { e.Pid = -1 }, "pid -1"},
		{"negative leader pid", func(e *pglog.Entry) { e.LeaderPid = -1 }, "leader_pid -1"},
		{"cursor position", func(e *pglog.Entry) { e.CursorPosition = -2 }, "cursor_position"},
		{"internal position", func(e *pglog.Entry) { e.InternalPosition = -3 }, "internal_position"},
		{"file line", func(e *pglog.Entry) { e.FileLineNum = -4 }, "file_line_num"},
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
	r, repaired, err := NewRow(e, "db.log", 7, Options{})
	if err != nil || !repaired || r.Message != "caf\uFFFD \uFFFD ok" || r.LogLine != 7 {
		t.Fatalf("r=%+v repaired=%v err=%v", r, repaired, err)
	}
}

func TestRoundTripWriterOptions(t *testing.T) {
	e := pglog.Entry{
		Timestamp:     time.Date(2026, 7, 18, 3, 10, 56, 0, time.UTC),
		User:          "alice",
		Dbname:        "shop",
		Pid:           42,
		ErrorSeverity: pglog.SeverityLog,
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
