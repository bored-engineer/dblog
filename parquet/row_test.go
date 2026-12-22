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
		{"negative line_num", func(e *pglog.Entry) { e.LineNum = -1 }, "line_num -1"},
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
	r, repaired, err := NewRow(e, "bad\xffname.log", 7, Options{})
	if err != nil || !repaired || r.Message != "caf\uFFFD \uFFFD ok" || r.LogFile != "bad\uFFFDname.log" || r.LogLine != 7 {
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

func TestNewRowStructured(t *testing.T) {
	newRow := func(t *testing.T, message, detail string, keep bool) Row {
		t.Helper()
		r, _, err := NewRow(pglog.Entry{Timestamp: time.Unix(1784344256, 0).UTC(), ErrorSeverity: "LOG", Message: message, Detail: detail}, "db.log", 1, Options{KeepMessage: keep})
		if err != nil {
			t.Fatal(err)
		}
		if (r.Message != "") != keep {
			t.Errorf("message %q with KeepMessage=%v", r.Message, keep)
		}
		return r
	}

	s := newRow(t, "duration: 1.250 ms  execute s1/p1: SELECT $1, $2", "Parameters: $1 = 'hi'..., $2 = NULL", false).StatementLog
	if s == nil || s.Kind != "execute" || *s.DurationUS != 1250 || s.StatementName != "s1" || s.PortalName != "p1" || s.SQL != "SELECT $1, $2" ||
		len(s.Parameters) != 2 || s.Parameters[0] != (StatementParam{Name: "$1", Value: "hi", Truncated: true}) || s.Parameters[1] != (StatementParam{Name: "$2", Null: true}) {
		t.Errorf("%+v", s)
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
