package parquet

import (
	"bytes"
	"testing"
	"time"

	"github.com/bored-engineer/mysqllog"
	goparquet "github.com/parquet-go/parquet-go"
)

func TestRoundTripRows(t *testing.T) {
	ts := time.Date(2026, 1, 1, 3, 4, 5, 0, time.UTC)
	prio := mysqllog.PriorityError
	er, repaired := NewErrorRow(mysqllog.Entry{
		Timestamp: ts,
		ThreadID:  "7",
		Severity:  mysqllog.SeverityError,
		Code:      "MY-010068",
		Message:   "caf\xe9",
		Raw:       "raw line",
		Priority:  &prio,
	}, "error.log", 1, Options{})
	if !repaired || er.Message != "caf\uFFFD" || er.Raw != "" {
		t.Fatalf("er=%+v repaired=%v", er, repaired)
	}

	var buf bytes.Buffer
	w := goparquet.NewGenericWriter[ErrorRow](&buf, ErrorWriterOptions()...)
	if _, err := w.Write([]ErrorRow{er}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	pf, err := goparquet.OpenFile(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	r := goparquet.NewGenericReader[ErrorRow](pf)
	defer r.Close()
	got := make([]ErrorRow, 1)
	if n, err := r.Read(got); n != 1 && err != nil {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if got[0].Code != "MY-010068" || got[0].Priority == nil || *got[0].Priority != mysqllog.PriorityError {
		t.Fatalf("%+v", got[0])
	}

	gr, _ := NewGeneralRow(mysqllog.Entry{Timestamp: ts, ThreadID: "42", Command: "Query", Message: "SELECT 1", Raw: "raw"}, "general.log", 2, Options{KeepRaw: true})
	if gr.ThreadID == nil || *gr.ThreadID != 42 || gr.Raw != "raw" {
		t.Fatalf("%+v", gr)
	}
	qt := int64(1500)
	sr, _ := NewSlowRow(mysqllog.Entry{Timestamp: ts, ThreadID: "9", QueryTimeUS: &qt, Database: "shop", Message: "SELECT 1;"}, "slow.log", 3, Options{})
	if sr.ThreadID == nil || *sr.ThreadID != 9 || sr.QueryTimeUS == nil || *sr.QueryTimeUS != 1500 {
		t.Fatalf("%+v", sr)
	}
	ar, _ := NewAuditRow(mysqllog.AuditEntry{Timestamp: ts, Username: "app", Operation: "QUERY", ConnectionID: 9, Object: "SELECT 1"}, "audit.log", 4)
	if ar.Username != "app" || ar.ConnectionID != 9 {
		t.Fatalf("%+v", ar)
	}
}
