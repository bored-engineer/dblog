package parquet

import (
	"bytes"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bored-engineer/dblog/mariadb"
	goparquet "github.com/parquet-go/parquet-go"
)

func TestRoundTripRows(t *testing.T) {
	ts := time.Date(2026, 1, 1, 3, 4, 5, 0, time.UTC)
	prio := mariadb.PriorityError
	er, repaired := NewErrorRow(mariadb.Entry{
		Timestamp: ts,
		ThreadID:  "7",
		Severity:  mariadb.SeverityError,
		Code:      "MY-010068",
		Message:   "caf\xe9",
		Raw:       "raw line",
		Priority:  &prio,
	}, "bad\xfferror.log", 1, Options{})
	if !repaired || er.Message != "caf\uFFFD" || er.File != "bad\uFFFDerror.log" || er.Raw != "" {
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
	if got[0].Code != "MY-010068" || got[0].Priority == nil || *got[0].Priority != mariadb.PriorityError {
		t.Fatalf("%+v", got[0])
	}

	gr, _ := NewGeneralRow(mariadb.Entry{Timestamp: ts, ThreadID: "42", Command: "Query", Message: "SELECT 1", Raw: "raw"}, "general.log", 2, Options{KeepRaw: true})
	if gr.ThreadID == nil || *gr.ThreadID != 42 || gr.Raw != "raw" {
		t.Fatalf("%+v", gr)
	}
	qt := int64(1500)
	sr, _ := NewSlowRow(mariadb.Entry{Timestamp: ts, ThreadID: "9", QueryTimeUS: &qt, Database: "shop", Message: "SELECT 1;"}, "slow.log", 3, Options{})
	if sr.ThreadID == nil || *sr.ThreadID != 9 || sr.QueryTimeUS == nil || *sr.QueryTimeUS != 1500 {
		t.Fatalf("%+v", sr)
	}
	ar, _ := NewAuditRow(mariadb.AuditEntry{Timestamp: ts, Username: "app", Operation: "QUERY", ConnectionID: 9, Object: "SELECT 1"}, "audit.log", 4)
	if ar.Username != "app" || ar.ConnectionID != 9 {
		t.Fatalf("%+v", ar)
	}
}

func roundTrip[T any](t *testing.T, row T, opts []goparquet.WriterOption) int {
	t.Helper()
	var buf bytes.Buffer
	w := goparquet.NewGenericWriter[T](&buf, opts...)
	if _, err := w.Write([]T{row}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	got, err := goparquet.Read[T](bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil || len(got) != 1 || !reflect.DeepEqual(got[0], row) {
		t.Fatalf("got %+v, want %+v, err=%v", got, row, err)
	}
	return buf.Len()
}

// fill sets every field of an entry, so columns dropped by a constructor fail.
func fill(v reflect.Value) {
	for i := range v.NumField() {
		f := v.Field(i)
		switch f.Interface().(type) {
		case time.Time:
			f.Set(reflect.ValueOf(time.Date(2026, 1, 1, 0, 0, i, 0, time.UTC)))
			continue
		case string:
			f.SetString(strconv.Itoa(100 + i))
			continue
		}
		if f.Kind() == reflect.Pointer {
			f.Set(reflect.New(f.Type().Elem()))
			f = f.Elem()
			if f.Kind() == reflect.Struct {
				fill(f)
				continue
			}
		}
		if f.Kind() == reflect.Bool {
			f.SetBool(true)
		} else {
			f.SetInt(int64(100 + i))
		}
	}
}

func TestRoundTripEveryColumn(t *testing.T) {
	var e mariadb.Entry
	var a mariadb.AuditEntry
	fill(reflect.ValueOf(&e).Elem())
	fill(reflect.ValueOf(&a).Elem())
	opts := Options{KeepRaw: true}
	er, _ := NewErrorRow(e, "f", 1, opts)
	gr, _ := NewGeneralRow(e, "f", 1, opts)
	sr, _ := NewSlowRow(e, "f", 1, opts)
	ar, _ := NewAuditRow(a, "f", 1)
	for _, row := range []any{er, gr, sr, ar} {
		v := reflect.ValueOf(row)
		for i := range v.NumField() {
			if v.Field(i).IsZero() {
				t.Errorf("%T.%s is not set", row, v.Type().Field(i).Name)
			}
		}
	}
	roundTrip(t, er, ErrorWriterOptions())
	roundTrip(t, gr, GeneralWriterOptions())
	roundTrip(t, sr, SlowWriterOptions())
	roundTrip(t, ar, AuditWriterOptions())
	// Missing values must survive as nulls.
	roundTrip(t, SlowRow{}, SlowWriterOptions())
	roundTrip(t, AuditRow{}, AuditWriterOptions())
}

func TestLongTextBounds(t *testing.T) {
	big := strings.Repeat("SELECT 1; -- padding ", 10000)
	checkLongText(t, ErrorRow{Message: big, Raw: big}, ErrorWriterOptions(), len(big))
	checkLongText(t, GeneralRow{Message: big, Raw: big, Source: &Source{Attributes: big}}, GeneralWriterOptions(), len(big))
	checkLongText(t, SlowRow{Message: big, Raw: big, Extra: big}, SlowWriterOptions(), len(big))
	checkLongText(t, AuditRow{Object: big, Query: big, Raw: big, ExtraFields: big, ConnectionAttributes: big}, AuditWriterOptions(), len(big))
}

func checkLongText[T any](t *testing.T, row T, opts []goparquet.WriterOption, limit int) {
	t.Helper()
	size := roundTrip(t, row, opts)
	t.Logf("%T: %d bytes", row, size)
	if size >= limit {
		t.Errorf("%T: output contains uncompressed long text", row)
	}
}
