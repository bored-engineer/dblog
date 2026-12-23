package parquet

import (
	"bytes"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bored-engineer/dblog/sqlserver"
	goparquet "github.com/parquet-go/parquet-go"
)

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

func fill(v reflect.Value) {
	for i := range v.NumField() {
		f := v.Field(i)
		switch f.Interface().(type) {
		case time.Time:
			f.Set(reflect.ValueOf(time.Date(2026, 7, 18, 0, 0, i, 0, time.UTC)))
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
		switch f.Kind() {
		case reflect.Bool:
			f.SetBool(true)
		case reflect.Float64:
			f.SetFloat(12.5)
		default:
			f.SetInt(int64(100 + i))
		}
	}
}

func TestRoundTripStructuredAndUTF8Repair(t *testing.T) {
	ts := time.Date(2026, 7, 18, 14, 23, 5, 120000000, time.UTC)
	errNum, sev, state := int32(18456), int32(14), int32(8)
	er, repaired := NewErrorRow(sqlserver.Entry{
		Timestamp:   ts,
		Stream:      sqlserver.ErrorLog,
		ProcessInfo: "Logon",
		ErrorNumber: &errNum,
		Severity:    &sev,
		State:       &state,
		Message:     "Login failed for user 'caf\xe9'. Reason: Failed to open the explicitly specified database 'shop'. [CLIENT: 10.0.0.5]",
		Raw:         "raw text",
	}, "bad\xffERRORLOG", 12, Options{})
	if !repaired || er.File != "bad\uFFFDERRORLOG" || er.Raw != "" || er.Database != "shop" ||
		er.Logon == nil || er.Logon.User != "caf\uFFFD" || er.Logon.Client != "10.0.0.5" {
		t.Fatalf("er=%+v logon=%+v repaired=%v", er, er.Logon, repaired)
	}
	roundTrip(t, er, ErrorWriterOptions())

	bkRow, _ := NewErrorRow(sqlserver.Entry{
		Timestamp:   ts,
		Stream:      sqlserver.ErrorLog,
		ProcessInfo: "Backup",
		Message:     "Database backed up. Database: shop, creation date(time): 2026/01/15(09:12:33), pages dumped: 482, first LSN: 37:416:37, last LSN: 37:448:1, number of dump devices: 1, device information: (FILE=1, TYPE=DISK: {'/tmp/shop.bak'}). This is an informational message only. No user action is required.",
	}, "ERRORLOG", 17, Options{KeepRaw: false})
	if bkRow.Backup == nil || bkRow.Backup.Database != "shop" || *bkRow.Backup.Pages != 482 || bkRow.Database != "shop" {
		t.Fatalf("backup row: %+v", bkRow)
	}
	roundTrip(t, bkRow, ErrorWriterOptions())

	evRow, _ := NewErrorRow(sqlserver.Entry{
		Timestamp: ts,
		Stream:    sqlserver.ErrorLog,
		Message:   "Recovery completed for database shop (database ID 5) in 1 second(s) (analysis 18 ms, redo 640 ms, undo 342 ms.) This is an informational message only.",
	}, "ERRORLOG", 8, Options{})
	if evRow.Event == nil || evRow.Event.Kind != "recovery_complete" || *evRow.Event.RedoTimeUS != 640000 || evRow.Database != "shop" {
		t.Fatalf("event row: %+v", evRow)
	}
	roundTrip(t, evRow, ErrorWriterOptions())
}

func TestRoundTripEveryColumn(t *testing.T) {
	var e sqlserver.Entry
	var a sqlserver.AuditEntry
	fill(reflect.ValueOf(&e).Elem())
	fill(reflect.ValueOf(&a).Elem())

	opts := Options{KeepRaw: true}
	er, _ := NewErrorRow(e, "f", 1, opts)
	fill(reflect.ValueOf(&er).Elem())
	agr, _ := NewAgentRow(e, "f", 1, opts)
	aur, _ := NewAuditRow(a, "f", 1)

	for _, row := range []any{er, agr, aur} {
		v := reflect.ValueOf(row)
		for i := range v.NumField() {
			if v.Field(i).IsZero() {
				t.Errorf("%T.%s is zero", row, v.Type().Field(i).Name)
			}
		}
	}
	roundTrip(t, er, ErrorWriterOptions())
	roundTrip(t, agr, AgentWriterOptions())
	roundTrip(t, aur, AuditWriterOptions())
	roundTrip(t, ErrorRow{}, ErrorWriterOptions())
	roundTrip(t, AgentRow{}, AgentWriterOptions())
	roundTrip(t, AuditRow{}, AuditWriterOptions())
}

func TestLongTextBounds(t *testing.T) {
	big := strings.Repeat("SELECT 1; -- padding ", 10000)
	checkLongText(t, ErrorRow{
		Message: big,
		Raw:     big,
		Source:  &Source{Service: "cloudwatch", Attributes: big},
		Logon:   &Logon{Event: "failed", Reason: big},
		Backup:  &Backup{Kind: "database_backup", DevicePath: big},
		Event:   &Event{Kind: "io_error", FilePath: big, OSError: big},
	}, ErrorWriterOptions(), len(big))
	checkLongText(t, AgentRow{
		Message: big,
		Raw:     big,
		Source:  &Source{Service: "cloudwatch", Attributes: big},
	}, AgentWriterOptions(), len(big))
	checkLongText(t, AuditRow{
		Statement:                  big,
		AdditionalInformation:      big,
		DataSensitivityInformation: big,
		Raw:                        big,
		Source:                     &Source{Service: "azure-monitor", Attributes: big},
	}, AuditWriterOptions(), len(big))
}

func checkLongText[T any](t *testing.T, row T, opts []goparquet.WriterOption, limit int) {
	t.Helper()
	size := roundTrip(t, row, opts)
	if size >= limit {
		t.Errorf("%T: output size %d >= uncompressed value %d", row, size, limit)
	}
}
