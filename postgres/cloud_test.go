package postgres

import (
	"errors"
	"io"
	"strings"
	"testing"
)

const (
	cnpgRecord = `{"level":"info","ts":1.5,"logger":"postgres","msg":"record","record":{"log_time":"2026-07-18 03:10:56.123 UTC","user_name":"alice","database_name":"shop","process_id":"42","connection_from":"10.0.0.1:5000","session_id":"6b.2a","session_line_num":"3","error_severity":"ERROR","sql_state_code":"42P01","message":"relation \"t\" does not exist","query":"SELECT 1","query_pos":"8","application_name":"psql","backend_type":"client backend","query_id":"-7"},"logging_pod":"c-1"}`
	cnpgAudit  = `{"logger":"pgaudit","msg":"record","record":{"log_time":"2026-07-18 03:10:57.123 UTC","process_id":"42","error_severity":"LOG","audit":{"audit_type":"SESSION","statement_id":"1","substatement_id":"1","class":"READ","command":"SELECT","statement":"SELECT 1, \"a\"","parameter":"<none>","rows":"2"}}}`
	cnpgOther  = `{"level":"info","logger":"instance-manager","msg":"ready"}`
	gcpEntry   = `{"insertId":"x","textPayload":"2026-07-18 03:10:58.123 UTC [43]: [1-1] db=shop,user=bob LOG:  statement: SELECT 1,\n\t2,\n3","timestamp":"2026-07-18T03:10:58.123Z"}`
	azureEntry = `{"time":"x","properties":{"errorLevel":"ERROR","sqlerrcode":"22012","message":"2026-07-18 03:10:59.456 UTC-6b297c67.2c-bob-shop-44-7-ERROR:  division by zero"}}`
)

// cloudScanners has a constructor for each service.
var cloudScanners = map[string]func(io.Reader) *CloudScanner{
	"cloudwatch":    NewCloudWatchScanner,
	"cloud-logging": NewCloudLoggingScanner,
	"azure-monitor": NewAzureMonitorScanner,
	"cloudnativepg": NewCloudNativePGScanner,
}

func TestCloudNativePGScanner(t *testing.T) {
	for name, log := range map[string]string{
		"lines": strings.Join([]string{cnpgRecord, cnpgAudit, cnpgOther}, "\n") + "\n",
		"array": "[\n  " + strings.Join([]string{cnpgRecord, cnpgAudit, cnpgOther}, ",\n  ") + "\n]\n",
	} {
		t.Run(name, func(t *testing.T) {
			s := NewCloudNativePGScanner(strings.NewReader(log))
			var lines []int64
			var got []Entry
			for s.Scan() {
				got, lines = append(got, s.Entry()), append(lines, s.Line())
			}
			if s.Err() != nil || len(got) != 2 || s.Skipped() != 1 || s.Mismatched() != 0 || lines[1]-lines[0] != 1 {
				t.Fatalf("got %d entries at %v, skipped %d, err %v", len(got), lines, s.Skipped(), s.Err())
			}
			e := got[0]
			if e.User != "alice" || e.Dbname != "shop" || e.Pid != 42 || e.RemoteHost != "10.0.0.1" || e.RemotePort != 5000 || e.LineNum != 3 ||
				e.StateCode != "42P01" || e.Message != `relation "t" does not exist` || e.CursorPosition != 8 || e.QueryID != -7 {
				t.Errorf("%+v", e)
			}
			if want := `AUDIT: SESSION,1,1,READ,SELECT,,,"SELECT 1, ""a""",<none>,2`; got[1].Message != want {
				t.Errorf("got %q, want %q", got[1].Message, want)
			}
		})
	}
}

func TestCloudScannerInvalid(t *testing.T) {
	bad := []string{
		"not json",
		`{"textPayload":}`,
		"{\"textPayload\":\"caf\xe9\"}",
		`{"textPayload":"2026-07-18 03:10:58.123 PDT [43] LOG:  x"}`,
		"{\"a\":\"b\nc\"}",
	}
	for _, b := range bad {
		if _, err := collect(NewCloudLoggingScanner(strings.NewReader(b))); err == nil {
			t.Errorf("accepted %q", b)
		}
	}
	s := NewCloudLoggingScanner(strings.NewReader(strings.Join(bad, "\n") + "\n" + gcpEntry + "\n" + `{"cut":"of`))
	s.SkipInvalid = true
	entries, err := collect(s)
	if err != nil || len(entries) != 1 || s.Skipped() < int64(len(bad))+1 {
		t.Errorf("entries=%d skipped=%d err=%v", len(entries), s.Skipped(), err)
	}

	boom := errors.New("boom")
	s = NewCloudLoggingScanner(io.MultiReader(strings.NewReader(gcpEntry+"\n{"), errReader{boom}))
	s.SkipInvalid = true
	if entries, err := collect(s); len(entries) != 1 || !errors.Is(err, boom) {
		t.Errorf("entries=%d err=%v", len(entries), err)
	}
}

func TestCloudScannerPrefix(t *testing.T) {
	const log = `{"textPayload":"2026-07-18 03:10:58.123 UTC [43] <bob> LOG:  hi"}`
	s := NewCloudLoggingScanner(strings.NewReader(log))
	if entries, err := collect(s); err != nil || len(entries) != 0 || s.Mismatched() != 1 {
		t.Errorf("entries=%+v mismatched=%d err=%v", entries, s.Mismatched(), err)
	}
	s, err := NewCloudLoggingScannerWithPrefix(strings.NewReader(log), "%m [%p] <%u> ")
	if err != nil {
		t.Fatal(err)
	}
	if entries, err := collect(s); err != nil || len(entries) != 1 || entries[0].User != "bob" {
		t.Errorf("entries=%+v err=%v", entries, err)
	}
	if _, err := NewCloudLoggingScannerWithPrefix(strings.NewReader(log), "%Z"); err == nil {
		t.Error("accepted an invalid prefix")
	}
}

func TestCloudScannerInterleavedCurl(t *testing.T) {
	log := strings.Join([]string{
		`{"textPayload":"* 2026-07-18 03:10:56 UTC:10.0.0.1(54321):alice@mydb:[1334]:LOG:  statement: SELECT 1\n* 2026-07-18 03:10:56 UTC:10.0.0.1(54321):alice@mydb:[1334]:LOG:  not a second entry"}`,
		`{"textPayload":"* 2026-07-18 03:10:56 UTC [1334] <bob> ERROR:  mismatched"}`,
	}, "\n") + "\n"
	s := NewCloudLoggingScanner(strings.NewReader(log))
	entries, err := collect(s)
	if err != nil || len(entries) != 1 || s.Skipped() != 1 || s.Mismatched() != 1 {
		t.Fatalf("entries=%+v skipped=%d mismatched=%d err=%v", entries, s.Skipped(), s.Mismatched(), err)
	}
	want := "statement: SELECT 1\n* 2026-07-18 03:10:56 UTC:10.0.0.1(54321):alice@mydb:[1334]:LOG:  not a second entry"
	if entries[0].User != "alice" || entries[0].Message != want {
		t.Errorf("got %+v", entries[0])
	}
}

func TestCloudArrayFraming(t *testing.T) {
	for _, in := range []string{"[" + cnpgRecord, "[" + cnpgRecord + ",]", "[" + cnpgRecord + cnpgRecord + "]", "[," + cnpgRecord + "]", "[]]", "[[" + cnpgRecord + "]]"} {
		s := NewCloudNativePGScanner(strings.NewReader(in))
		if _, err := collect(s); err == nil {
			t.Errorf("accepted invalid array %q", in)
		}
		s.Reset(strings.NewReader(in))
		s.SkipInvalid = true
		if _, err := collect(s); err != nil || s.Skipped() == 0 {
			t.Errorf("skipped %d err %v", s.Skipped(), err)
		}
	}
}

func TestCloudRejectsMalformedPayload(t *testing.T) {
	const head = `{"record":{"log_time":"2026-07-18 03:10:56 UTC","error_severity":"LOG",`
	for _, field := range []string{`"audit":42`, `"audit":{}`, `"message":null`, `"message":"hi","detail":true`, `"message":"hi","audit":{}`, `"message":{"sql":"lost"}`, `"log_time":"yesterday"`} {
		input := head + field + "}}\n" + cnpgRecord
		s := NewCloudNativePGScanner(strings.NewReader(input))
		if _, err := collect(s); err == nil {
			t.Errorf("accepted %s", field)
		}
		s.Reset(strings.NewReader(input))
		s.SkipInvalid = true
		if got, err := collect(s); err != nil || len(got) != 1 || s.Skipped() != 1 || s.Line() != 2 {
			t.Errorf("%s: %+v %v", field, got, err)
		}
	}
}

// CloudNativePG omits empty fields, so an empty message is absent.
func TestCloudEmptyMessage(t *testing.T) {
	const log = `{"record":{"log_time":"2026-07-18 03:10:56 UTC","process_id":"42","error_severity":"LOG","query":"DO $$ $$"}}`
	got, err := collect(NewCloudNativePGScanner(strings.NewReader(log)))
	if err != nil || len(got) != 1 || got[0].Message != "" || got[0].Pid != 42 || got[0].Statement != "DO $$ $$" {
		t.Errorf("%+v %v", got, err)
	}
	const bare = `{"record":{"log_time":"2026-07-18 03:10:56 UTC"}}`
	if _, err := collect(NewCloudNativePGScanner(strings.NewReader(bare))); err == nil {
		t.Error("accepted a record with only a time")
	}
}

func TestCloudRecoveryAfterCutObject(t *testing.T) {
	for _, input := range []string{
		`{"record":{"message":"cut"` + "\n" + cnpgRecord + "\n" + cnpgAudit,
		`[{"broken":"cut` + "\n" + cnpgRecord + ",\n" + cnpgAudit + "]",
		"{\"broken\":1\n" + cnpgRecord + "\n" + cnpgAudit,
		"{\"broken\":\"cut\\\n" + cnpgRecord + "\n" + cnpgAudit,
		"[{\"broken\":1,\n" + cnpgRecord + ",\n" + cnpgAudit + "]",
		`{"tags":["a","b"` + "\n" + cnpgRecord + "\n" + cnpgAudit,
		`{"items":[{"k":"v"` + "\n" + cnpgRecord + "\n" + cnpgAudit,
		`{"tags":[1}` + "\n" + cnpgRecord + "\n" + cnpgAudit,
	} {
		s := NewCloudNativePGScanner(strings.NewReader(input))
		if s.Scan() || s.Err() == nil {
			t.Fatal("accepted broken JSON")
		}
		s.Reset(strings.NewReader(input))
		s.SkipInvalid = true
		for _, line := range []int64{2, 3} {
			if !s.Scan() || s.Line() != line {
				t.Errorf("want line %d, got %d skipped=%d err=%v", line, s.Line(), s.Skipped(), s.Err())
				break
			}
		}
		if s.Scan() || s.Skipped() != 1 || s.Err() != nil {
			t.Errorf("skipped=%d err=%v", s.Skipped(), s.Err())
		}
	}
	// A nested object can legitimately start on the next line after a colon.
	pretty := strings.Replace(cnpgRecord, `"record":{`, "\"record\":\n  {", 1)
	s := NewCloudNativePGScanner(strings.NewReader(pretty))
	if !s.Scan() || s.Entry().Pid != 42 || s.Scan() || s.Err() != nil {
		t.Fatal(s.Err())
	}
}

func TestCloudTextPayloadPreservesTrailingBlankLines(t *testing.T) {
	const log = `{"textPayload":"2026-07-18 03:10:56 UTC [1] LOG:  statement: SELECT '\n\t\n\t'\n"}` + "\n" +
		`{"textPayload":"2026-07-18 03:10:57 UTC [1] LOG:  trailing cr\r\r\n"}` + "\n"
	got, err := collect(NewCloudLoggingScanner(strings.NewReader(log)))
	if err != nil || len(got) != 2 {
		t.Fatalf("got %+v err=%v", got, err)
	}
	if got[0].Message != "statement: SELECT '\n\n'" || got[1].Message != "trailing cr\r" {
		t.Errorf("unexpected messages: %q, %q", got[0].Message, got[1].Message)
	}
}

func TestCloudAzurePropertiesExtraFields(t *testing.T) {
	const log = `{"time":"x","properties":{"errorLevel":"ERROR","sqlerrcode":"22012","message":"2026-07-18 03:10:59.456 UTC-6b297c67.2c-bob-shop-44-7-ERROR:  division by zero","detail":"divisor was 0","hint":"avoid dividing by zero","query":"SELECT 1/0"}}` + "\n"
	got, err := collect(NewAzureMonitorScanner(strings.NewReader(log)))
	if err != nil || len(got) != 1 {
		t.Fatalf("got %+v err=%v", got, err)
	}
	e := got[0]
	if e.StateCode != "22012" || e.Detail != "divisor was 0" || e.Hint != "avoid dividing by zero" || e.Statement != "SELECT 1/0" {
		t.Errorf("unexpected entry: %+v", e)
	}
}
