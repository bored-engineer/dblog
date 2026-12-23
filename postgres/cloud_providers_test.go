package postgres

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"unicode/utf8"
)

const rdsHead = "2026-07-18 03:10:56 UTC:10.0.0.1(54321):alice@shop:[1334]:"

// rdsEvents are an error with its auxiliary lines, a background message and a
// line from another program.
var rdsEvents = []string{
	rdsHead + "ERROR:  division by zero at character 8",
	rdsHead + "STATEMENT:  SELECT 1/0,\n\t2\n\n\tFROM t",
	"2026-07-18 03:10:57 UTC::@:[99]:LOG:  checkpoint starting: time",
	"----------------------- END OF LOG ----------------------",
}

func quote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// envelope formats messages as the JSON events of a CloudWatch response.
func envelope(before, format, after, sep string, messages []string) string {
	events := make([]string, len(messages))
	for i, m := range messages {
		events[i] = fmt.Sprintf(format, quote(m))
	}
	return before + strings.Join(events, ","+sep) + after
}

func scanLines(t *testing.T, s Scanner) ([]Entry, []int64) {
	t.Helper()
	var entries []Entry
	var lines []int64
	for s.Scan() {
		entries, lines = append(entries, s.Entry()), append(lines, s.Line())
	}
	if s.Err() != nil {
		t.Fatal(s.Err())
	}
	return entries, lines
}

func TestCloudWatchScanner(t *testing.T) {
	var export strings.Builder
	for _, m := range rdsEvents {
		export.WriteString("2026-07-18T03:10:56.000Z " + m + "\n")
	}
	const head = `{"messageType":"DATA_MESSAGE","owner":"1","logGroup":"/aws/rds/instance/db/postgresql","logStream":"db.0","subscriptionFilters":["f"],"logEvents":[`
	const event = `{"id":"3","timestamp":1784344256000,"message":%s}`
	const control = `{"messageType":"CONTROL_MESSAGE","owner":"CloudwatchLogs","logGroup":"","logStream":"","subscriptionFilters":[],"logEvents":[{"id":"","timestamp":1,"message":"CWL CONTROL MESSAGE: Checking health of destination Firehose."}]}`
	for name, c := range map[string]struct {
		log   string
		lines []int64
	}{
		"export": {export.String(), []int64{1, 6}},
		"crlf":   {strings.ReplaceAll(export.String(), "\n", "\r\n"), []int64{1, 6}},
		"get-log-events": {envelope("{\n  \"events\": [\n", `{"timestamp":1784344256000,"message":%s,"ingestionTime":1}`,
			"\n  ],\n  \"nextForwardToken\": \"f/1\",\n  \"nextBackwardToken\": \"b/1\"\n}\n", "\n", rdsEvents), []int64{3, 5}},
		"filter-log-events": {envelope(`{"searchedLogStreams":[],"events":[`, `{"logStreamName":"db.0","timestamp":1,"message":%s,"eventId":"1"}`,
			`]}`, "", rdsEvents), []int64{1, 1}},
		// Firehose adds no newline between messages, and a batch can end
		// anywhere in an entry.
		"subscription": {control + envelope(head, event, "]}", "", rdsEvents[:1]) + envelope(head, event, "]}", "", rdsEvents[1:]), []int64{1, 1}},
		"slurped":      {"[" + envelope(head, event, "]}", "", rdsEvents[:1]) + ",\n" + envelope(head, event, "]}", "", rdsEvents[1:]) + "]", []int64{1, 2}},
	} {
		t.Run(name, func(t *testing.T) {
			s := NewCloudWatchScanner(iotest.OneByteReader(strings.NewReader(c.log)))
			for range 2 {
				got, lines := scanLines(t, s)
				if len(got) != 2 || s.Skipped() != 1 || s.Mismatched() != 0 || !slices.Equal(lines, c.lines) {
					t.Fatalf("got %+v at %v, skipped %d", got, lines, s.Skipped())
				}
				if e := got[0]; e.User != "alice" || e.Pid != 1334 || e.Message != "division by zero" || e.CursorPosition != 8 || e.Statement != "SELECT 1/0,\n2\n\nFROM t" {
					t.Errorf("%+v", e)
				}
				if e := got[1]; e.Pid != 99 || e.Message != "checkpoint starting: time" || e.Statement != "" {
					t.Errorf("%+v", e)
				}
				s.Reset(strings.NewReader(c.log))
			}
		})
	}
}

// Two servers can have processes with the same ID.
func TestCloudWatchInterleavedStreams(t *testing.T) {
	var events []string
	for _, line := range []string{"ERROR:  %s", "STATEMENT:  SELECT '%s'"} {
		for _, stream := range []string{"a", "b"} {
			events = append(events, fmt.Sprintf(`{"logStreamName":%q,"message":%s}`, stream, quote(rdsHead+fmt.Sprintf(line, stream))))
		}
	}
	got, _ := scanLines(t, NewCloudWatchScanner(strings.NewReader(`{"events":[`+strings.Join(events, ",")+`]}`)))
	if len(got) != 2 || got[0].Message != "a" || got[0].Statement != "SELECT 'a'" || got[1].Message != "b" || got[1].Statement != "SELECT 'b'" {
		t.Errorf("%+v", got)
	}
}

func TestCloudWatchLineEvents(t *testing.T) {
	log := envelope(`{"events":[`, `{"message":%s}`, `]}`, "", []string{rdsHead + "LOG:  statement: SELECT 1,", "\t2", "other", "\tother"})
	s := NewCloudWatchScanner(strings.NewReader(log))
	got, _ := scanLines(t, s)
	if len(got) != 1 || got[0].Message != "statement: SELECT 1,\n2" || s.Skipped() != 2 {
		t.Errorf("%+v skipped=%d", got, s.Skipped())
	}
}

// The output of filter-log-events can exceed any buffer, but its events cannot.
func TestCloudListLargerThanRecord(t *testing.T) {
	defer func(n int) { maxRecord = n }(maxRecord)
	maxRecord = 1024
	messages := slices.Repeat([]string{rdsHead + "LOG:  x"}, 200)
	s := NewCloudWatchScanner(strings.NewReader(envelope(`{"events":[`, `{"message":%s}`, `]}`, "", messages)))
	if got, _ := scanLines(t, s); len(got) != 200 {
		t.Errorf("got %d", len(got))
	}
	for _, log := range []string{
		`{"events":[{"message":` + quote(rdsHead+"LOG:  "+strings.Repeat("x", 2000)) + `}]}`,
		"2026-07-18T03:10:56.000Z " + rdsHead + "LOG:  " + strings.Repeat("x", 2000),
		"2026-07-18T03:10:56.000Z " + rdsHead + "LOG:  " + strings.Repeat("x\n", 1000),
		envelope(`{"events":[`, `{"message":%s}`, `]}`, "", append([]string{messages[0]}, slices.Repeat([]string{"\t" + strings.Repeat("x", 500)}, 3)...)),
	} {
		s := NewCloudWatchScanner(strings.NewReader(log))
		if _, err := collect(s); err == nil {
			t.Errorf("accepted %.60q", log)
		}
		s.Reset(strings.NewReader(log))
		s.SkipInvalid = true
		if got, err := collect(s); err != nil || len(got) != 0 || s.Skipped() == 0 {
			t.Errorf("%.60q: got %d skipped %d err %v", log, len(got), s.Skipped(), err)
		}
	}
}

func TestCloudListFraming(t *testing.T) {
	event := `{"message":` + quote(rdsHead+"LOG:  x") + `}`
	good := `{"logEvents":[` + event + `]}`
	for _, log := range []string{
		`{"events":[` + event,
		`{"events":[` + event + `]`,
		`{"events":[` + event + `],"x"}`,
		`{"events":[` + event + event + `]}`,
		`{"events":[` + event + `,]}`,
		`{"events":[` + event + `]}]`,
		`{"events":[{"events":[` + event + `]}]}`,
		`{1,"events":[` + event + `]}`,
		`{"events":[1]}`,
	} {
		s := NewCloudWatchScanner(strings.NewReader(log))
		if _, err := collect(s); err == nil {
			t.Errorf("accepted %q", log)
		}
		// The next line starts a new envelope whatever preceded it.
		s.Reset(strings.NewReader(log + "\n" + good + "\n" + good))
		s.SkipInvalid = true
		got, err := collect(s)
		if err != nil || len(got) < 2 || s.Skipped() == 0 {
			t.Errorf("%q: got %d, skipped %d, err %v", log, len(got), s.Skipped(), err)
		}
	}
	// Only a key of the outer object names a list.
	for _, log := range []string{`{"a":{"events":[1]}}`, `{"a":"events","b":[1]}`, `{"a\"events":[1]}`, `{"events":[]}`, `{"events" : [ ] , "a":[1]}`} {
		s := NewCloudWatchScanner(strings.NewReader(log + good))
		if got, err := collect(s); err != nil || len(got) != 1 {
			t.Errorf("%q: got %d err %v", log, len(got), err)
		}
	}
}

func TestCloudWatchExportInvalid(t *testing.T) {
	const at = "2026-07-18T03:10:56.000Z "
	log := "\n" + at + rdsHead + "LOG:  a\n" + at + "2026-07-18 03:10:56 PDT::@:[1]:LOG:  b\n" + at + rdsHead + "STATEMENT:  c\n" + at + "\n"
	s := NewCloudWatchScanner(strings.NewReader(log))
	if got, err := collect(s); err == nil || !strings.Contains(err.Error(), "line 3") || len(got) != 1 {
		t.Errorf("%+v %v", got, err)
	}
	s.Reset(strings.NewReader(log))
	s.SkipInvalid = true
	// The statement belongs to the skipped event, not the one before.
	if got, err := collect(s); err != nil || len(got) != 2 || got[0].Statement != "" || s.Skipped() != 2 {
		t.Errorf("%+v skipped=%d %v", got, s.Skipped(), err)
	}
	s.Reset(strings.NewReader("Permission Check Successful"))
	if got, err := collect(s); err != nil || len(got) != 0 || s.Skipped() != 1 {
		t.Errorf("%+v skipped=%d %v", got, s.Skipped(), err)
	}
	boom := errors.New("boom")
	for _, before := range []string{"", at + rdsHead + "LOG:  a\n"} {
		s.Reset(io.MultiReader(strings.NewReader(before), errReader{boom}))
		if _, err := collect(s); !errors.Is(err, boom) {
			t.Errorf("%q: %v", before, err)
		}
	}
}

func gcpText(line int, rest string) string {
	return fmt.Sprintf(`{"logName":"projects/p/logs/cloudsql.googleapis.com%%2Fpostgres.log","resource":{"type":"cloudsql_database"},"textPayload":%s}`,
		quote(fmt.Sprintf("2026-07-18 03:10:58.123 UTC [43]: [%d-1] db=shop,user=bob %s", line, rest)))
}

func TestCloudLoggingScanner(t *testing.T) {
	records := []string{gcpText(1, "ERROR:  boom"), gcpText(2, "DETAIL:  why"), gcpText(3, "STATEMENT:  SELECT 1,\n\t2"), gcpText(4, "LOG:  next")}
	for name, log := range map[string]string{
		"sink":   strings.Join(records, "\n") + "\n",
		"gcloud": "[\n" + strings.Join(records, ",\n") + "\n]\n",
		"api":    `{"entries":[` + strings.Join(records, ",") + `],"nextPageToken":"x"}`,
	} {
		got, _ := scanLines(t, NewCloudLoggingScanner(strings.NewReader(log)))
		if len(got) != 2 || got[0].Message != "boom" || got[0].Detail != "why" || got[0].Statement != "SELECT 1,\n2" || got[1].Message != "next" {
			t.Errorf("%s: %+v", name, got)
		}
	}
	// gcloud returns the newest entries first by default. Lines that cannot be
	// matched to their entry stay separate.
	slices.Reverse(records)
	got, _ := scanLines(t, NewCloudLoggingScanner(strings.NewReader(strings.Join(records, "\n"))))
	if len(got) != 4 || got[3].Detail != "" || got[3].Statement != "" {
		t.Errorf("%+v", got)
	}
	// A statement of a later error of the same process.
	got, _ = scanLines(t, NewCloudLoggingScanner(strings.NewReader(gcpText(1, "ERROR:  a")+gcpText(5, "STATEMENT:  b"))))
	if len(got) != 2 || got[0].Statement != "" {
		t.Errorf("%+v", got)
	}
}

func TestCloudLoggingSplit(t *testing.T) {
	text := "2026-07-18 03:10:58.123 UTC [43]: [1-1] db=shop,user=bob LOG:  statement: SELECT 'long'"
	part := func(i, total int, s string) string {
		return fmt.Sprintf(`{"textPayload":%s,"split":{"uid":"u","index":%d,"totalSplits":%d}}`+"\n", quote(s), i, total)
	}
	s := NewCloudLoggingScanner(strings.NewReader(part(2, 3, text[60:]) + part(0, 3, text[:20]) + part(1, 3, text[20:60])))
	got, lines := scanLines(t, s)
	if len(got) != 1 || got[0].Message != "statement: SELECT 'long'" || lines[0] != 1 || s.Skipped() != 0 {
		t.Errorf("%+v at %v skipped=%d", got, lines, s.Skipped())
	}
	s.Reset(strings.NewReader(part(0, 3, text[:20]) + part(1, 3, text[20:60]) + part(1, 2, "x")))
	if got, _ := scanLines(t, s); len(got) != 0 || s.Skipped() != 3 {
		t.Errorf("%+v skipped=%d", got, s.Skipped())
	}
	s.Reset(strings.NewReader(part(3, 3, "x")))
	if _, err := collect(s); err == nil {
		t.Error("accepted an invalid index")
	}
}

func TestCloudLoggingAudit(t *testing.T) {
	audit := func(fields string) string {
		return `{"logName":"projects/p/logs/cloudaudit.googleapis.com%2Fdata_access","timestamp":"2026-07-18T03:10:58.123456789Z","protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog","methodName":"cloudsql.instances.query","request":{"@type":"type.googleapis.com/google.cloud.sql.audit.v1.PgAuditEntry","auditClass":"READ","auditType":"SESSION","command":"SELECT","database":"finance","databaseSessionId":2209692,"statementId":2,"substatementId":1,"user":"alice",` + fields + `}}}` + "\n"
	}
	const other = `{"timestamp":"2026-07-18T03:10:58Z","protoPayload":{"request":{"@type":"type.googleapis.com/google.cloud.sql.v1.SqlInstancesGetRequest"}}}`
	log := audit(`"chunkCount":"1","chunkIndex":"1","parameter":"[not logged]","statement":"SELECT * FROM revenue"`) +
		audit(`"chunkCount":"2","chunkIndex":"2","parameter":"","statement":"a, \"b\""`) + other + "\n" +
		audit(`"chunkCount":"2","chunkIndex":"1","parameter":"[none]","statement":"SELECT "`)
	s := NewCloudLoggingScanner(strings.NewReader(log))
	got, lines := scanLines(t, s)
	if len(got) != 2 || s.Skipped() != 1 || !slices.Equal(lines, []int64{1, 2}) {
		t.Fatalf("%+v at %v skipped=%d", got, lines, s.Skipped())
	}
	e := got[0]
	if e.User != "alice" || e.Dbname != "finance" || e.SessionID != "2209692" || e.ErrorSeverity != "LOG" || e.Timestamp.Nanosecond() != 123456789 ||
		e.Message != "AUDIT: SESSION,2,1,READ,SELECT,,,SELECT * FROM revenue,<not logged>" {
		t.Errorf("%+v", e)
	}
	if want := `AUDIT: SESSION,2,1,READ,SELECT,,,"SELECT a, ""b""",<none>`; got[1].Message != want {
		t.Errorf("got %q, want %q", got[1].Message, want)
	}
	for _, bad := range []string{
		audit(`"command":""`), audit(`"statement":{}`), audit(`"chunkCount":"x"`), audit(`"chunkCount":2,"chunkIndex":"x"`), audit(`"chunkCount":2,"chunkIndex":0`),
		strings.Replace(audit(`"statement":""`), "2026-07-18T", "", 1),
	} {
		if _, err := collect(NewCloudLoggingScanner(strings.NewReader(bad))); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestAzureMonitorScanner(t *testing.T) {
	const head = "2026-07-18 03:10:59 UTC-6b297c67.2c-"
	blob := `{"time":"x","resourceId":"/S","category":"PostgreSQLLogs","operationName":"LogEvent","properties":{"errorLevel":"ERROR","sqlerrcode":"22012","processId":44,"backend_type":"client backend","message":"` + head + `ERROR:  division by zero"}}`
	statement := `{"time":"x","resourceId":"/S","category":"PostgreSQLLogs","properties":{"errorLevel":"LOG","processId":44,"message":"` + head + `STATEMENT:  SELECT 1/0"}}`
	table := `{"TimeGenerated":"x","ErrorLevel":"ERROR","SqlErrorCode":"22012","ProcessId":44,"BackendType":"client backend","Statement":"SELECT 1/0","Message":"` + head + `ERROR:  division by zero","_ResourceId":"/s"}`
	legacy := `{"TimeGenerated":"x","errorLevel_s":"ERROR","sqlerrcode_s":"22012","processId_d":"44","backend_type_s":"client backend","statement_s":"SELECT 1/0","Message":"` + head + `ERROR:  division by zero","ResourceId":"/S"}`
	for name, log := range map[string]string{
		"storage":          blob + "\n" + statement + "\n",
		"event hubs":       `{"records":[` + blob + "," + statement + `]}`,
		"PGSQLServerLogs":  "[" + table + "]",
		"AzureDiagnostics": "[" + legacy + "]",
	} {
		s := NewAzureMonitorScanner(strings.NewReader(log + `{"category":"PostgreSQLFlexSessions","properties":{"pid":1}}`))
		if name[0] == 'P' || name[0] == 'A' {
			s.Reset(strings.NewReader(log))
		}
		got, _ := scanLines(t, s)
		if len(got) != 1 {
			t.Errorf("%s: %+v", name, got)
			continue
		}
		if e := got[0]; e.Message != "division by zero" || e.StateCode != "22012" || e.Pid != 44 || e.BackendType != "client backend" ||
			e.Statement != "SELECT 1/0" || e.SessionID != "6b297c67.2c" {
			t.Errorf("%s: %+v", name, e)
		}
	}
}

func TestCloudPendingLimits(t *testing.T) {
	var log strings.Builder
	for i := range maxStreams + 10 {
		fmt.Fprintf(&log, `{"logStreamName":"%d","message":%s}`, i, quote(rdsHead+"LOG:  x"))
	}
	s := NewCloudWatchScanner(strings.NewReader(log.String()))
	n := 0
	for s.Scan() {
		n++
		if len(s.pending) > maxStreams {
			t.Fatal("too many pending entries")
		}
	}
	if n != maxStreams+10 || s.Err() != nil {
		t.Errorf("got %d err %v", n, s.Err())
	}
	log.Reset()
	for i := range 1005 {
		fmt.Fprintf(&log, `{"textPayload":"x","split":{"uid":"%d","totalSplits":2}}`, i)
	}
	s = NewCloudLoggingScanner(strings.NewReader(log.String()))
	if got, _ := scanLines(t, s); len(got) != 0 || s.Skipped() != 1005 {
		t.Errorf("got %d skipped %d", len(got), s.Skipped())
	}
}

// Captured logs must yield the same entries inside an envelope.
func TestCloudMatchesTextScanner(t *testing.T) {
	paths, err := filepath.Glob("testdata/versions/*/postgresql.log")
	if err != nil {
		t.Fatal(err)
	}
	more, _ := filepath.Glob("testdata/pg18/*/*.log")
	more = append(more, "testdata/rds-iam/postgresql.log")
	tested := 0
	for _, path := range append(paths, more...) {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		want, err := collect(NewTextScanner(bytes.NewReader(data)))
		if err != nil || len(want) == 0 || !utf8.Valid(data) {
			continue
		}
		tested++
		// Every line that does not continue the last one is an event.
		var events []string
		for line := range strings.Lines(string(data)) {
			line = strings.TrimSuffix(line, "\n")
			if strings.HasPrefix(line, "\t") && len(events) > 0 {
				events[len(events)-1] += "\n" + line
			} else {
				events = append(events, line)
			}
		}
		export := "2026-07-18T03:10:56.000Z " + strings.Join(events, "\n2026-07-18T03:10:56.000Z ") + "\n"
		for name, s := range map[string]Scanner{
			"export": NewCloudWatchScanner(strings.NewReader(export)),
			"events": NewCloudWatchScanner(strings.NewReader(envelope(`{"events":[`, `{"message":%s}`, `]}`, "", events))),
			"gcp":    NewCloudLoggingScanner(strings.NewReader(envelope(`[`, `{"textPayload":%s}`, `]`, "\n", events))),
			"azure":  NewAzureMonitorScanner(strings.NewReader(envelope(`{"records":[`, `{"properties":{"message":%s}}`, `]}`, "", events))),
		} {
			got, err := collect(s)
			for i := range got {
				if got[i].Source == nil {
					t.Fatalf("%s in %s: entry %d has no source", path, name, i)
				}
				got[i].Source = nil
			}
			if err != nil || !slices.Equal(got, want) {
				t.Errorf("%s in %s: got %d entries, want %d, err %v", path, name, len(got), len(want), err)
				for i := range min(len(got), len(want)) {
					if got[i] != want[i] {
						t.Errorf("entry %d:\n got %+v\nwant %+v", i, got[i], want[i])
						break
					}
				}
			}
		}
	}
	if tested == 0 {
		t.Fatal("no captured logs")
	}
	t.Logf("compared %d logs", tested)
}

func TestCloudSource(t *testing.T) {
	event := func(id, stream, message string) string {
		return fmt.Sprintf(`{"eventId":%q,"logStreamName":%q,"timestamp":1784344256000,"message":%s}`, id, stream, quote(message))
	}
	log := `{"events":[` + strings.Join([]string{
		event("1", "a", rdsEvents[0]), event("2", "b", rdsEvents[2]), event("3", "a", rdsEvents[1]),
	}, ",") + `]}`
	got, err := collect(NewCloudWatchScanner(strings.NewReader(log)))
	if err != nil || len(got) != 2 {
		t.Fatal(got, err)
	}
	for _, e := range got {
		// The STATEMENT line does not replace the source of its entry.
		want := map[string]string{"a": "1", "b": "2"}[e.Source.Server]
		if e.Source.Service != "cloudwatch" || e.Source.EventID != want || e.Source.Timestamp.Unix() != 1784344256 {
			t.Errorf("%+v", e.Source)
		}
	}

	// A code that is not a SQLSTATE has no field, so it stays an attribute.
	log = `{"properties":{"timestamp":"2026-07-18 03:10:56 UTC","processId":1334,"sqlerrcode":"%s","message":` + quote(rdsEvents[0]) + `}}`
	for code, want := range map[string]string{"22012": "", "bad": `{"properties":{"sqlerrcode":"bad"}}`} {
		got, err := collect(NewAzureMonitorScanner(strings.NewReader(fmt.Sprintf(log, code))))
		if err != nil || len(got) != 1 || got[0].Source.Attributes != want {
			t.Errorf("%s: %+v %v", code, got, err)
		}
	}
	got, err = collect(NewCloudNativePGScanner(strings.NewReader(cnpgRecord)))
	if err != nil || len(got) != 1 || got[0].Source.Attributes != `{"level":"info","logger":"postgres","logging_pod":"c-1","msg":"record"}` || got[0].Source.Server != "c-1" || got[0].Source.Timestamp.UnixMilli() != 1500 {
		t.Errorf("%+v %v", got, err)
	}
	got, err = collect(NewTextScanner(strings.NewReader(rdsEvents[0])))
	if err != nil || len(got) != 1 || got[0].Source != nil {
		t.Errorf("%+v %v", got, err)
	}
}
