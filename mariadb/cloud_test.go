package mariadb

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"
	"unicode/utf8"
)

const exportTime = "2026-07-18T03:10:56.000Z "

func cloudJoin(before, format, after, sep string, messages []string) string {
	events := make([]string, len(messages))
	for i, m := range messages {
		b, _ := json.Marshal(m)
		events[i] = fmt.Sprintf(format, b)
	}
	return before + strings.Join(events, sep) + after
}

type cloudTestScanner[E any] interface {
	Scan() bool
	Entry() E
	Line() int64
	Skipped() int64
	Err() error
}

func cloudCollect[E any](t *testing.T, s cloudTestScanner[E]) (entries []E, lines []int64) {
	t.Helper()
	for s.Scan() {
		entries, lines = append(entries, s.Entry()), append(lines, s.Line())
	}
	if s.Err() != nil {
		t.Fatal(s.Err())
	}
	return entries, lines
}

func compareEntries[E any](t *testing.T, name string, got, want []E) {
	t.Helper()
	if len(got) != len(want) {
		t.Errorf("%s: got %d entries, want %d", name, len(got), len(want))
	}
	for i := range min(len(got), len(want)) {
		source := reflect.ValueOf(&got[i]).Elem().FieldByName("Source")
		if source.IsNil() {
			t.Fatalf("%s: entry %d has no source", name, i)
		}
		source.SetZero()
		if !reflect.DeepEqual(got[i], want[i]) {
			t.Errorf("%s: entry %d:\n got %+v\nwant %+v", name, i, got[i], want[i])
			return
		}
	}
}

// Captured logs must yield the same entries inside an envelope, whether events
// hold a record or a line.
func TestCloudMatchesScanner(t *testing.T) {
	tested := 0
	for stream, pattern := range map[string]string{ErrorLog: "error.log", GeneralLog: "general.log", SlowLog: "slow.log"} {
		paths, _ := filepath.Glob("testdata/*/" + pattern)
		if stream == ErrorLog {
			paths = append(paths, "testdata/mysql/crash.log")
		}
		for _, path := range paths {
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !utf8.Valid(data) {
				t.Fatal(path)
			}
			tested++
			want, wantLines := cloudCollect[Entry](t, NewScanner(bytes.NewReader(data), stream))
			var records []string
			for _, e := range want {
				records = append(records, e.Raw+"\n") // The newline ends the event.
			}
			lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")

			export := exportTime + strings.Join(lines, "\n"+exportTime) + "\n"
			got, gotLines := cloudCollect[Entry](t, NewCloudWatchScanner(strings.NewReader(export), stream))
			compareEntries(t, path+" export", got, want)
			if !slices.Equal(gotLines, wantLines) {
				t.Errorf("%s: lines %v, want %v", path, gotLines, wantLines)
			}
			for name, events := range map[string][]string{"records": records, "lines": lines, "whole": {string(data)}} {
				compare := func(name string, s *CloudScanner) {
					got, _ := cloudCollect[Entry](t, s)
					if name != "whole" && len(events) == len(records) && events[0] == records[0] {
						// Banners between records reset the database.
						for i := range min(len(got), len(want)) {
							got[i].Database, got[i].Timestamp = want[i].Database, want[i].Timestamp
						}
					}
					compareEntries(t, path+" "+name, got, want)
				}
				compare("events "+name, NewCloudWatchScanner(strings.NewReader(cloudJoin(`{"events":[`, `{"message":%s}`, `]}`, ",", events)), stream))
				compare("sink "+name, NewCloudLoggingScanner(strings.NewReader(cloudJoin("", `{"textPayload":%s}`, "\n", "\n", events)), stream))
			}
		}
	}
	if tested < 9 {
		t.Errorf("compared only %d logs", tested)
	}
}

func TestCloudAuditMatchesScanner(t *testing.T) {
	data, err := os.ReadFile("testdata/mariadb/audit.log")
	if err != nil {
		t.Fatal(err)
	}
	want, wantLines := cloudCollect[AuditEntry](t, NewAuditScanner(bytes.NewReader(data)))
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	got, gotLines := cloudCollect[AuditEntry](t, NewCloudWatchAuditScanner(strings.NewReader(exportTime+strings.Join(lines, "\n"+exportTime)+"\n")))
	compareEntries(t, "export", got, want)
	if !slices.Equal(gotLines, wantLines) {
		t.Errorf("lines %v, want %v", gotLines, wantLines)
	}
	got, gotLines = cloudCollect[AuditEntry](t, NewCloudWatchAuditScanner(strings.NewReader(exportTime+string(data))))
	compareEntries(t, "one event", got, want)
	if !slices.Equal(gotLines, wantLines) {
		t.Errorf("lines %v, want %v", gotLines, wantLines)
	}
	got, _ = cloudCollect[AuditEntry](t, NewCloudWatchAuditScanner(strings.NewReader(cloudJoin(`{"logEvents":[`, `{"message":%s}`, `]}`, ",", lines))))
	compareEntries(t, "events", got, want)
}

// Records that take their time or database from the previous one must not take
// it from another server.
func TestCloudInterleavedServers(t *testing.T) {
	var events []string
	add := func(server, message string) {
		m, _ := json.Marshal(message)
		events = append(events, fmt.Sprintf(`{"logStreamName":%q,"message":%s}`, server, m))
	}
	const user = "# User@Host: app[app] @ localhost []  Id:    10\n# Query_time: 1.5  Lock_time: 0.0 Rows_sent: 1  Rows_examined: 1\n"
	add("a", "# Time: 2026-07-18T03:10:56Z\n"+user+"use a;\nSET timestamp=1784344256;")
	add("b", "# Time: 2026-07-18T04:10:56Z\n"+user+"use b;\nSET timestamp=1784344256;\nSELECT 'b'")
	add("a", "SELECT 'a'")
	add("a", user+"SET timestamp=1784344256;\nSELECT 'a2'")
	add("b", user+"SET timestamp=1784344256;\nSELECT 'b2'")
	log := `{"events":[` + strings.Join(events, ",") + `]}`
	s := NewCloudWatchScanner(iotest.OneByteReader(strings.NewReader(log)), SlowLog)
	for range 2 {
		got, _ := cloudCollect[Entry](t, s)
		byMessage := make(map[string]Entry)
		for _, e := range got {
			byMessage[e.Message] = e
		}
		for message, want := range map[string]struct {
			db   string
			hour int
		}{"SELECT 'a'": {"a", 3}, "SELECT 'a2'": {"a", 3}, "SELECT 'b'": {"b", 4}, "SELECT 'b2'": {"b", 4}} {
			if e := byMessage[message]; e.Database != want.db || e.Timestamp.Hour() != want.hour || *e.QueryTimeUS != 1500000 {
				t.Errorf("%s: %+v", message, e)
			}
		}
		if len(got) != 4 || s.Skipped() != 0 {
			t.Errorf("got %d skipped %d", len(got), s.Skipped())
		}
		s.Reset(strings.NewReader(log))
	}
}

func TestCloudSelectsLog(t *testing.T) {
	const general = `"2026-07-18T03:10:56.000000Z\t   12 Query\tSELECT 1"`
	const failure = `"2026-07-18T03:10:56.000000Z 12 [Note] [MY-1] [Server] ready"`
	sub := func(group, message string) string {
		return `{"messageType":"DATA_MESSAGE","logGroup":"/aws/rds/cluster/db/` + group + `","logStream":"i","logEvents":[{"id":"1","message":` + message + `}]}`
	}
	gcp := func(name, message string) string {
		return `{"logName":"projects/p/logs/cloudsql.googleapis.com%2F` + name + `","textPayload":` + message + `}`
	}
	for name, s := range map[string]*CloudScanner{
		"cloudwatch":    NewCloudWatchScanner(strings.NewReader(sub("general", general)+sub("error", failure)+sub("slowquery", `"x"`)), ErrorLog),
		"cloud logging": NewCloudLoggingScanner(strings.NewReader(gcp("mysql-general.log", general)+gcp("mysql.err", failure)+gcp("mysql-slow.log", `"x"`)), ErrorLog),
	} {
		if got, _ := cloudCollect[Entry](t, s); len(got) != 1 || got[0].Message != "ready" || s.Skipped() != 2 {
			t.Errorf("%s: %+v skipped %d", name, got, s.Skipped())
		}
	}
	s := NewCloudWatchScanner(strings.NewReader("{}"), JSONLog)
	if s.Scan() || s.Err() == nil {
		t.Error("accepted an unsupported stream")
	}
}

func TestCloudInvalid(t *testing.T) {
	good := `{"events":[{"message":"2026-07-18T03:10:56.000000Z\t   12 Query\tSELECT 1"}]}` + "\n"
	log := good + "{\"events\":[{\"message\":\"cut\n" + good
	s := NewCloudWatchScanner(strings.NewReader(log), GeneralLog)
	n := 0
	for s.Scan() {
		n++
	}
	if n != 1 || s.Err() == nil {
		t.Errorf("got %d err %v", n, s.Err())
	}
	s.Reset(strings.NewReader(log))
	s.SkipInvalid = true
	if got, _ := cloudCollect[Entry](t, s); len(got) != 2 || s.Skipped() == 0 {
		t.Errorf("got %d skipped %d", len(got), s.Skipped())
	}
	boom := errors.New("boom")
	s.Reset(io.MultiReader(strings.NewReader(good), iotest.ErrReader(boom)))
	for s.Scan() {
	}
	if !errors.Is(s.Err(), boom) {
		t.Error(s.Err())
	}

	a := NewCloudWatchAuditScanner(strings.NewReader(exportTime + "password\n" + exportTime + "20260718 03:10:56,h,u,l,1,2,QUERY,d,'SELECT 1',0\n"))
	if a.Scan() || a.Err() == nil || strings.Contains(a.Err().Error(), "password") {
		t.Error(a.Err())
	}

	defer func(n int) { maxRecord = n }(maxRecord)
	maxRecord = 1024
	long := exportTime + "2026-07-18T03:10:56.000000Z\t   12 Query\tSELECT 1\n" + strings.Repeat(exportTime+strings.Repeat("x", 300)+"\n", 5)
	s = NewCloudWatchScanner(strings.NewReader(long), GeneralLog)
	for s.Scan() {
	}
	if s.Err() == nil {
		t.Error("accepted a record over the limit")
	}
}

func TestCloudLoggingAudit(t *testing.T) {
	entry := func(fields string) string {
		return `{"timestamp":"2026-07-18T03:10:57Z","protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog","request":{"@type":"type.googleapis.com/google.cloud.sql.audit.v1.MysqlAuditEntry","msgType":"activity","date":"2026-07-18T03:10:56.163603Z","threadId":"750","queryId":"26763","user":"root","host":"localhost","ip":"","cmd":"select",` + fields + `}}}` + "\n"
	}
	log := entry(`"status":"unsuccessful","errCode":"1146","priv_user":"admin","objects":[{"db":"test","name":"t4","obj_type":"TABLE"},{"db":"test","name":"t5","objType":"TABLE"}],"query":"select * from test.t4"`) +
		entry(`"chunkCount":2,"chunkIndex":2,"query":"part two"`) +
		`{"textPayload":"x"}` + "\n" +
		entry(`"chunkCount":2,"chunkIndex":1,"query":"part one, "`)
	s := NewCloudLoggingAuditScanner(strings.NewReader(log))
	s.KeepRaw = true
	got, lines := cloudCollect[AuditEntry](t, s)
	if len(got) != 2 || s.Skipped() != 1 || !slices.Equal(lines, []int64{1, 2}) {
		t.Fatalf("%+v at %v skipped %d", got, lines, s.Skipped())
	}
	e := got[0]
	if e.Raw+"\n" != log[:len(e.Raw)+1] {
		t.Errorf("raw %q", e.Raw)
	}
	e.Raw, e.Source = "", nil
	if want := (AuditEntry{
		Timestamp: time.Date(2026, 7, 18, 3, 10, 56, 163603000, time.UTC), Username: "root", PrivUser: "admin", Host: "localhost", ConnectionID: 750, QueryID: 26763,
		Operation: "select", Class: "activity", Database: "test", Object: "select * from test.t4", ExtraFields: "test.t4,test.t5", ReturnCode: 1146,
	}); !reflect.DeepEqual(e, want) {
		t.Errorf("got %+v\nwant %+v", e, want)
	}
	if got[1].Object != "part one, part two" {
		t.Errorf("%+v", got[1])
	}
	for _, bad := range []string{entry(`"cmd":""`), entry(`"date":"x"`), entry(`"errCode":"x"`), entry(`"errCode":"99999999999"`), entry(`"objects":1`), entry(`"chunkCount":2`)} {
		if s := NewCloudLoggingAuditScanner(strings.NewReader(bad)); s.Scan() || s.Err() == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestAzureMonitorSlow(t *testing.T) {
	want := func(e Entry) bool {
		return e.Timestamp.Equal(time.Date(2026, 7, 18, 3, 10, 56, 0, time.UTC)) && e.Stream == SlowLog && *e.QueryTimeUS == 10_000_000 && *e.LockTimeUS == 2000 &&
			*e.RowsSent == 1 && *e.RowsExamined == 5 && e.ThreadID == "44" && e.Message == "SELECT SLEEP(10)" && e.Extra == `{"Server_id":"7"}`
	}
	for name, log := range map[string]string{
		"storage":          `{"time":"2026-07-18T03:11:06Z","resourceId":"/S","category":"MySqlSlowLogs","properties":{"event_class":"slow_log","start_time":"2026-07-18T03:10:56Z","query_time":10.0,"lock_time":"0.002","rows_sent":"1","rows_examined":5,"thread_id":44,"server_id":7,"insert_id":0,"sql_text":"SELECT SLEEP(10)"}}`,
		"time column":      `{"properties":{"start_time":"2026-07-18T03:10:56Z","query_time":"00:00:10.000000","lock_time":"00:00:00.002","rows_sent":"1","rows_examined":5,"thread_id":44,"server_id":7,"sql_text":"SELECT SLEEP(10)"}}`,
		"AzureDiagnostics": `[{"TimeGenerated":"2026-07-18T03:11:06Z","start_time_t":"2026-07-18T03:10:56Z","query_time_s":"10.0","lock_time_s":"0.002","rows_sent_s":"1","rows_examined_s":"5","thread_id_s":"44","server_id_s":"7","sql_text_s":"SELECT SLEEP(10)"}]`,
		"MySQLSlowLogs":    `{"records":[{"StartTime":"2026-07-18T03:10:56Z","QueryDurationMs":10000,"LockDurationMs":2,"RowsSent":1,"RowsExamined":5,"ThreadId":44,"ServerId":7,"SqlText":"SELECT SLEEP(10)"}]}`,
	} {
		s := NewAzureMonitorScanner(strings.NewReader(log + `{"properties":{"event_class":"general_log"}}`))
		if name == "AzureDiagnostics" {
			s.Reset(strings.NewReader(log))
		}
		if got, _ := cloudCollect[Entry](t, s); len(got) != 1 || !want(got[0]) {
			t.Errorf("%s: %+v", name, got)
		}
	}
	for _, bad := range []string{`{"query_time_s":"1"}`, `{"TimeGenerated":"2026-07-18T03:11:06Z","query_time_s":"soon"}`, `{"TimeGenerated":"2026-07-18T03:11:06Z","query_time_s":"1","rows_sent_s":"x"}`} {
		if s := NewAzureMonitorScanner(strings.NewReader(bad)); s.Scan() || s.Err() == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestAzureMonitorAudit(t *testing.T) {
	log := `{"records":[
{"time":"2026-07-18T03:10:57Z","properties":{"event_class":"connection_log","event_subclass":"CONNECT","connection_id":9,"ip":"10.0.0.1","user":"app","db":"shop","status":1045}},
{"time":"2026-07-18T03:10:57Z","properties":{"event_class":"general_log","event_subclass":"LOG","event_time":"2026-07-18T03:10:56Z","error_code":0,"thread_id":9,"sql_text":"SELECT 1"}},
{"TimeGenerated":"2026-07-18T03:10:57Z","EventClass":"table_access_log","EventSubclass":"READ","ConnectionId":"9","Db":"shop","Table":"t","SqlText":"SELECT * FROM t"},
{"time":"2026-07-18T03:10:57Z","properties":{"event_class":"slow_log","query_time":"1"}}
]}`
	s := NewAzureMonitorAuditScanner(strings.NewReader(log))
	got, lines := cloudCollect[AuditEntry](t, s)
	at := func(sec int) time.Time { return time.Date(2026, 7, 18, 3, 10, sec, 0, time.UTC) }
	compareEntries(t, "audit", got, []AuditEntry{
		{Timestamp: at(57), Class: "connection", Operation: "CONNECT", ConnectionID: 9, IP: "10.0.0.1", Username: "app", Database: "shop", ReturnCode: 1045},
		{Timestamp: at(56), Class: "general", Operation: "LOG", ConnectionID: 9, Object: "SELECT 1"},
		{Timestamp: at(57), Class: "table_access", Operation: "READ", ConnectionID: 9, Database: "shop", Object: "t", Query: "SELECT * FROM t"},
	})
	if s.Skipped() != 1 || !slices.Equal(lines, []int64{2, 3, 4}) {
		t.Errorf("skipped %d lines %v", s.Skipped(), lines)
	}
}

func TestCloudManyStreams(t *testing.T) {
	var log strings.Builder
	for i := range maxStreams + 10 {
		fmt.Fprintf(&log, `{"logStreamName":"%d","message":"2026-07-18T03:10:56.000000Z\t   12 Query\tSELECT 1"}`, i)
	}
	if got, _ := cloudCollect[Entry](t, NewCloudWatchScanner(strings.NewReader(log.String()), GeneralLog)); len(got) != maxStreams+10 {
		t.Errorf("got %d", len(got))
	}
}

func FuzzCloudScanner(f *testing.F) {
	const slow = "# Time: 2026-07-18T03:10:56Z\n# User@Host: a[a] @ localhost []  Id: 1\n# Query_time: 1 Lock_time: 0 Rows_sent: 1 Rows_examined: 1\nSET timestamp=1;\nSELECT 1;"
	f.Add(cloudJoin(`{"events":[`, `{"message":%s}`, `]}`, ",\n", strings.Split(slow, "\n")))
	f.Add(exportTime + slow + "\n" + exportTime + "20260718 03:10:56,h,u,l,1,2,QUERY,d,'SELECT 1',0\n")
	f.Add(`{"timestamp":"2026-07-18T03:10:57Z","protoPayload":{"request":{"@type":".MysqlAuditEntry","cmd":"select","chunkCount":2,"chunkIndex":1}}}`)
	f.Add(`{"records":[{"time":"2026-07-18T03:10:57Z","properties":{"event_class":"general_log","event_subclass":"LOG","query_time":"1"}}]}`)
	f.Fuzz(func(t *testing.T, input string) {
		limit := int64(strings.Count(input, "\n") + 1)
		for _, skip := range []bool{false, true} {
			var text []*CloudScanner
			for _, stream := range []string{ErrorLog, GeneralLog, SlowLog} {
				text = append(text, NewCloudWatchScanner(strings.NewReader(input), stream), NewCloudLoggingScanner(strings.NewReader(input), stream))
			}
			for _, s := range append(text, NewAzureMonitorScanner(strings.NewReader(input))) {
				s.SkipInvalid = skip
				for s.Scan() {
					if s.Line() < 1 || s.Line() > limit {
						t.Fatalf("line %d of %q", s.Line(), input)
					}
					if a := s.Entry().Source.Attributes; a != "" && !json.Valid([]byte(a)) {
						t.Fatalf("attributes %q of %q", a, input)
					}
				}
				if skip && s.Err() != nil {
					t.Fatal(s.Err())
				}
			}
			for _, s := range []*CloudAuditScanner{NewCloudWatchAuditScanner(strings.NewReader(input)), NewCloudLoggingAuditScanner(strings.NewReader(input)), NewAzureMonitorAuditScanner(strings.NewReader(input))} {
				s.SkipInvalid = skip
				for s.Scan() {
					if s.Line() < 1 || s.Line() > limit {
						t.Fatalf("line %d of %q", s.Line(), input)
					}
					if a := s.Entry().Source.Attributes; a != "" && !json.Valid([]byte(a)) {
						t.Fatalf("attributes %q of %q", a, input)
					}
				}
				if skip && s.Err() != nil {
					t.Fatal(s.Err())
				}
			}
		}
	})
}

func TestCloudSource(t *testing.T) {
	var events []string
	for i, m := range []string{
		"# Time: 2026-07-18T03:10:56Z", "# User@Host: a[a] @ localhost []  Id: 1", "# Query_time: 1 Lock_time: 0 Rows_sent: 1 Rows_examined: 1\nSELECT 1;",
		"# Time: 2026-07-18T03:10:57Z\n# User@Host: a[a] @ localhost []  Id: 1\n# Query_time: 1 Lock_time: 0 Rows_sent: 1 Rows_examined: 1", "SELECT 2;",
	} {
		b, _ := json.Marshal(m)
		events = append(events, fmt.Sprintf(`{"eventId":"%d","logStreamName":"db","message":%s}`, i, b))
	}
	got, _ := cloudCollect[Entry](t, NewCloudWatchScanner(strings.NewReader(`{"events":[`+strings.Join(events, ",")+`]}`), SlowLog))
	if len(got) != 2 || got[0].Source.EventID != "0" || got[1].Source.EventID != "3" || got[1].Source.Server != "db" {
		t.Errorf("%+v", got)
	}

	slow, _ := cloudCollect[Entry](t, NewAzureMonitorScanner(strings.NewReader(
		`{"time":"2026-07-18T03:10:57Z","resourceId":"/S","properties":{"event_class":"slow_log","query_time":"1","sql_text":"SELECT 1"}}`)))
	if want := (Source{Service: "azure-monitor", Server: "/S", Timestamp: time.Date(2026, 7, 18, 3, 10, 57, 0, time.UTC),
		Attributes: `{"properties":{"event_class":"slow_log"},"resourceId":"/S"}`}); len(slow) != 1 || *slow[0].Source != want {
		t.Errorf("%+v", slow)
	}

	audit, _ := cloudCollect[AuditEntry](t, NewCloudLoggingAuditScanner(strings.NewReader(
		`{"insertId":"1","protoPayload":{"request":{"@type":".MysqlAuditEntry","date":"2026-07-18T03:10:56Z","cmd":"select","query":"a","chunkCount":2,"chunkIndex":1}}}`+
			`{"insertId":"2","protoPayload":{"request":{"@type":".MysqlAuditEntry","date":"2026-07-18T03:10:56Z","cmd":"select","query":"b","chunkCount":2,"chunkIndex":2}}}`)))
	if len(audit) != 1 || audit[0].Source.EventID != "1" || audit[0].Object != "ab" {
		t.Errorf("%+v", audit)
	}
}
