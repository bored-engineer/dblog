package sqlserver

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
)

const exportTime = "2026-07-18T14:23:01.000Z "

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

func compareCloudEntries[E any](t *testing.T, name string, got, want []E) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s: got %d entries, want %d", name, len(got), len(want))
	}
	for i := range got {
		source := reflect.ValueOf(&got[i]).Elem().FieldByName("Source")
		if source.IsNil() {
			t.Fatalf("%s: entry %d has no Source", name, i)
		}
		source.SetZero()
		if !reflect.DeepEqual(got[i], want[i]) {
			t.Fatalf("%s: entry %d:\n got %+v\nwant %+v", name, i, got[i], want[i])
		}
	}
}

// Error and Agent fixtures must yield identical entries inside CloudWatch and
// Cloud Logging envelopes whether delivered line-by-line, record-by-record,
// or as a single event, including folded Error: headers across events.
func TestCloudMatchesScanner(t *testing.T) {
	for stream, path := range map[string]string{
		ErrorLog: "testdata/ERRORLOG",
		AgentLog: "testdata/SQLAGENT.OUT",
	} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		want, wantLines := cloudCollect[Entry](t, NewScanner(bytes.NewReader(data), stream))
		var records []string
		for _, e := range want {
			records = append(records, e.Raw+"\n")
		}
		lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")

		export := exportTime + strings.Join(lines, "\n"+exportTime) + "\n"
		got, gotLines := cloudCollect[Entry](t, NewCloudWatchScanner(strings.NewReader(export), stream))
		compareCloudEntries(t, path+" export", got, want)
		if !slices.Equal(gotLines, wantLines) {
			t.Errorf("%s: lines %v, want %v", path, gotLines, wantLines)
		}

		for name, events := range map[string][]string{"records": records, "lines": lines, "whole": {string(data)}} {
			gotCW, _ := cloudCollect[Entry](t, NewCloudWatchScanner(strings.NewReader(cloudJoin(`{"events":[`, `{"message":%s}`, `]}`, ",", events)), stream))
			compareCloudEntries(t, path+" cw "+name, gotCW, want)

			gotGCP, _ := cloudCollect[Entry](t, NewCloudLoggingScanner(strings.NewReader(cloudJoin("", `{"textPayload":%s}`, "\n", "\n", events)), stream))
			compareCloudEntries(t, path+" gcp "+name, gotGCP, want)
		}
	}
}

func TestCloudInterleavedServersAndSelectsLog(t *testing.T) {
	var events []string
	add := func(server, message string) {
		m, _ := json.Marshal(message)
		events = append(events, fmt.Sprintf(`{"logStreamName":%q,"message":%s}`, server, m))
	}
	// Interleave an Error: header and its message line across two servers.
	add("srvA", "2026-07-18 14:23:05.12 Logon       Error: 18456, Severity: 14, State: 8.")
	add("srvB", "2026-07-18 14:23:05.12 Logon       Error: 18456, Severity: 14, State: 12.")
	add("srvA", "2026-07-18 14:23:05.12 Logon       Login failed for user 'a'. [CLIENT: 10.0.0.1]")
	add("srvB", "2026-07-18 14:23:05.12 Logon       Login failed for user 'b'. [CLIENT: 10.0.0.2]")

	log := `{"events":[` + strings.Join(events, ",") + `]}`
	s := NewCloudWatchScanner(iotest.OneByteReader(strings.NewReader(log)), ErrorLog)
	got, _ := cloudCollect[Entry](t, s)
	if len(got) != 2 {
		t.Fatalf("got %d entries, want 2: %+v", len(got), got)
	}
	byServer := map[string]Entry{got[0].Source.Server: got[0], got[1].Source.Server: got[1]}
	if *byServer["srvA"].State != 8 || !strings.Contains(byServer["srvA"].Message, "'a'") ||
		*byServer["srvB"].State != 12 || !strings.Contains(byServer["srvB"].Message, "'b'") {
		t.Fatalf("interleaved fold mismatch: %+v", byServer)
	}

	// Stream selection skips events belonging to the other log stream.
	sub := func(group, msg string) string {
		return fmt.Sprintf(`{"messageType":"DATA_MESSAGE","logGroup":"/aws/rds/instance/db/%s","logStream":"i","logEvents":[{"id":"1","message":%q}]}`, group, msg)
	}
	gcp := func(name, msg string) string {
		return fmt.Sprintf(`{"logName":"projects/p/logs/cloudsql.googleapis.com%%2F%s","textPayload":%q}`, name, msg)
	}
	const errMsg = "2026-07-18 14:23:04.00 Server      SQL Server is ready."
	const agtMsg = "2026-07-18 14:23:10 - ? [100] SQLServerAgent started"
	for name, sc := range map[string]*CloudScanner{
		"cw":  NewCloudWatchScanner(strings.NewReader(sub("agent", agtMsg)+sub("error", errMsg)), ErrorLog),
		"gcp": NewCloudLoggingScanner(strings.NewReader(gcp("sqlagent.out", agtMsg)+gcp("sqlserver.err", errMsg)), ErrorLog),
	} {
		entries, _ := cloudCollect[Entry](t, sc)
		if len(entries) != 1 || entries[0].Message != "SQL Server is ready." || sc.Skipped() != 1 {
			t.Errorf("%s: got %+v skipped %d", name, entries, sc.Skipped())
		}
	}
}

func TestAzureMonitorErrorsAndAudit(t *testing.T) {
	errPayload := `{"records":[
{"time":"2026-07-18T14:23:05Z","resourceId":"/SUBS/1/SERVERS/S/DATABASES/SHOP","category":"Errors","properties":{"error_number":1205,"severity":13,"state":51,"database_name":"shop","message":"Deadlock victim"}},
{"TimeGenerated":"2026-07-18T14:23:06Z","Type":"AzureDiagnostics","Category":"Errors","error_number_d":208,"Severity":16,"state_d":1,"DatabaseName_s":"shop","Message":"Invalid object name 't'."},
{"time":"2026-07-18T14:23:07Z","category":"SQLInsights","properties":{"message":"ignored"}}
]}`
	es := NewAzureMonitorScanner(strings.NewReader(errPayload))
	errs, lines := cloudCollect[Entry](t, es)
	if len(errs) != 2 || es.Skipped() != 1 || !slices.Equal(lines, []int64{2, 3}) {
		t.Fatalf("azure errors: got %d skipped %d lines %v", len(errs), es.Skipped(), lines)
	}
	if *errs[0].ErrorNumber != 1205 || *errs[0].Severity != 13 || *errs[0].State != 51 || errs[0].Database != "shop" || errs[0].Source.Service != "azure-monitor" {
		t.Fatalf("errs[0]: %+v", errs[0])
	}
	if *errs[1].ErrorNumber != 208 || *errs[1].Severity != 16 || *errs[1].State != 1 || errs[1].Message != "Invalid object name 't'." {
		t.Fatalf("errs[1]: %+v", errs[1])
	}

	auditPayload := `{"records":[
{"time":"2026-07-18T14:23:07Z","resourceId":"/SUBS/1/SERVERS/S/DATABASES/MASTER","category":"SQLSecurityAuditEvents","properties":{"event_time":"2026-07-18T14:23:06.500Z","sequence_number":1,"action_id":"SL  ","action_name":"SELECT","succeeded":"true","class_type":"U ","class_type_description":"TABLE","session_id":52,"server_principal_name":"app","database_principal_name":"app","database_name":"shop","schema_name":"dbo","object_name":"orders","statement":"SELECT * FROM dbo.orders","client_ip":"10.0.0.8","application_name":"ShopApp","duration_milliseconds":15,"response_rows":4,"affected_rows":4,"connection_id":"550e8400-e29b-41d4-a716-446655440000","transaction_id":99}},
{"TimeGenerated":"2026-07-18T14:23:08Z","Type":"AzureDiagnostics","Category":"SQLSecurityAuditEvents","action_id_s":"LGIF","action_name_s":"DATABASE AUTHENTICATION FAILED","succeeded_b":false,"session_id_d":53,"server_principal_name_s":"sa","client_ip_s":"10.0.0.9"},
{"time":"2026-07-18T14:23:09Z","category":"Errors","properties":{"error_number":208,"message":"other"}}
]}`
	as := NewAzureMonitorAuditScanner(strings.NewReader(auditPayload))
	as.KeepRaw = true
	audits, alines := cloudCollect[AuditEntry](t, as)
	if len(audits) != 2 || as.Skipped() != 1 || !slices.Equal(alines, []int64{2, 3}) {
		t.Fatalf("azure audit: got %d skipped %d lines %v", len(audits), as.Skipped(), alines)
	}
	a0 := audits[0]
	if a0.ActionID != "SL" || a0.ActionName != "SELECT" || !*a0.Succeeded || a0.ClassType != "U" ||
		*a0.SessionID != 52 || *a0.DurationUS != 15000 || *a0.ResponseRows != 4 || a0.Raw == "" || a0.Source.Server == "" {
		t.Fatalf("a0: %+v", a0)
	}
	if audits[1].ActionID != "LGIF" || *audits[1].Succeeded || audits[1].ClientIP != "10.0.0.9" {
		t.Fatalf("a1: %+v", audits[1])
	}

	// Error propagation and SkipInvalid recovery.
	boom := errors.New("disk read failed")
	es.Reset(io.MultiReader(strings.NewReader(`{"category":"Errors","time":"2026-07-18T14:23:05Z","properties":{"error_number":1}}`+"\n"), iotest.ErrReader(boom)))
	for es.Scan() {
	}
	if !errors.Is(es.Err(), boom) {
		t.Fatalf("expected boom, got %v", es.Err())
	}
}
