package mysqllog

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

func scanAudit(in string, configure func(*AuditScanner)) ([]AuditEntry, []int64, *AuditScanner) {
	// One-byte reads exercise lookahead across buffer refills.
	s := NewAuditScanner(iotest.OneByteReader(strings.NewReader(in)))
	if configure != nil {
		configure(s)
	}
	var entries []AuditEntry
	var lines []int64
	for s.Scan() {
		entries = append(entries, s.Entry())
		lines = append(lines, s.Line())
	}
	return entries, lines, s
}

func skipInvalid(s *AuditScanner) { s.SkipInvalid = true }

const (
	jsonRecord   = `{"timestamp":"2026-01-01 03:04:05","id":1,"class":"general","event":"status","connection_id":7,"general_data":{"query":"SELECT '{\"[<'","status":0}}`
	jsonPretty   = "  {\n    \"timestamp\": \"2026-01-01 03:04:05\",\n    \"id\": 1,\n    \"class\": \"general\",\n    \"event\": \"status\",\n    \"general_data\": {\n      \"query\": \"SELECT 1\",\n      \"status\": 0\n    }\n  }"
	xmlRecord    = "<AUDIT_RECORD>\n <NAME>Query</NAME>\n <TIMESTAMP>2026-01-01T03:04:05 UTC</TIMESTAMP>\n <SQLTEXT>SELECT 1</SQLTEXT>\n</AUDIT_RECORD>\n"
	xmlOldRecord = `<AUDIT_RECORD NAME="Query" TIMESTAMP="2026-01-01T03:04:05 UTC" SQLTEXT="SELECT 1 > 0"/>` + "\n"
)

func TestAuditFraming(t *testing.T) {
	for _, tc := range []struct {
		name, in string
		lines    []int64 // of the records kept with SkipInvalid
		skipped  int64
	}{
		{"json one line", "[" + jsonRecord + "," + jsonRecord + "]", []int64{1, 1}, 0},
		{"json pretty", "[\n" + jsonPretty + ",\n" + jsonPretty + "\n]\n", []int64{2, 12}, 0},
		{"json concatenated arrays", "[\n" + jsonRecord + "\n]\n[\n" + jsonRecord + "\n]\n", []int64{2, 5}, 0},
		{"json unclosed", "[\n" + jsonRecord + ",\n", []int64{2}, 0},
		{"json empty array", "[\n]\n", nil, 0},
		{"json trailing garbage", "[\n" + jsonRecord + "\n]\ngarbage", []int64{2}, 1},
		{"json garbage between", jsonRecord + "\nbroken \"\n" + jsonRecord + "\n", []int64{1, 3}, 1},
		{"json cut inside string", "[\n" + jsonRecord[:30] + "\n" + jsonRecord + "\n]", []int64{3}, 1},
		{"json cut outside string", "[\n" + jsonRecord[:43] + "\n" + jsonRecord + "\n]", []int64{3}, 1},
		{"json pretty cut", "[\n" + jsonPretty[:60] + "\n" + jsonPretty + "\n]", []int64{6}, 1},
		{"json cut at end", "[\n" + jsonRecord + ",\n" + jsonRecord[:43], []int64{2}, 1},
		{"json status out of range", strings.Replace(jsonRecord, `"status":0`, `"status":9999999999`, 1) + "\n" + jsonRecord, []int64{2}, 1},
		{"json string status", strings.Replace(jsonRecord, `"status":0`, `"status":"0"`, 1), []int64{1}, 0},
		{"xml closed", "<?xml version=\"1.0\"?>\n<AUDIT>\n<!-- <AUDIT_RECORD> -->\n" + xmlRecord + "</AUDIT>\n", []int64{4}, 0},
		{"xml closing whitespace", strings.Replace(xmlRecord, "</AUDIT_RECORD>", "</AUDIT_RECORD \t>", 1) + xmlOldRecord, []int64{1, 6}, 0},
		{"xml unclosed", "<AUDIT>\n" + xmlRecord + xmlOldRecord, []int64{2, 7}, 0},
		{"xml concatenated", "<AUDIT>\n" + xmlOldRecord + "</AUDIT>\n<?xml version=\"1.0\"?>\n<AUDIT>\n" + xmlOldRecord + "</AUDIT>", []int64{2, 6}, 0},
		{"xml cut", "<AUDIT>\n" + xmlRecord[:40] + "\n" + xmlRecord, []int64{5}, 1},
		{"xml cut in attribute", "<AUDIT>\n" + xmlOldRecord[:25] + "\n" + xmlOldRecord, []int64{3}, 1},
		{"xml cut at end", "<AUDIT>\n" + xmlOldRecord + xmlRecord[:40], []int64{2}, 1},
		{"xml garbage", "<AUDIT>\ngarbage <b>\n" + xmlOldRecord + "</AUDIT>", []int64{3}, 1},
		{"xml unknown tag", "<html>\n</html>", nil, 1},
		{"xml bad status", strings.Replace(xmlRecord, " <SQL", "<STATUS>x</STATUS><SQL", 1) + xmlRecord, []int64{6}, 1},
		{"xml bad connection", strings.Replace(xmlRecord, " <SQL", "<CONNECTION_ID>x</CONNECTION_ID><SQL", 1), nil, 1},
		{"xml no timestamp", "<AUDIT_RECORD NAME=\"Query\"/>", nil, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entries, lines, s := scanAudit(tc.in, skipInvalid)
			if s.Err() != nil || s.Skipped() != tc.skipped || len(lines) != len(tc.lines) {
				t.Fatalf("lines=%v skipped=%d err=%v", lines, s.Skipped(), s.Err())
			}
			for i, e := range entries {
				if lines[i] != tc.lines[i] || e.Timestamp.Hour() != 3 || !strings.HasPrefix(e.Object, "SELECT ") {
					t.Fatalf("line %d: %+v", lines[i], e)
				}
			}
			strict, _, s := scanAudit(tc.in, nil)
			if (s.Err() != nil) != (tc.skipped > 0) || tc.skipped == 0 && len(strict) != len(entries) {
				t.Fatalf("strict: %d records, err=%v", len(strict), s.Err())
			}
			if s.Err() != nil && !strings.Contains(s.Err().Error(), "at line ") {
				t.Fatal(s.Err())
			}
		})
	}
}

func TestAuditXMLRepair(t *testing.T) {
	in := "<AUDIT>\n" + strings.Replace(xmlRecord, "SELECT 1", "caf\xe9 \x01 &#1;&#x2;&#65;&lt;&#xA;", 1) + xmlOldRecord
	entries, _, s := scanAudit(in, nil)
	if s.Err() != nil || len(entries) != 2 || entries[0].Object != "caf\uFFFD \uFFFD \uFFFD\uFFFDA<\n" {
		t.Fatalf("%+v %v", entries, s.Err())
	}
}

func TestAuditReadErrorAndLimit(t *testing.T) {
	boom := errors.New("boom")
	for _, in := range []string{"", "[", "[\n" + jsonRecord[:20], "garb", "{\"a\n", "<AUDIT>\n" + xmlRecord[:20], "<AUDIT>x", "<!-- "} {
		for _, prefix := range []string{jsonRecord, xmlOldRecord} {
			s := NewAuditScanner(io.MultiReader(strings.NewReader(prefix+in), iotest.ErrReader(boom)))
			s.SkipInvalid = true
			for s.Scan() {
			}
			if !errors.Is(s.Err(), boom) {
				t.Fatalf("%q: %v", in, s.Err())
			}
		}
	}
	defer func(v int) { maxRecord = v }(maxRecord)
	maxRecord = 1 << 10
	long := strings.Repeat("x", 2<<10)
	for _, in := range []string{"[\n{\"timestamp\":\"" + long, "<AUDIT>\n<AUDIT_RECORD NAME=\"" + long} {
		if _, _, s := scanAudit(in, skipInvalid); s.Err() == nil || !strings.HasPrefix(s.Err().Error(), "line 2:") || !strings.Contains(s.Err().Error(), "exceeds") {
			t.Fatal(s.Err())
		}
	}
}

func TestAuditTimestampZones(t *testing.T) {
	in := jsonRecord + "\n" + `{"audit_record":{"name":"Query","timestamp":"2026-01-01 03:04:05"}}`
	entries, _, s := scanAudit(in, func(s *AuditScanner) { s.Location = time.FixedZone("", -5*3600) })
	// MySQL Enterprise JSON timestamps are UTC whatever the Location.
	if s.Err() != nil || len(entries) != 2 || entries[0].Timestamp.Hour() != 3 || entries[1].Timestamp.Hour() != 8 {
		t.Fatalf("%+v %v", entries, s.Err())
	}
	for in, ok := range map[string]bool{
		"2026-01-01T00:00:00 UTC": true, "2026-01-01 00:00:00 UTC": true, "2026-01-01T00:00:00Z": true,
		"2026-01-01T00:00:00": true, "": false, "yesterday": false, "xT UTC": false,
	} {
		if _, err := parseAuditTimestamp(in, nil); (err == nil) != ok {
			t.Fatal(in, err)
		}
	}
}

func TestAuditEventClasses(t *testing.T) {
	event := func(class, event, data string) string {
		return `{"timestamp":"2026-01-01 00:00:00","class":"` + class + `","event":"` + event + `",` + data + "}\n"
	}
	entries, _, s := scanAudit(event("table_access", "insert", `"table_access_data":{"db":"d","table":"t1","query":"INSERT INTO t1","sql_command":"insert"}`)+
		event("table_access", "read", `"table_access_data":{"query":"SELECT 1"}`)+
		event("general", "status", `"login":{"user":"fallback"},"general_data":{"db":"d","command":"Query","query":"q","status":1064},"query_statistics":{"query_time":0.116250,"bytes_sent":1,"bytes_received":null,"rows_sent":3,"rows_examined":4}`)+
		event("general", "status", `"query_statistics":{"query_time":116250}`)+
		event("query", "start", `"query_data":{"query":"q","sql_command":"select","status":5}`)+
		event("command", "end", `"command_data":{"name":"Ping","status":6}`)+
		event("stored_program", "execute", `"stored_program_data":{"db":"d","name":"p"}`)+
		event("global_variable", "set", `"global_variable_data":{"name":"x","value":"1"}`)+
		event("message", "user", `"message_data":{"message":"hi"}`)+
		event("authentication", "flush", `"authentication_data":{"status":7}`)+
		event("connection", "", `"connection_data":{"command":"connect","status":1045,"connection_attributes": {"_pid": "1"}}`)+
		event("audit", "startup", `"startup_data":{"server_id":0,"os_version":"Linux","mysql_version":"8.4.0","args":["mysqld","--x"]}`)+
		event("audit", "shutdown", `"shutdown_data":{"server_id":2}`)+
		event("audit", "startup", `"server_id":3`)+
		`{"audit_record":{"name":"Audit","timestamp":"2026-01-01T00:00:00 UTC","mysql_version":"8.0","os_version":"Linux","startup_optionsi":"--port=1","server_id":"4"}}`, nil)
	if s.Err() != nil || len(entries) != 15 {
		t.Fatalf("%d records, err=%v", len(entries), s.Err())
	}
	for i, ok := range []func(e AuditEntry) bool{
		func(e AuditEntry) bool {
			return e.Object == "t1" && e.Query == "INSERT INTO t1" && e.Database == "d" && e.SQLCommand == "insert"
		},
		func(e AuditEntry) bool { return e.Object == "SELECT 1" && e.Query == "" },
		func(e AuditEntry) bool {
			return e.Username == "fallback" && e.Database == "d" && e.ExtraFields == "Query" && e.ReturnCode == 1064 &&
				*e.QueryTimeUS == 116250 && *e.BytesSent == 1 && e.BytesReceived == nil && *e.RowsSent == 3 && *e.RowsExamined == 4
		},
		func(e AuditEntry) bool { return *e.QueryTimeUS == 116250 },
		func(e AuditEntry) bool { return e.Object == "q" && e.SQLCommand == "select" && e.ReturnCode == 5 },
		func(e AuditEntry) bool { return e.ExtraFields == "Ping" && e.ReturnCode == 6 },
		func(e AuditEntry) bool { return e.Object == "p" && e.Database == "d" },
		func(e AuditEntry) bool { return e.Object == "x=1" },
		func(e AuditEntry) bool { return e.Object == "hi" },
		func(e AuditEntry) bool { return e.ReturnCode == 7 },
		func(e AuditEntry) bool {
			return e.Operation == "connect" && e.ReturnCode == 1045 && e.ConnectionAttributes == `{"_pid":"1"}`
		},
		func(e AuditEntry) bool {
			return *e.ServerID == 0 && e.OSVersion == "Linux" && e.ServerVersion == "8.4.0" && e.Object == "mysqld --x"
		},
		func(e AuditEntry) bool { return *e.ServerID == 2 },
		func(e AuditEntry) bool { return *e.ServerID == 3 },
		func(e AuditEntry) bool { return *e.ServerID == 4 && e.ServerVersion == "8.0" && e.Object == "--port=1" },
	} {
		if !ok(entries[i]) {
			t.Errorf("event %d: %+v", i, entries[i])
		}
	}
}

func TestAuditXMLServerFields(t *testing.T) {
	entries, _, s := scanAudit(`<AUDIT_RECORD><RECORD_ID>105</RECORD_ID><NAME>Audit</NAME><TIMESTAMP>2026-01-01T00:00:00 UTC</TIMESTAMP><SERVER_ID>1</SERVER_ID><MYSQL_VERSION>8.4.0</MYSQL_VERSION><OS_VERSION>Linux</OS_VERSION><OS_LOGIN>ec2-user</OS_LOGIN><STARTUP_OPTIONS>--x</STARTUP_OPTIONS>
<CONNECTION_ATTRIBUTES><ATTRIBUTE><NAME>_pid</NAME><VALUE>42</VALUE></ATTRIBUTE></CONNECTION_ATTRIBUTES></AUDIT_RECORD>`, nil)
	if s.Err() != nil || len(entries) != 1 {
		t.Fatal(entries, s.Err())
	}
	if e := entries[0]; e.QueryID != 105 || e.OSUser != "ec2-user" || e.Operation != "Audit" || *e.ServerID != 1 || e.ServerVersion != "8.4.0" || e.OSVersion != "Linux" || e.Object != "--x" || e.ConnectionAttributes != `{"_pid":"42"}` {
		t.Fatalf("%+v", e)
	}
}

func TestAuditJSONConnectionAttributesAndExtraClasses(t *testing.T) {
	const in = `[
{"timestamp":"2026-01-01 03:04:05","id":1,"class":"connection","event":"connect","connection_id":7,"connection_data":{"connection_type":"ssl","status":0,"connection_attributes":{"timestamp":"2026-01-01","audit_record":"x"}}},
{"timestamp":"2026-01-01 03:04:06","id":2,"class":"parse","event":"postparse","connection_id":7,"parse_data":{"flags":"rewritten","query":"SELECT 1","rewritten_query":"SELECT 2"}},
{"timestamp":"2026-01-01 03:04:07","id":3,"class":"authentication","event":"authid_rename","connection_id":7,"authentication_data":{"status":0,"user":"old","host":"localhost","authentication_method":"caching_sha2_password","new_user":"new","new_host":"%"}},
{"timestamp":"2026-01-01 03:04:08","id":4,"class":"message","event":"user","connection_id":7,"message_data":{"component":"mycomp","producer":"myprod","message":"hello"}},
{"timestamp":"2026-01-01 03:04:09","id":5,"class":"general","event":"status","connection_id":7,"general_data":{"query":"SELECT 1","status":0},"query_statistics":{"query_time":"123","bytes_sent":"10","bytes_received":"20","rows_sent":"3","rows_examined":"4"}}
]`
	entries, _, s := scanAudit(in, nil)
	if s.Err() != nil || len(entries) != 5 {
		t.Fatalf("len=%d err=%v", len(entries), s.Err())
	}
	if e := entries[0]; e.ConnectionAttributes != `{"timestamp":"2026-01-01","audit_record":"x"}` {
		t.Fatalf("connect attrs: %+v", e)
	}
	if e := entries[1]; e.Object != "SELECT 1" || e.Query != "SELECT 2" || e.ExtraFields != "rewritten" {
		t.Fatalf("parse_data: %+v", e)
	}
	if e := entries[2]; e.Username != "old" || e.Host != "localhost" || e.ExtraFields != "caching_sha2_password" || e.Object != "new@%" {
		t.Fatalf("auth_data: %+v", e)
	}
	if e := entries[3]; e.Object != "hello" || e.ExtraFields != "mycomp/myprod" {
		t.Fatalf("message_data: %+v", e)
	}
	if e := entries[4]; *e.QueryTimeUS != 123 || *e.BytesSent != 10 || *e.BytesReceived != 20 || *e.RowsSent != 3 || *e.RowsExamined != 4 {
		t.Fatalf("query_statistics: %+v", e)
	}
}

func TestMariaDBEnterpriseAuditJSON(t *testing.T) {
	const in = `{"timestamp":"20260606 12:00:00","serverhost":"db-01","username":"root","host":"192.168.1.50:54321","connectionid":42,"queryid":105,"operation":"QUERY","database":"employees","object":"SELECT * FROM t1","retcode":0}` + "\n"
	berlin := time.FixedZone("+02:00", 7200)
	entries, _, s := scanAudit(in, func(s *AuditScanner) { s.Location = berlin })
	if s.Err() != nil || len(entries) != 1 {
		t.Fatalf("entries=%+v err=%v", entries, s.Err())
	}
	if e := entries[0]; !e.Timestamp.Equal(time.Date(2026, 6, 6, 10, 0, 0, 0, time.UTC)) ||
		e.ServerHost != "db-01" || e.Username != "root" || e.Host != "192.168.1.50:54321" ||
		e.ConnectionID != 42 || e.QueryID != 105 || e.Operation != "QUERY" ||
		e.Database != "employees" || e.Object != "SELECT * FROM t1" || e.ReturnCode != 0 {
		t.Fatalf("%+v", e)
	}
}

func TestAuditScannerReleasesLargeBuffer(t *testing.T) {
	big := `{"timestamp":"2026-01-01 03:04:05","id":1,"class":"general","event":"status","general_data":{"query":"` + strings.Repeat("q", maxRetainedAuditBuf+1024) + `","status":0}}` + "\n"
	s := NewAuditScanner(strings.NewReader(big + jsonRecord + "\n"))
	if !s.Scan() || len(s.Entry().Object) != maxRetainedAuditBuf+1024 {
		t.Fatalf("first scan failed: err=%v", s.Err())
	}
	if cap(s.buf) > maxRetainedAuditBuf {
		t.Fatalf("audit buffer retained %d bytes after large record, want <= %d", cap(s.buf), maxRetainedAuditBuf)
	}
	if !s.Scan() || s.Entry().Object != `SELECT '{"[<'` {
		t.Fatalf("second scan failed: err=%v", s.Err())
	}
	if s.Scan() || s.Err() != nil {
		t.Fatalf("expected clean EOF, err=%v", s.Err())
	}
}

func TestAuditKeepRaw(t *testing.T) {
	const csv = "20260101 00:00:00,h,u,host,1,2,CONNECT,,,0"
	for _, in := range []string{csv, jsonPretty[2:], strings.TrimSpace(xmlRecord)} {
		for _, keep := range []bool{false, true} {
			entries, _, s := scanAudit(in, func(s *AuditScanner) { s.KeepRaw = keep })
			if s.Err() != nil || len(entries) != 1 || keep && entries[0].Raw != in || !keep && entries[0].Raw != "" {
				t.Fatalf("keep=%v: %+v %v", keep, entries, s.Err())
			}
		}
	}
}

func TestMariaDBAuditLog(t *testing.T) {
	b, err := os.ReadFile("testdata/mariadb/audit.log")
	if err != nil {
		t.Fatal(err)
	}
	entries, _, s := scanAudit(string(b), nil)
	if s.Err() != nil || len(entries) != strings.Count(string(b), "\n") {
		t.Fatal(len(entries), s.Err())
	}
	var answer bool
	for _, e := range entries {
		if e.Timestamp.IsZero() || e.Username != "root" || e.ConnectionID == 0 || e.Operation == "" {
			t.Fatalf("%+v", e)
		}
		answer = answer || e.Object == "'SELECT 42 AS answer'" && e.Database == "mysql"
	}
	if !answer {
		t.Fatal("missing query")
	}
}

func TestAuditHardeningEdgeCases(t *testing.T) {
	// NaN / Inf / overflow query_time values must become nil, not MinInt64.
	for _, qt := range []string{"NaN", "Inf", "-Inf", "1e309"} {
		if got := queryTimeMicros(json.Number(qt)); got != nil {
			t.Fatalf("queryTimeMicros(%q) = %d, want nil", qt, *got)
		}
	}
	in := `{"timestamp":"2026-01-01 03:04:05","id":1,"class":"general","event":"status","query_statistics":{"query_time":1e309}}`
	entries, _, s := scanAudit(in, nil)
	if s.Err() != nil || len(entries) != 1 || entries[0].QueryTimeUS != nil {
		t.Fatalf("overflow query_time: entries=%+v err=%v", entries, s.Err())
	}
	// Out-of-range audit timestamps must be rejected.
	for _, ts := range []string{"0001-01-01T00:00:00+05:00", "9999-12-31T23:59:59-05:00"} {
		if _, err := parseAuditTimestamp(ts, nil); err == nil {
			t.Errorf("accepted out-of-range audit timestamp %q", ts)
		}
	}
	// PRIV_USER fallback for XML and Percona JSON.
	xmlIn := `<AUDIT_RECORD NAME="Connect" TIMESTAMP="2026-01-01T00:00:00Z" PRIV_USER="priv_alice"/>`
	entries, _, s = scanAudit(xmlIn, nil)
	if s.Err() != nil || len(entries) != 1 || entries[0].Username != "priv_alice" {
		t.Fatalf("xml priv_user: %+v %v", entries, s.Err())
	}
	perconaIn := `{"audit_record":{"name":"Connect","timestamp":"2026-01-01T00:00:00 UTC","priv_user":"priv_bob"}}`
	entries, _, s = scanAudit(perconaIn, nil)
	if s.Err() != nil || len(entries) != 1 || entries[0].Username != "priv_bob" {
		t.Fatalf("percona priv_user: %+v %v", entries, s.Err())
	}
	// Unclosed XML comment or declaration must error (or be counted under SkipInvalid).
	for _, badXML := range []string{"<AUDIT>\n<!-- unclosed", "<?xml version=\"1.0\""} {
		if _, _, s := scanAudit(badXML, nil); s.Err() == nil {
			t.Errorf("accepted truncated XML %q", badXML)
		}
		if _, _, s := scanAudit(badXML, skipInvalid); s.Err() != nil || s.Skipped() != 1 {
			t.Errorf("skipInvalid truncated XML %q: skipped=%d err=%v", badXML, s.Skipped(), s.Err())
		}
	}
	// startup_data.startup_options and query_data.command fallbacks.
	extraJSON := `{"timestamp":"2026-01-01 00:00:00","class":"audit","event":"startup","startup_data":{"startup_options":"--port=3306"}}` + "\n" +
		`{"timestamp":"2026-01-01 00:00:01","class":"general","event":"status","query_data":{"command":"Query","query":"SELECT 1","status":0}}` + "\n"
	entries, _, s = scanAudit(extraJSON, nil)
	if s.Err() != nil || len(entries) != 2 || entries[0].Object != "--port=3306" || entries[1].ExtraFields != "Query" || entries[1].Object != "SELECT 1" {
		t.Fatalf("extraJSON: %+v %v", entries, s.Err())
	}
}

func TestAuditFirstRecordDoesNotWaitForMoreInput(t *testing.T) {
	for _, line := range []string{
		"20260101 00:00:00,server,alice,localhost,123,0,CONNECT,,,0",
		"2026-01-01T00:00:00Z db mysql-server_auditing: db,u,h,1,2,QUERY,d,'q',0",
		`"Shutdown","1_2026-01-01T00:00:00","2026-01-01T00:00:00Z",1`,
	} {
		// A second read on a live pipe would block until another event.
		next := strings.NewReader(line + "\n")
		s := NewAuditScanner(io.MultiReader(iotest.OneByteReader(strings.NewReader(line+"\n")), next))
		if !s.Scan() || next.Len() != len(line)+1 {
			t.Errorf("%s: read %d bytes past record, err=%v", line, len(line)+1-next.Len(), s.Err())
		}
		if !s.Scan() || s.Line() != 2 || s.Scan() || s.Err() != nil {
			t.Errorf("second event: %d %v", s.Line(), s.Err())
		}
	}
}

func TestAuditRecoveryWithReorderedFields(t *testing.T) {
	const event = `{"class":"general","event":"status","timestamp":"2026-01-01 03:04:05","general_data":{"query":"SELECT 1"}}`
	for _, broken := range []string{
		`{"broken":1`,
		`{"broken":{"inner":1`,
		`{"startup_data":{"args":["mysqld","--x"`,
		`{"items":[{"k":"v"`,
		`{"items":[1}`,
	} {
		input := broken + "\n" + event + "\n" + jsonRecord
		got, lines, s := scanAudit(input, skipInvalid)
		if s.Err() != nil || s.Skipped() != 1 || len(got) != 2 || lines[0] != 2 || lines[1] != 3 || got[0].Object != "SELECT 1" {
			t.Fatal(lines, got, s.Skipped(), s.Err())
		}
	}
}

func TestAuditXMLLiteralMarkup(t *testing.T) {
	for _, sql := range []string{"SELECT '&#1;'", "SELECT '</AUDIT_RECORD>'", "SELECT '<AUDIT_RECORD>'"} {
		in := strings.Replace(xmlRecord, "SELECT 1", "<![CDATA["+sql+"]]>", 1) + xmlOldRecord
		got, lines, s := scanAudit(in, nil)
		if s.Err() != nil || len(got) != 2 || lines[1] != 6 || got[0].Object != sql || got[0].Repaired {
			t.Errorf("%q: %v %+v %v", sql, lines, got, s.Err())
		}
	}
}

func TestPerconaMultilineLiveRecord(t *testing.T) {
	const prefix = `"Query","1_2026-01-01T00:00:00","2026-01-01T00:00:00Z","select","1",0,"`
	const suffix = `","u","localhost","","",""`
	for _, query := range []string{"SELECT 1\n", "SELECT 1\n+2", "SELECT 1\n\"x\""} {
		line := prefix + strings.ReplaceAll(query, `"`, `""`) + suffix + "\n"
		next := strings.NewReader(line)
		s := NewAuditScanner(io.MultiReader(iotest.OneByteReader(strings.NewReader(line)), next))
		if !s.Scan() || s.Entry().Object != query || next.Len() != len(line) {
			t.Errorf("%q: consumed %d bytes past row, err=%v", query, len(line)-next.Len(), s.Err())
		}
		if !s.Scan() || s.Line() != 3 || s.Scan() || s.Err() != nil {
			t.Errorf("second row: line %d err=%v", s.Line(), s.Err())
		}
	}
}

func TestAuditLowercaseXMLRecovery(t *testing.T) {
	const in = "truncated first line\n" +
		`<audit_record name="Query" timestamp="2026-01-01T03:04:05Z" sqltext="SELECT 1"/>` + "\n"
	got, lines, s := scanAudit(in, skipInvalid)
	if s.Err() != nil || len(got) != 1 || s.Skipped() != 1 || lines[0] != 2 || got[0].Object != "SELECT 1" {
		t.Fatalf("got=%+v lines=%v skipped=%d err=%v", got, lines, s.Skipped(), s.Err())
	}
}
