package mysqllog

import (
	"strings"
	"testing"
	"time"
)

func TestAudit(t *testing.T) {
	const sql = "'SELECT 1,2, \\'ok\\''"
	ts := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s := NewAuditScanner(strings.NewReader("20260101 00:00:00,server,alice,localhost,123,0,CONNECT,,,0\n" +
		"1767225600123456,db,bob,remote,321,456,QUERY,test," + sql + ",1064\n"))
	if !s.Scan() || s.Entry() != (AuditEntry{Timestamp: ts, ServerHost: "server", Username: "alice", Host: "localhost", ConnectionID: 123, Operation: "CONNECT"}) {
		t.Fatal(s.Entry(), s.Err())
	}
	if !s.Scan() || s.Entry() != (AuditEntry{Timestamp: ts.Add(123456 * time.Microsecond), ServerHost: "db", Username: "bob", Host: "remote", ConnectionID: 321, QueryID: 456, Operation: "QUERY", Database: "test", Object: sql, ReturnCode: 1064}) {
		t.Fatal(s.Entry(), s.Err())
	}
	if s.Scan() || s.Err() != nil {
		t.Fatal(s.Err())
	}
}

func TestAuditInvalid(t *testing.T) {
	for _, line := range []string{"truncated", "bad,server,user,host,1,2,QUERY,db,secret,0", "20260101 00:00:00,s,u,h,1,2,QUERY,db,secret,err"} {
		s := NewAuditScanner(strings.NewReader(line))
		if s.Scan() || s.Err() == nil || strings.Contains(s.Err().Error(), "secret") {
			t.Fatal(s.Err())
		}
	}
}

func TestRDS84(t *testing.T) {
	const query = `'SELECT \'a,b\', \'it\'\'s\',\n 42'`
	s := NewAuditScanner(strings.NewReader("20261221 08:55:31,ip-10,user,host,27,0,CONNECT,,,0,SSL\n20261221 08:55:31,ip-10,user,host,27,51,QUERY,," + query + ",0,,\n"))
	if !s.Scan() || s.Entry().ExtraFields != "SSL" {
		t.Fatal(s.Entry(), s.Err())
	}
	if !s.Scan() || s.Entry().Object != query || s.Entry().ExtraFields != "," || s.Entry().ReturnCode != 0 {
		t.Fatal(s.Entry(), s.Err())
	}
}

func TestAuroraExtraFields(t *testing.T) {
	for _, tc := range []struct{ line, object, extra string }{
		{"1767225600123456,h,u,host,1,2,QUERY,db,'SELECT \\'a\\',1',0,SSL", `'SELECT \'a\',1'`, "SSL"},
		{"1767225600123456,h,u,host,1,2,QUERY,db,'SELECT 1,2',0", "'SELECT 1,2'", ""},
		// Without a closing quote Aurora keeps the previous last-comma rule.
		{"1767225600123456,h,u,host,1,2,QUERY,db,'truncated,0", "'truncated", ""},
		{"1767225600123456,h,u,host,1,2,READ,db,tbl,0", "tbl", ""},
		{"1767225600123456,h,u,host,1,2,CONNECT,db,,0,SSL", "", "SSL"},
		{"1767225600123456,h,u,host,1,2,READ,db,tbl,0,SSL", "tbl", "SSL"},
		{"20261221 08:55:31,h,u,host,1,2,QUERY,db,,0,SSL", "", "SSL"},
		{"20261221 08:55:31,h,u,host,1,2,QUERY,db,,0,", "", ""},
	} {
		e, ok := parseAudit(tc.line, nil)
		if !ok || e.Object != tc.object || e.ExtraFields != tc.extra || e.ReturnCode != 0 {
			t.Fatalf("%q: %+v", tc.line, e)
		}
	}
	if _, ok := parseAudit("20260101 00:00:00,h,u,host,1,2,QUERY,db,'unterminated,0", nil); ok {
		t.Fatal("accepted unterminated RDS query")
	}
}

func TestAuditSkipInvalid(t *testing.T) {
	s := NewAuditScanner(strings.NewReader("broken secret\n\n20260101 00:00:00,h,u,host,1,2,FAILED_CONNECT,,,1045\nbad\n"))
	s.SkipInvalid = true
	if !s.Scan() || s.Line() != 3 || s.Entry().ReturnCode != 1045 || s.Entry().Operation != "FAILED_CONNECT" || s.Scan() || s.Err() != nil || s.Skipped() != 2 {
		t.Fatal(s.Entry(), s.Line(), s.Skipped(), s.Err())
	}
}

func TestAuditLongLine(t *testing.T) {
	defer func(v int) { maxRecord = v }(maxRecord)
	maxRecord = 1 << 10
	s := NewAuditScanner(strings.NewReader("\n" + strings.Repeat("x", 2<<10)))
	if s.Scan() || s.Err() == nil || !strings.Contains(s.Err().Error(), "line 2:") {
		t.Fatal(s.Err())
	}
}

func TestAuditLocation(t *testing.T) {
	berlin := time.FixedZone("+01:00", 3600)
	s := NewAuditScanner(strings.NewReader("\ufeff20260101 12:00:00,h,u,host,1,2,CONNECT,,,0\n   \n1767225600123456,h,u,host,1,2,CONNECT,,,0\n"))
	s.Location = berlin
	if !s.Scan() || s.Entry().Timestamp.Location() != time.UTC || !s.Entry().Timestamp.Equal(time.Date(2026, 1, 1, 11, 0, 0, 0, time.UTC)) {
		t.Fatal(s.Entry(), s.Err())
	}
	// Aurora's Unix microseconds are absolute.
	if !s.Scan() || s.Line() != 3 || !s.Entry().Timestamp.Equal(time.UnixMicro(1767225600123456)) {
		t.Fatal(s.Entry(), s.Err())
	}
	s.Reset(strings.NewReader("20260102 12:00:00,h,u,host,9,0,DISCONNECT,,,0\n"))
	if !s.Scan() || s.Line() != 1 || s.Entry().ConnectionID != 9 || s.Entry().Operation != "DISCONNECT" || s.Scan() || s.Err() != nil {
		t.Fatal(s.Entry(), s.Line(), s.Err())
	}
}

func TestEnterpriseAuditJSON(t *testing.T) {
	const log = `[
{"timestamp":"2026-01-01 03:04:05","id":0,"class":"connection","event":"connect","connection_id":42,"account":{"user":"app","host":"10.0.0.1"},"login":{"user":"app","os":"linux","ip":"10.0.0.1","proxy":""},"connection_data":{"connection_type":"ssl","status":0,"db":"shop"}},
{"timestamp":"2026-01-01 03:04:06","id":1,"class":"general","event":"status","connection_id":42,"account":{"user":"app","host":"10.0.0.1"},"login":{"user":"app","os":"","ip":"10.0.0.1","proxy":"prox"},"general_data":{"command":"Query","sql_command":"select","query":"SELECT * FROM orders","status":0}},
{"timestamp":"2026-01-01 03:04:07","id":2,"class":"table_access","event":"read","connection_id":42,"account":{"user":"app","host":"10.0.0.1"},"table_access_data":{"db":"shop","table":"orders","sql_command":"select"}}
]`
	s := NewAuditScanner(strings.NewReader(log))
	var got []AuditEntry
	var lines []int64
	for s.Scan() {
		got = append(got, s.Entry())
		lines = append(lines, s.Line())
	}
	if s.Err() != nil || len(got) != 3 {
		t.Fatalf("len=%d err=%v", len(got), s.Err())
	}
	if lines[0] != 2 || lines[1] != 3 || lines[2] != 4 {
		t.Fatalf("lines=%v", lines)
	}
	if e := got[0]; e.Class != "connection" || e.Operation != "connect" || e.ConnectionID != 42 || e.Username != "app" || e.Host != "10.0.0.1" || e.IP != "10.0.0.1" || e.OSUser != "linux" || e.Database != "shop" || e.ExtraFields != "ssl" || e.Timestamp.Location() != time.UTC {
		t.Fatalf("%+v", e)
	}
	if e := got[1]; e.Class != "general" || e.SQLCommand != "select" || e.Object != "SELECT * FROM orders" || e.ProxyUser != "prox" || e.QueryID != 1 {
		t.Fatalf("%+v", e)
	}
	if e := got[2]; e.Class != "table_access" || e.Operation != "read" || e.Database != "shop" || e.Object != "orders" {
		t.Fatalf("%+v", e)
	}
	for _, trunc := range []string{
		"[\n" + `{"timestamp":"2026-01-01 03:04:05","id":0,"class":"audit","event":"startup","connection_id":0}` + "\n",
		"[\n" + `{"timestamp":"2026-01-01 03:04:05","id":0,"class":"audit","event":"startup","connection_id":0},` + "\n",
	} {
		s.Reset(strings.NewReader(trunc))
		if !s.Scan() || s.Entry().Operation != "startup" || s.Scan() || s.Err() != nil {
			t.Fatalf("truncated array %q: %+v %v", trunc, s.Entry(), s.Err())
		}
	}
	s.Reset(strings.NewReader("[\n" + `{"timestamp":"2026-01-01 03:04:05","id":0,"class":"audit","event":"startup","connection_id":0},` + "\n{\"timestamp\":"))
	if !s.Scan() || s.Scan() || s.Err() == nil {
		t.Fatalf("mid-object truncation accepted: %v", s.Err())
	}
}

func TestPerconaAuditJSON(t *testing.T) {
	const log = `{"audit_record":{"name":"Query","record":"13149_2026-01-01T00:00:00","timestamp":"2026-01-01T03:04:05 UTC","command_class":"select","connection_id":"7","status":0,"sqltext":"SELECT 1","user":"root[root] @ localhost []","host":"localhost","os_user":"ubuntu","ip":"127.0.0.1","db":"shop"}}` + "\n" +
		"broken\n" +
		`{"audit_record":{"name":"Quit","record":"13150_2026-01-01T00:00:00","timestamp":"2026-01-01T03:04:06 UTC","connection_id":"7","status":0,"user":"root"}}` + "\n"
	s := NewAuditScanner(strings.NewReader(log))
	s.SkipInvalid = true
	var got []AuditEntry
	for s.Scan() {
		got = append(got, s.Entry())
	}
	if s.Err() != nil || len(got) != 2 || s.Skipped() != 1 {
		t.Fatalf("got=%d skipped=%d err=%v", len(got), s.Skipped(), s.Err())
	}
	if e := got[0]; e.Operation != "Query" || e.QueryID != 13149 || e.ConnectionID != 7 || e.SQLCommand != "select" || e.Object != "SELECT 1" || e.OSUser != "ubuntu" || e.IP != "127.0.0.1" || e.Database != "shop" {
		t.Fatalf("%+v", e)
	}
}

func TestEnterpriseAndPerconaAuditXML(t *testing.T) {
	const oldXML = `<?xml version="1.0" encoding="utf-8"?>
<AUDIT>
<AUDIT_RECORD NAME="Query" RECORD="5_2026-01-01T00:00:00" TIMESTAMP="2026-01-01T03:04:05Z" COMMAND_CLASS="create_table" CONNECTION_ID="11" STATUS="0" SQLTEXT="CREATE TABLE t (id INT)" USER="admin" HOST="localhost" IP="10.0.0.2" DB="app"/>
</AUDIT>
`
	s := NewAuditScanner(strings.NewReader(oldXML))
	if !s.Scan() || s.Line() != 3 || s.Entry().Operation != "Query" || s.Entry().QueryID != 5 || s.Entry().ConnectionID != 11 || s.Entry().SQLCommand != "create_table" || s.Entry().Object != "CREATE TABLE t (id INT)" || s.Entry().IP != "10.0.0.2" || s.Entry().Database != "app" || s.Scan() || s.Err() != nil {
		t.Fatalf("old XML: %+v line=%d err=%v", s.Entry(), s.Line(), s.Err())
	}

	const newXML = `<AUDIT>
<AUDIT_RECORD>
  <NAME>Connect</NAME>
  <RECORD_ID>9_2026-01-01T00:00:00</RECORD_ID>
  <TIMESTAMP>2026-01-01T03:04:05 UTC</TIMESTAMP>
  <CONNECTION_ID>12</CONNECTION_ID>
  <STATUS>1045</STATUS>
  <USER>bob</USER>
  <HOST>10.0.0.5</HOST>
  <OS_USER>ec2-user</OS_USER>
  <DB>prod</DB>
</AUDIT_RECORD>
</AUDIT>`
	s.Reset(strings.NewReader(newXML))
	if !s.Scan() || s.Line() != 2 || s.Entry().Operation != "Connect" || s.Entry().QueryID != 9 || s.Entry().ReturnCode != 1045 || s.Entry().Username != "bob" || s.Entry().OSUser != "ec2-user" || s.Entry().Database != "prod" || s.Scan() || s.Err() != nil {
		t.Fatalf("new XML: %+v line=%d err=%v", s.Entry(), s.Line(), s.Err())
	}
}

func TestRDSQuotedQueryTruncation(t *testing.T) {
	const head = "20261221 08:55:31,h,u,host,1,2,QUERY,db,"
	const valid = `'SELECT 1\\',0,SSL`
	for _, cut := range []string{`',0`, `'SELECT \'a\',0`, `'SELECT \'a\',1,more`} {
		got, lines, s := scanAudit(head+cut+"\n"+head+valid+"\n", skipInvalid)
		if s.Err() != nil || len(got) != 1 || s.Skipped() != 1 || lines[0] != 2 || got[0].Object != `'SELECT 1\\'` {
			t.Errorf("%q: %v %+v %v", cut, lines, got, s.Err())
		}
	}
}

func TestSyslogAuditRFC5424(t *testing.T) {
	const log = `<14>1 2026-07-18T03:10:56Z db1 mysql-server_auditing 1234 - - db1,alice,localhost,5,9,QUERY,app,'SELECT 1',0
<14>1 2026-07-18T03:10:57Z db1 sshd 99 - - Accepted publickey
<14>1 2026-07-18T03:10:58Z db1 percona-audit 1234 - [meta k="a\]b"] ` + "\xef\xbb\xbf" + `{"audit_record":{"name":"Query","timestamp":"2026-07-18T03:10:58Z","sqltext":"SELECT 2"}}
`
	got, lines, s := scanAudit(log, nil)
	if s.Err() != nil || len(got) != 2 || s.Unrelated() != 1 || s.Skipped() != 1 {
		t.Fatalf("got=%+v lines=%v unrelated=%d skipped=%d err=%v", got, lines, s.Unrelated(), s.Skipped(), s.Err())
	}
	if lines[0] != 1 || got[0].Username != "alice" || got[0].Object != "'SELECT 1'" ||
		lines[1] != 3 || got[1].Operation != "Query" || got[1].Object != "SELECT 2" {
		t.Errorf("unexpected entries: %+v lines=%v", got, lines)
	}
}
