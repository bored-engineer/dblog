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
		t.Fatal(s.Entry(), s.Error())
	}
	if !s.Scan() || s.Entry() != (AuditEntry{ts.Add(123456 * time.Microsecond), "db", "bob", "remote", 321, 456, "QUERY", "test", sql, "", 1064}) {
		t.Fatal(s.Entry(), s.Error())
	}
	if s.Scan() || s.Error() != nil {
		t.Fatal(s.Error())
	}
}

func TestAuditInvalid(t *testing.T) {
	for _, line := range []string{"truncated", "bad,server,user,host,1,2,QUERY,db,secret,0", "20260101 00:00:00,s,u,h,1,2,QUERY,db,secret,err"} {
		s := NewAuditScanner(strings.NewReader(line))
		if s.Scan() || s.Error() == nil || strings.Contains(s.Error().Error(), "secret") {
			t.Fatal(s.Error())
		}
	}
}

func TestRDS84(t *testing.T) {
	const query = `'SELECT \'a,b\', \'it\'\'s\',\n 42'`
	s := NewAuditScanner(strings.NewReader("20261221 08:55:31,ip-10,user,host,27,0,CONNECT,,,0,SSL\n20261221 08:55:31,ip-10,user,host,27,51,QUERY,," + query + ",0,,\n"))
	if !s.Scan() || s.Entry().ExtraFields != "SSL" {
		t.Fatal(s.Entry(), s.Error())
	}
	if !s.Scan() || s.Entry().Object != query || s.Entry().ExtraFields != "," || s.Entry().ReturnCode != 0 {
		t.Fatal(s.Entry(), s.Error())
	}
}

func TestAuroraExtraFields(t *testing.T) {
	for _, tc := range []struct{ line, object, extra string }{
		{"1767225600123456,h,u,host,1,2,QUERY,db,'SELECT \\'a\\',1',0,SSL", `'SELECT \'a\',1'`, "SSL"},
		{"1767225600123456,h,u,host,1,2,QUERY,db,'SELECT 1,2',0", "'SELECT 1,2'", ""},
		// Without a closing quote Aurora keeps the previous last-comma rule.
		{"1767225600123456,h,u,host,1,2,QUERY,db,'truncated,0", "'truncated", ""},
		{"1767225600123456,h,u,host,1,2,READ,db,tbl,0", "tbl", ""},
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
	if s.Scan() || s.Err() == nil || !strings.Contains(s.Err().Error(), "line 2:") || s.Error() != s.Err() {
		t.Fatal(s.Err())
	}
}

func TestAuditLocation(t *testing.T) {
	berlin := time.FixedZone("+01:00", 3600)
	s := NewAuditScanner(strings.NewReader("20260101 12:00:00,h,u,host,1,2,CONNECT,,,0\n1767225600123456,h,u,host,1,2,CONNECT,,,0\n"))
	s.Location = berlin
	if !s.Scan() || !s.Entry().Timestamp.Equal(time.Date(2026, 1, 1, 11, 0, 0, 0, time.UTC)) {
		t.Fatal(s.Entry(), s.Err())
	}
	// Aurora's Unix microseconds are absolute.
	if !s.Scan() || !s.Entry().Timestamp.Equal(time.UnixMicro(1767225600123456)) {
		t.Fatal(s.Entry(), s.Err())
	}
}
