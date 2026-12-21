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
