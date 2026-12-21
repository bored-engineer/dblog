package mysqllog

import (
	"strings"
	"testing"
	"time"
)

func TestErrorLog(t *testing.T) {
	raw := "2026-01-01T03:04:05.123456Z 0 [Warning] [MY-010068] [Server] test\nmore detail"
	s := NewScanner(strings.NewReader(raw+"\n2026-01-01T03:04:06Z 17 [Note] done\n"), ErrorLog)
	if !s.Scan() {
		t.Fatal(s.Error())
	}
	e := s.Entry()
	if e.Raw != raw || e.Component != "Server" || e.Severity != "Warning" || e.Code != "MY-010068" || e.ThreadID != "0" || e.Message != "test\nmore detail" || e.Timestamp.Nanosecond() != 123456000 {
		t.Fatal(e)
	}
	if !s.Scan() || s.Entry().Message != "done" || s.Scan() || s.Error() != nil {
		t.Fatal(s.Entry(), s.Error())
	}
}

func TestGeneralLog(t *testing.T) {
	s := NewScanner(strings.NewReader("Time                 Id Command    Argument\n2026-01-01T03:04:05+02:00\t  42 Query\tSELECT\n  1\n2026-01-01T03:04:06Z\t  42 Quit\t\n"), GeneralLog)
	if !s.Scan() || !s.Entry().Timestamp.IsZero() {
		t.Fatal("expected raw header")
	}
	if !s.Scan() {
		t.Fatal(s.Error())
	}
	e := s.Entry()
	if e.Command != "Query" || e.ThreadID != "42" || e.Message != "SELECT\n  1" || e.Timestamp.UTC().Hour() != 1 {
		t.Fatal(e)
	}
	if !s.Scan() || s.Entry().Command != "Quit" || s.Scan() {
		t.Fatal(s.Entry(), s.Error())
	}
}

func TestSlowLog(t *testing.T) {
	const slow = `# Time: 2026-01-01T03:04:05.500000Z
# User@Host: test[test] @ localhost []  Id:  123
# Query_time: 2.100001  Lock_time: 0.000000 Rows_sent: 0  Rows_examined: 42 Thread_id: 123
SET timestamp=1767236645;
SELECT
  1;
`
	s := NewScanner(strings.NewReader(slow+slow), SlowLog)
	for range 2 {
		if !s.Scan() {
			t.Fatal(s.Error())
		}
		e := s.Entry()
		if e.Timestamp.Nanosecond() != int(500*time.Millisecond) || e.ThreadID != "123" || e.UserHost != "test[test] @ localhost []" || e.Message != "SELECT\n  1;" || *e.QueryTimeUS != 2100001 || *e.LockTimeUS != 0 || *e.RowsSent != 0 || *e.RowsExamined != 42 {
			t.Fatal(e)
		}
	}
	if s.Scan() || s.Error() != nil {
		t.Fatal(s.Error())
	}
}
