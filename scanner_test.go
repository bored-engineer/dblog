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

func scanAll(t *testing.T, stream, in string) ([]Entry, []int64, *Scanner) {
	t.Helper()
	s := NewScanner(strings.NewReader(in), stream)
	var entries []Entry
	var lines []int64
	for s.Scan() {
		entries = append(entries, s.Entry())
		lines = append(lines, s.Line())
	}
	return entries, lines, s
}

func TestUnsupportedStream(t *testing.T) {
	s := NewScanner(strings.NewReader("x"), "bogus")
	if s.Scan() || s.Err() == nil || !strings.Contains(s.Err().Error(), "bogus") || s.Error() != s.Err() {
		t.Fatal(s.Err())
	}
}

func TestInvalidTimestampIsContinuation(t *testing.T) {
	entries, lines, s := scanAll(t, ErrorLog, "\n2026-01-01T00:00:00Z 1 [Note] a\n2026-13-01T00:00:00Z 1 [Note] b\n2026-01-02T00:00:00Z 1 [Note] c\n")
	if s.Err() != nil || len(entries) != 2 || entries[0].Message != "a\n2026-13-01T00:00:00Z 1 [Note] b" || entries[1].Message != "c" || lines[0] != 2 || lines[1] != 4 {
		t.Fatal(entries, lines, s.Err())
	}
}

func TestLongLine(t *testing.T) {
	defer func(v int) { maxRecord = v }(maxRecord)
	maxRecord = 1 << 10
	_, _, s := scanAll(t, ErrorLog, "2026-01-01T00:00:00Z 1 [Note] a\n"+strings.Repeat("x", 2<<10)+"\n")
	if s.Err() == nil || !strings.Contains(s.Err().Error(), "line 2:") || !strings.Contains(s.Err().Error(), "too long") {
		t.Fatal(s.Err())
	}
}

func TestRecordLimit(t *testing.T) {
	defer func(v int) { maxRecord = v }(maxRecord)
	maxRecord = 1 << 20
	line := strings.Repeat("x", 600<<10)
	entries, _, s := scanAll(t, ErrorLog, "2026-01-01T00:00:00Z 1 [Note] a\n"+line+"\n"+line+"\n")
	if len(entries) != 0 || s.Err() == nil || !strings.Contains(s.Err().Error(), "line 3:") || !strings.Contains(s.Err().Error(), "starting at line 1") {
		t.Fatal(s.Err())
	}
}

func TestCRLF(t *testing.T) {
	entries, _, s := scanAll(t, GeneralLog, "2026-01-01T00:00:00Z\t 1 Query\tSELECT\r\n 1\r\n2026-01-01T00:00:01Z\t 1 Quit\t\r\n")
	if s.Err() != nil || len(entries) != 2 || entries[0].Message != "SELECT\n 1" || entries[0].Raw != "2026-01-01T00:00:00Z\t 1 Query\tSELECT\n 1" || entries[1].Command != "Quit" {
		t.Fatalf("%+v %v", entries, s.Err())
	}
}

func TestErrorLogVariants(t *testing.T) {
	entries, _, s := scanAll(t, ErrorLog, "2026-01-01T00:00:00Z 1 [Note] [Entrypoint] hello\n"+
		"2026-01-01T00:00:01.000000Z mysqld_safe Logging to '/var/log/mysqld.log'.\n"+
		"2026-01-01T00:00:02Z 2 [ERROR] [MY-012345] no component\n")
	if s.Err() != nil || len(entries) != 3 {
		t.Fatal(entries, s.Err())
	}
	if e := entries[0]; e.Component != "" || e.Message != "[Entrypoint] hello" || e.Severity != "Note" {
		t.Fatalf("%+v", e)
	}
	if e := entries[1]; e.Component != "mysqld_safe" || e.Message != "Logging to '/var/log/mysqld.log'." || e.ThreadID != "" || e.Timestamp.Second() != 1 {
		t.Fatalf("%+v", e)
	}
	if e := entries[2]; e.Code != "MY-012345" || e.Component != "" || e.Message != "no component" {
		t.Fatalf("%+v", e)
	}
	if !s.Matched() {
		t.Fatal("last record not matched")
	}
}

const restartBanner = "/rdsdbbin/mysql/bin/mysqld, Version: 8.0.40 (Source distribution). started with:\nTcp port: 3306  Unix socket: /tmp/mysql.sock\nTime                 Id Command    Argument"

func TestRestartBanner(t *testing.T) {
	entries, lines, s := scanAll(t, SlowLog, "# Time: 2026-01-01T00:00:00Z\n# Query_time: 1.0  Lock_time: 0.0 Rows_sent: 1  Rows_examined: 1\nSET timestamp=1;\nSELECT 1;\n"+
		restartBanner+"\n# Time: 2026-01-01T00:00:01Z\nSET timestamp=1;\nSELECT 2;\n")
	if s.Err() != nil || len(entries) != 3 || entries[0].Message != "SELECT 1;" || entries[1].Raw != restartBanner || !entries[1].Timestamp.IsZero() || entries[1].Message != "" || entries[2].Message != "SELECT 2;" || lines[1] != 5 || lines[2] != 8 {
		t.Fatalf("%+v %v %v", entries, lines, s.Err())
	}
	entries, _, s = scanAll(t, GeneralLog, restartBanner+"\n2026-01-01T00:00:00Z\t 1 Query\tSELECT 1\n"+restartBanner+"\n")
	if s.Err() != nil || len(entries) != 3 || entries[1].Message != "SELECT 1" || entries[2].Raw != restartBanner || !s.Matched() {
		t.Fatalf("%+v %v", entries, s.Err())
	}
}

func TestUnrecognizedNotMatched(t *testing.T) {
	_, _, s := scanAll(t, SlowLog, "garbage\nmore\n")
	if s.Err() != nil || s.Matched() || s.Line() != 1 {
		t.Fatal(s.Err(), s.Matched())
	}
}

func TestSlowLogDetails(t *testing.T) {
	const in = "# Time: 2026-01-01T00:00:00Z\n# User@Host: a[a] @ h []  Id: 5\n" +
		"# Query_time: 1.5  Lock_time: 0.25 Rows_sent: 1  Rows_examined: 2 Thread_id: 99 Errno: 1064 Killed: 0 Bytes_received: 10 Bytes_sent: 20 Read_first: 0 Created_tmp_tables: 3 Created_tmp_disk_tables: 1 Start: 2026-01-01T00:00:00.100000Z End: 2026-01-01T00:00:01.600000Z\n" +
		"use `my``db`;\nSET timestamp=1;\nSELECT 1;\n" +
		"# Time: 2026-01-01T00:00:01Z\n# User@Host: a[a] @ h []  Id: 5\n# Query_time: 0.5  Lock_time: 0.0 Rows_sent: 0  Rows_examined: 0\nSET timestamp=1;\n# administrator command: Ping;\n" +
		"# Time: 2026-01-01T00:00:02Z\n# Query_time: abc  Lock_time: -1 Rows_sent: x  Rows_examined: 99999999999999999999 Thread_id: 7\nuse db;\n"
	entries, _, s := scanAll(t, SlowLog, in)
	if s.Err() != nil || len(entries) != 3 {
		t.Fatal(entries, s.Err())
	}
	e := entries[0]
	if e.Database != "my`db" || e.Message != "SELECT 1;" || e.ThreadID != "5" || *e.QueryTimeUS != 1500000 || *e.LockTimeUS != 250000 ||
		*e.Errno != 1064 || *e.Killed != 0 || *e.BytesReceived != 10 || *e.BytesSent != 20 || *e.CreatedTmpTables != 3 || *e.CreatedTmpDiskTables != 1 ||
		e.StartTime.Nanosecond() != 100000000 || e.EndTime.Second() != 1 {
		t.Fatalf("%+v", e)
	}
	if e := entries[1]; e.Command != "Ping" || e.Message != "" || *e.QueryTimeUS != 500000 || e.Errno != nil {
		t.Fatalf("%+v", e)
	}
	// Unparseable values stay nil; a "use" line not followed by SET timestamp is the query.
	if e := entries[2]; e.QueryTimeUS != nil || e.LockTimeUS != nil || e.RowsSent != nil || e.RowsExamined != nil || e.ThreadID != "7" || e.Message != "use db;" || e.Database != "" {
		t.Fatalf("%+v", e)
	}
}
