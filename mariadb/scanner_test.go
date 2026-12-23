package mariadb

import (
	"strings"
	"testing"
	"time"
)

func TestErrorLog(t *testing.T) {
	raw := "2026-01-01T03:04:05.123456Z 0 [Warning] [MY-010068] [Server] test\nmore detail"
	s := NewScanner(strings.NewReader(raw+"\n2026-01-01T03:04:06Z 17 [Note] done\n"), ErrorLog)
	if !s.Scan() {
		t.Fatal(s.Err())
	}
	e := s.Entry()
	if e.Raw != raw || e.Component != "Server" || e.Severity != "Warning" || e.Code != "MY-010068" || e.ThreadID != "0" || e.Message != "test\nmore detail" || e.Timestamp.Nanosecond() != 123456000 {
		t.Fatal(e)
	}
	if !s.Scan() || s.Entry().Message != "done" || s.Scan() || s.Err() != nil {
		t.Fatal(s.Entry(), s.Err())
	}
}

func TestGeneralLog(t *testing.T) {
	s := NewScanner(strings.NewReader("Time                 Id Command    Argument\n2026-01-01T03:04:05+02:00\t  42 Query\tSELECT\n  1\n2026-01-01T03:04:06Z\t  42 Quit\t\n"), GeneralLog)
	if !s.Scan() {
		t.Fatal(s.Err())
	}
	e := s.Entry()
	if e.Command != "Query" || e.ThreadID != "42" || e.Message != "SELECT\n  1" || e.Timestamp.Location() != time.UTC || e.Timestamp.Hour() != 1 || s.Line() != 2 || s.Skipped() != 0 {
		t.Fatal(e, s.Line(), s.Skipped())
	}
	if !s.Scan() || s.Entry().Command != "Quit" || s.Scan() || s.Err() != nil {
		t.Fatal(s.Entry(), s.Err())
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
			t.Fatal(s.Err())
		}
		e := s.Entry()
		if e.Timestamp.Nanosecond() != int(500*time.Millisecond) || e.ThreadID != "123" || e.UserHost != "test[test] @ localhost []" || e.Message != "SELECT\n  1;" || *e.QueryTimeUS != 2100001 || *e.LockTimeUS != 0 || *e.RowsSent != 0 || *e.RowsExamined != 42 {
			t.Fatal(e)
		}
	}
	if s.Scan() || s.Err() != nil {
		t.Fatal(s.Err())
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
	if s.Scan() || s.Err() == nil || !strings.Contains(s.Err().Error(), "bogus") {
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
		"2026-01-01T00:00:02Z 2 [ERROR] [MY-012345] no component\n"+
		"2026-01-01T00:00:03.000000Z mariadbd-safe Starting mariadbd daemon\n"+
		"2026-01-01T00:00:04.000000Z 0x7f971c063700  InnoDB: Assertion failure\n")
	if s.Err() != nil || len(entries) != 5 {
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
	if e := entries[3]; e.Component != "mariadbd-safe" || e.Message != "Starting mariadbd daemon" {
		t.Fatalf("%+v", e)
	}
	if e := entries[4]; e.ThreadID != "0x7f971c063700" || e.Message != "InnoDB: Assertion failure" {
		t.Fatalf("%+v", e)
	}
	if s.Skipped() != 0 {
		t.Fatalf("skipped %d lines", s.Skipped())
	}
}

const restartBanner = "/rdsdbbin/mysql/bin/mysqld, Version: 8.0.40 (Source distribution). started with:\nTcp port: 3306  Unix socket: /tmp/mysql.sock\nTime                 Id Command    Argument"

func TestRestartBanner(t *testing.T) {
	entries, lines, s := scanAll(t, SlowLog, "# Time: 2026-01-01T00:00:00Z\n# Query_time: 1.0  Lock_time: 0.0 Rows_sent: 1  Rows_examined: 1\nSET timestamp=1;\nSELECT 1;\n"+
		restartBanner+"\n# Time: 2026-01-01T00:00:01Z\nSET timestamp=1;\nSELECT 2;\n")
	if s.Err() != nil || s.Skipped() != 0 || len(entries) != 2 || entries[0].Message != "SELECT 1;" || entries[1].Message != "SELECT 2;" || lines[0] != 1 || lines[1] != 8 {
		t.Fatalf("%+v %v skipped=%d err=%v", entries, lines, s.Skipped(), s.Err())
	}
	entries, lines, s = scanAll(t, GeneralLog, restartBanner+"\n2026-01-01T00:00:00Z\t 1 Query\tSELECT 1\n"+restartBanner+"\n")
	if s.Err() != nil || s.Skipped() != 0 || len(entries) != 1 || entries[0].Message != "SELECT 1" || lines[0] != 4 {
		t.Fatalf("%+v %v skipped=%d err=%v", entries, lines, s.Skipped(), s.Err())
	}
}

func TestUnrecognizedLinesSkipped(t *testing.T) {
	entries, _, s := scanAll(t, SlowLog, "garbage\nmore\n")
	if s.Err() != nil || len(entries) != 0 || s.Skipped() != 2 {
		t.Fatalf("entries=%+v skipped=%d err=%v", entries, s.Skipped(), s.Err())
	}
	entries, lines, s := scanAll(t, ErrorLog, "noise 1\nnoise 2\n2026-01-01T00:00:00Z 1 [Note] ok\n")
	if s.Err() != nil || len(entries) != 1 || lines[0] != 3 || entries[0].Message != "ok" || s.Skipped() != 2 {
		t.Fatalf("entries=%+v lines=%v skipped=%d err=%v", entries, lines, s.Skipped(), s.Err())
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

func scanIn(t *testing.T, stream string, loc *time.Location, in string) ([]Entry, []int64, *Scanner) {
	t.Helper()
	s := NewScanner(strings.NewReader(in), stream)
	s.Location = loc
	var entries []Entry
	var lines []int64
	for s.Scan() {
		entries = append(entries, s.Entry())
		lines = append(lines, s.Line())
	}
	if s.Err() != nil {
		t.Fatal(s.Err())
	}
	return entries, lines, s
}

func TestLegacyErrorLog(t *testing.T) {
	const in = "2016-01-01 12:00:00 1234 [Note] Plugin 'FEDERATED' is disabled.\n" +
		"2016-01-01 12:00:01 7f8b5c3fe700 InnoDB: Error: page 7\nInnoDB: continued\n" +
		"160101  2:03:04 [ERROR] old style\n" +
		"160101 12:03:05 mysqld_safe Starting mysqld daemon\n" +
		"2026-01-01 00:00:00.123456 0 [Warning] MariaDB with fraction\n" +
		"2016-13-01 12:00:00 1 [Note] impossible date stays continuation\n" +
		"160101 12:03:06 InnoDB: no thread\n"
	ny, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Skip(err)
	}
	for _, loc := range []*time.Location{nil, ny} {
		entries, lines, _ := scanIn(t, ErrorLog, loc, in)
		if len(entries) != 6 || lines[2] != 4 || lines[5] != 8 {
			t.Fatalf("%+v %v", entries, lines)
		}
		want := time.UTC
		if loc != nil {
			want = loc
		}
		if e := entries[0]; !e.Timestamp.Equal(time.Date(2016, 1, 1, 12, 0, 0, 0, want)) || e.ThreadID != "1234" || e.Severity != "Note" || e.Code != "" || e.Component != "" || e.Message != "Plugin 'FEDERATED' is disabled." {
			t.Fatalf("%+v", e)
		}
		if e := entries[1]; e.ThreadID != "7f8b5c3fe700" || e.Severity != "" || e.Message != "InnoDB: Error: page 7\nInnoDB: continued" {
			t.Fatalf("%+v", e)
		}
		if e := entries[2]; !e.Timestamp.Equal(time.Date(2016, 1, 1, 2, 3, 4, 0, want)) || e.ThreadID != "" || e.Severity != "ERROR" || e.Message != "old style" {
			t.Fatalf("%+v", e)
		}
		if e := entries[3]; e.Component != "mysqld_safe" || e.Message != "Starting mysqld daemon" || e.Timestamp.Location() != time.UTC || e.Timestamp.In(want).Hour() != 12 {
			t.Fatalf("%+v", e)
		}
		if e := entries[4]; e.Timestamp.Nanosecond() != 123456000 || e.Severity != "Warning" || !strings.HasSuffix(e.Message, "fraction\n2016-13-01 12:00:00 1 [Note] impossible date stays continuation") {
			t.Fatalf("%+v", e)
		}
		if e := entries[5]; e.ThreadID != "" || e.Message != "InnoDB: no thread" {
			t.Fatalf("%+v", e)
		}
	}
	// RFC 3339 timestamps keep their own offset whatever the Location.
	entries, _, _ := scanIn(t, ErrorLog, ny, "2026-01-01T00:00:00Z 1 [Note] a\n")
	if !entries[0].Timestamp.Equal(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatal(entries[0].Timestamp)
	}
}

func TestLegacySlowLog(t *testing.T) {
	// MySQL 5.6 and MariaDB write "# Time:" only when the second changes.
	const in = "# User@Host: early[early] @ h []  Id: 1\n# Query_time: 1.0  Lock_time: 0.0 Rows_sent: 1  Rows_examined: 1\nSET timestamp=1451649599;\nSELECT 0;\n" +
		"# Time: 160101 12:00:00\n# User@Host: a[a] @ h []  Id: 5\n# Query_time: 1.0  Lock_time: 0.0 Rows_sent: 1  Rows_examined: 1\nSET timestamp=1451649600;\nSELECT 1;\n" +
		"# User@Host: b[b] @ h []  Id: 6\n# Query_time: 2.0  Lock_time: 0.0 Rows_sent: 1  Rows_examined: 1\nSET timestamp=1451649600;\nSELECT 2;\n" +
		"# Time: 160101  2:00:01\n" +
		"# User@Host: c[c] @ h []\n# Thread_id: 9  Schema: shop  QC_hit: No\n# Query_time: 0.5  Lock_time: 0.1  Rows_sent: 2  Rows_examined: 3\n# Rows_affected: 0  Bytes_sent: 99\nuse shop;\nSET timestamp=1451613601;\nSELECT 3;\n" +
		"# User@Host: d[d] @ h []\n# Thread_id: 10  Schema:  QC_hit: Yes\n# Query_time: 0.0  Lock_time: 0.0  Rows_sent: 0  Rows_examined: 0\nSET timestamp=1451613601;\nSELECT 4;\n"
	tokyo := time.FixedZone("+09:00", 9*3600)
	entries, lines, s := scanIn(t, SlowLog, tokyo, in)
	if len(entries) != 5 || s.Skipped() != 0 || lines[0] != 1 || lines[1] != 5 || lines[2] != 10 || lines[3] != 14 || lines[4] != 22 {
		t.Fatalf("%+v %v", entries, lines)
	}
	if e := entries[0]; !e.Timestamp.Equal(time.Unix(1451649599, 0)) || e.UserHost != "early[early] @ h []" || e.Message != "SELECT 0;" {
		t.Fatalf("first record falls back to SET timestamp: %+v", e)
	}
	noon := time.Date(2016, 1, 1, 12, 0, 0, 0, tokyo)
	if e := entries[1]; !e.Timestamp.Equal(noon) || e.ThreadID != "5" || e.Message != "SELECT 1;" {
		t.Fatalf("%+v", e)
	}
	if e := entries[2]; !e.Timestamp.Equal(noon) || e.ThreadID != "6" || *e.QueryTimeUS != 2000000 || e.Message != "SELECT 2;" || !strings.HasPrefix(e.Raw, "# User@Host: b") {
		t.Fatalf("%+v", e)
	}
	two := time.Date(2016, 1, 1, 2, 0, 1, 0, tokyo)
	if e := entries[3]; !e.Timestamp.Equal(two) || e.UserHost != "c[c] @ h []" || e.ThreadID != "9" || e.Database != "shop" || *e.QueryTimeUS != 500000 || *e.LockTimeUS != 100000 || *e.RowsSent != 2 || *e.BytesSent != 99 || e.Message != "SELECT 3;" {
		t.Fatalf("%+v", e)
	}
	if e := entries[4]; !e.Timestamp.Equal(two) || e.ThreadID != "10" || e.Database != "" || *e.RowsExamined != 0 || e.Message != "SELECT 4;" {
		t.Fatalf("%+v", e)
	}
	// MySQL 8.0 writes "# Time:" for every record, so User@Host never splits it.
	entries, _, _ = scanIn(t, SlowLog, nil, "# Time: 2026-01-01T00:00:00Z\n# User@Host: a[a] @ h []  Id: 5\n# Query_time: 1.0  Lock_time: 0.0 Rows_sent: 1  Rows_examined: 1\nSELECT 1;\n")
	if len(entries) != 1 || entries[0].ThreadID != "5" {
		t.Fatalf("%+v", entries)
	}
}

func TestDSTFold(t *testing.T) {
	ny, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Skip(err)
	}
	// 01:30 happens twice on 2016-11-06; the first (EDT, -04:00 -> 05:30 UTC) occurrence is used.
	entries, _, _ := scanIn(t, ErrorLog, ny, "2016-11-06 01:30:00 1 [Note] fold\n")
	if entries[0].Timestamp.Location() != time.UTC || !entries[0].Timestamp.Equal(time.Date(2016, 11, 6, 5, 30, 0, 0, time.UTC)) {
		t.Fatal(entries[0].Timestamp)
	}
}

func TestMariaDBHexThreadIDAndSlowStats(t *testing.T) {
	entries, _, _ := scanIn(t, ErrorLog, nil, "\ufeff2026-01-01 12:00:00 0x7f8b5c3fe700 [Note] InnoDB: started\n")
	if len(entries) != 1 || entries[0].ThreadID != "0x7f8b5c3fe700" || entries[0].Severity != "Note" || entries[0].Message != "InnoDB: started" {
		t.Fatalf("%+v", entries)
	}

	const slow = "# Time: 260101 12:00:00\n" +
		"# User@Host: a[a] @ h []\n" +
		"# Thread_id: 4  Schema: test  QC_hit: No\n" +
		"# Query_time: 0.5  Lock_time: 0.1  Rows_sent: 1  Rows_examined: 2\n" +
		"# Tmp_tables: 3  Tmp_disk_tables: 1  Tmp_table_sizes: 4096\n" +
		"# Last_errno: 1213  Killed: 0\n" +
		"SET timestamp=1767268800;\nSELECT 1;\n"
	entries, _, _ = scanIn(t, SlowLog, nil, slow)
	if len(entries) != 1 {
		t.Fatalf("%+v", entries)
	}
	e := entries[0]
	if e.Errno == nil || *e.Errno != 1213 || e.CreatedTmpTables == nil || *e.CreatedTmpTables != 3 || e.CreatedTmpDiskTables == nil || *e.CreatedTmpDiskTables != 1 {
		t.Fatalf("%+v", e)
	}
}

func TestScannerReset(t *testing.T) {
	s := NewScanner(strings.NewReader("2026-01-01T00:00:00Z 1 [Note] first\n"), ErrorLog)
	if !s.Scan() || s.Entry().Message != "first" || s.Scan() || s.Err() != nil {
		t.Fatalf("%+v %v", s.Entry(), s.Err())
	}
	s.Reset(strings.NewReader("2026-01-01T00:00:01Z 2 [Warning] second\n"))
	if !s.Scan() || s.Line() != 1 || s.Entry().Message != "second" || s.Entry().ThreadID != "2" || s.Scan() || s.Err() != nil {
		t.Fatalf("%+v line=%d err=%v", s.Entry(), s.Line(), s.Err())
	}
}

func TestSlowLogExtraSetHeaders(t *testing.T) {
	const in = "# Time: 2026-01-01T00:00:00Z\n" +
		"# User@Host: a[a] @ h []  Id: 5\n" +
		"# Query_time: 1.0  Lock_time: 0.0 Rows_sent: 0  Rows_examined: 1\n" +
		"use shop;\n" +
		"SET last_insert_id=42;\n" +
		"SET insert_id=99;\n" +
		"SET timestamp=1767225600;\n" +
		"INSERT INTO orders VALUES (1);\n" +
		"# User@Host: b[b] @ h []  Id: 6\n" +
		"# Query_time: 0.5  Lock_time: 0.0 Rows_sent: 0  Rows_examined: 0\n" +
		"SET pseudo_thread_id=6;\n" +
		"SET timestamp=1767225600;\n" +
		"SELECT 1;\n"
	entries, _, _ := scanIn(t, SlowLog, nil, in)
	if len(entries) != 2 {
		t.Fatalf("%+v", entries)
	}
	if e := entries[0]; e.Database != "shop" || e.Message != "INSERT INTO orders VALUES (1);" {
		t.Fatalf("%+v", e)
	}
	if e := entries[1]; e.Message != "SELECT 1;" {
		t.Fatalf("%+v", e)
	}
	// Combined comma-separated SET lines (File_query_log::write_slow in sql/log.cc).
	const combined = "# User@Host: a[a] @ h []  Id: 7\n" +
		"# Query_time: 1.0  Lock_time: 0.0 Rows_sent: 0  Rows_examined: 0\n" +
		"use shop;\n" +
		"SET last_insert_id=1,insert_id=42,timestamp=1767225600;\n" +
		"INSERT INTO orders (name) VALUES ('foo');\n"
	entries, _, _ = scanIn(t, SlowLog, nil, combined)
	if len(entries) != 1 || entries[0].Database != "shop" || entries[0].Message != "INSERT INTO orders (name) VALUES ('foo');" || !entries[0].Timestamp.Equal(time.Unix(1767225600, 0).UTC()) {
		t.Fatalf("combined SET: %+v", entries)
	}
	// Out-of-range fallback SET timestamp is ignored rather than producing an unrepresentable year.
	entries, _, _ = scanIn(t, SlowLog, nil, "# User@Host: a[a] @ h []\nSET timestamp=9999999999999999;\nSELECT 1;\n")
	if len(entries) != 1 || !entries[0].Timestamp.IsZero() || entries[0].Message != "SELECT 1;" {
		t.Fatalf("%+v", entries)
	}
}

func TestGeneralLogRepeatedTimes(t *testing.T) {
	const in = "\t\t    1 Connect\tbefore any time\n" +
		"261222  4:09:18\t    4 Query\tA\n261222  4:09:20\t    4 Query\tB\n\t\t    5 Query\tC\nmore\n\t\t    5 Quit\t\n" +
		restartBanner + "\n\t\t    6 Query\tafter flush\n"
	entries, _, _ := scanIn(t, GeneralLog, nil, in)
	at := func(sec int) time.Time { return time.Date(2026, 12, 22, 4, 9, sec, 0, time.UTC) }
	want := []Entry{
		{ThreadID: "1", Command: "Connect", Message: "before any time"},
		{ThreadID: "4", Command: "Query", Message: "A", Timestamp: at(18)},
		{ThreadID: "4", Command: "Query", Message: "B", Timestamp: at(20)},
		{ThreadID: "5", Command: "Query", Message: "C\nmore", Timestamp: at(20)},
		{ThreadID: "5", Command: "Quit", Timestamp: at(20)},
		// FLUSH LOGS writes the banner too. A restarted server stamps its first
		// entry, so an omitted time is the one before the banner.
		{ThreadID: "6", Command: "Query", Message: "after flush", Timestamp: at(20)},
	}
	if len(entries) != len(want) {
		t.Fatalf("%+v", entries)
	}
	for i, e := range entries {
		w := want[i]
		if e.ThreadID != w.ThreadID || e.Command != w.Command || e.Message != w.Message || !e.Timestamp.Equal(w.Timestamp) {
			t.Errorf("%d: got %+v, want %+v", i, e, w)
		}
	}
}

func TestSlowLogManyHeadersIsLinear(t *testing.T) {
	// Quadratic lookahead took minutes on this input.
	in := "# User@Host: a[a] @ h []\n" + strings.Repeat("SET insert_id=1;\n", 200000) + "SET timestamp=1;\nSELECT 1;\n"
	start := time.Now()
	entries, _, _ := scanIn(t, SlowLog, nil, in)
	if len(entries) != 1 || entries[0].Message != "SELECT 1;" {
		t.Fatalf("%d entries", len(entries))
	}
	if d := time.Since(start); d > 20*time.Second {
		t.Fatalf("took %v", d)
	}
}

func TestSlowLogQueryPlan(t *testing.T) {
	entries, _, _ := scanIn(t, SlowLog, nil, "# Time: 260101 12:00:00\n# User@Host: a[a] @ h []\n"+
		"# Thread_id: 4  Schema: test  QC_hit: No\n# Rows_affected: 12  Bytes_sent: 66\n"+
		"# Full_scan: Yes  Full_join: No  Tmp_table: No  Tmp_table_on_disk: No\n"+
		"# Filesort: Yes  Filesort_on_disk: maybe  Merge_passes: 0  Priority_queue: No\nSET timestamp=1;\nSELECT 1;\n")
	if len(entries) != 1 {
		t.Fatal(entries)
	}
	if e := entries[0]; *e.RowsAffected != 12 || *e.BytesSent != 66 || *e.QCHit || !*e.FullScan || *e.FullJoin || !*e.Filesort || e.FilesortOnDisk != nil {
		t.Fatalf("%+v", e)
	}
}

func TestSlowLogFractionalSetTimestampAndYearBounds(t *testing.T) {
	entries, _, _ := scanIn(t, SlowLog, nil, "# User@Host: a[a] @ h []\nuse `shop`;\nSET timestamp=1767225600.679089;\nSELECT 1;\n")
	if len(entries) != 1 {
		t.Fatalf("%+v", entries)
	}
	wantTS := time.Date(2026, 1, 1, 0, 0, 0, 679089000, time.UTC)
	if e := entries[0]; e.Database != "shop" || e.Message != "SELECT 1;" || !e.Timestamp.Equal(wantTS) {
		t.Fatalf("%+v", e)
	}
	// Out-of-range year timestamps are rejected as record starts.
	if _, err := parseStamp("0001-01-01T00:00:00+05:00", nil); err == nil {
		t.Fatal("accepted year-0 UTC timestamp")
	}
	if _, err := parseStamp("9999-12-31T23:59:59-05:00", nil); err == nil {
		t.Fatal("accepted year-10000 UTC timestamp")
	}
	// uint64 last_insert_id and Windows TCP Port startup banner.
	winSlow := "mysqld.exe, Version: 8.4.13 (MySQL Community Server - GPL). started with:\r\n" +
		"TCP Port: 3306, Named Pipe: MySQL\r\n" +
		"Time                 Id Command    Argument\r\n" +
		"# Time: 2026-01-01T00:00:00Z\r\n" +
		"# User@Host: root[root] @ localhost []  Id: 1\r\n" +
		"SET last_insert_id=18446744073709551615,timestamp=1767225600;\r\n" +
		"SELECT 1;\r\n"
	entries, _, s := scanAll(t, SlowLog, winSlow)
	if s.Err() != nil || s.Skipped() != 0 || len(entries) != 1 || entries[0].Message != "SELECT 1;" {
		t.Fatalf("winSlow: entries=%+v skipped=%d err=%v", entries, s.Skipped(), s.Err())
	}
	// Negative SET timestamp is not a server-injected header.
	entries, _, _ = scanIn(t, SlowLog, nil, "# Time: 2026-01-01T00:00:00Z\n# User@Host: a[a] @ h []\nSET timestamp=-1.5;\n")
	if len(entries) != 1 || entries[0].Message != "SET timestamp=-1.5;" {
		t.Fatalf("negative SET timestamp: %+v", entries)
	}
}
