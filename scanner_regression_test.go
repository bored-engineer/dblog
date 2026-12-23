package mysqllog

import (
	"errors"
	"io"
	"strings"
	"testing"
	"time"
	_ "time/tzdata"
)

func TestShortSlowLog(t *testing.T) {
	const counters = "# Query_time: 0.250000  Lock_time: 0.000001 Rows_sent: 1  Rows_examined: 2\n"
	in := counters + "SET timestamp=1;\nSELECT 1;\n" + counters + "SET last_insert_id=2,timestamp=3;\nSELECT 2;\n"
	entries, lines, s := scanAll(t, SlowLog, in)
	if s.Err() != nil || s.Skipped() != 0 || len(entries) != 2 || lines[1] != 4 {
		t.Fatal(entries, lines, s.Err())
	}
	for i, e := range entries {
		if e.Timestamp.Unix() != int64(1+i*2) || e.QueryTimeUS == nil || *e.QueryTimeUS != 250000 || e.RowsExamined == nil || *e.RowsExamined != 2 || !strings.HasPrefix(e.Message, "SELECT") {
			t.Fatal(e)
		}
	}
	sql := "SELECT 1\n" + counters + ";"
	entries, _, s = scanAll(t, SlowLog, "# Time: 2026-01-01T00:00:00Z\n"+counters+"SET timestamp=1;\n"+sql)
	if s.Err() != nil || len(entries) != 1 || entries[0].Message != sql {
		t.Fatal(entries, s.Err())
	}
}

func TestSlowDatabaseScope(t *testing.T) {
	const header = "# Time: 2026-01-01T00:00:00Z\n# User@Host: u[u] @ h []  Id: "
	const query = "SET timestamp=1;\nSELECT 1;\n"
	const first = header + "1\nuse sales;\n" + query
	in := first + header + "1\n" + query + header + "2\n" + query +
		header + "2\n# Schema: north west  QC_hit: No\n" + query +
		header + "2\n# Schema:   QC_hit: Yes\n" + query +
		first + "mysqld, Version: 8.4 started with:\n" + header + "1\n" + query
	entries, _, s := scanAll(t, SlowLog, in)
	want := []string{"sales", "sales", "", "north west", "", "sales", ""}
	if s.Err() != nil || len(entries) != len(want) {
		t.Fatal(entries, s.Err())
	}
	for i, e := range entries {
		if e.Database != want[i] {
			t.Errorf("record %d database %q, want %q", i, e.Database, want[i])
		}
	}
	if entries[3].QCHit == nil || *entries[3].QCHit {
		t.Error("lost QC_hit after schema")
	}
}

func TestEuropeanFold(t *testing.T) {
	loc, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Skip(err)
	}
	want := time.Date(2026, 10, 25, 0, 30, 0, 0, time.UTC)
	ts, err := parseStamp("2026-10-25 02:30:00", loc)
	if err != nil || !ts.Equal(want) {
		t.Fatal(ts, err)
	}
	e, ok := parseAudit("20261025 02:30:00,h,u,h,1,2,QUERY,d,'q',0", loc)
	if !ok || !e.Timestamp.Equal(want) {
		t.Fatal(e)
	}
	ts, err = parseAuditTimestamp("2026-10-25T02:30:00+01:00", loc)
	if err != nil || !ts.Equal(want.Add(time.Hour)) {
		t.Fatal(ts, err)
	}
}

type oneShotFailure struct{ err error }

func (r *oneShotFailure) Read([]byte) (int, error) {
	err := r.err
	r.err = io.EOF
	return 0, err
}

func TestAuditLookaheadError(t *testing.T) {
	boom := errors.New("read failed")
	for _, in := range []string{"", "20260101 00:00:00,s,u,h,1,2,QUERY,d,'q',0\n", xmlOldRecord + "<"} {
		s := NewAuditScanner(io.MultiReader(strings.NewReader(in), &oneShotFailure{boom}))
		s.SkipInvalid = true
		for s.Scan() {
		}
		if !errors.Is(s.Err(), boom) {
			t.Fatalf("%q: %v", in, s.Err())
		}
	}
}

func TestAuditNestedData(t *testing.T) {
	in := strings.TrimSuffix(jsonRecord, "}") + `,"additional":[{"timestamp":"2026-01-01 00:00:00","event":"nested"}]}`
	entries, _, s := scanAudit(in, nil)
	if s.Err() != nil || len(entries) != 1 || entries[0].Operation != "status" {
		t.Fatal(entries, s.Err())
	}
	for _, bad := range []string{
		strings.Replace(xmlRecord, "</SQLTEXT>", "", 1),
		"<14>Jan  1 00:00:00 db percona-audit: " + strings.TrimSpace(xmlOldRecord) + xmlOldRecord,
	} {
		_, _, s := scanAudit(bad, nil)
		if s.Err() == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func TestSlowHeaderBoundaries(t *testing.T) {
	const header = "# Time: 2026-01-01T00:00:00Z\n# User@Host: u[u] @ h []  Id: 1\n# Thread_id: 1  Schema: north  west  QC_hit: No\n"
	const sql = "# administrator command: comment\nSELECT 1\n# User@Host: comment\n;"
	const set = "SET last_insert_id=-9223372036854775808,insert_id=-1,timestamp=1;\n"
	entries, _, s := scanAll(t, SlowLog, header+set+sql+"\n"+header+set+"# administrator command: Ping;\n")
	if s.Err() != nil || len(entries) != 2 || entries[0].Message != sql || entries[0].Command != "" || entries[0].Database != "north  west" || entries[1].Command != "Ping" {
		t.Fatal(entries, s.Err())
	}
}

func TestSlowUserHostComment(t *testing.T) {
	const sql = "SELECT 1\n# User@Host: email @ example\n# User@Host: notes @ server []\n+ 2;"
	const input = "# Time: 260101 12:00:00\n# User@Host: a[a] @ h []\nSET timestamp=1;\n" + sql + "\n" +
		"# User@Host: b[b] @ localhost [::1]  Id: 7\nSET timestamp=2;\nSELECT 3;\n"
	got, lines, s := scanAll(t, SlowLog, input)
	if s.Err() != nil || len(got) != 2 || got[0].Message != sql || lines[1] != 8 || got[1].ThreadID != "7" || got[1].Message != "SELECT 3;" {
		t.Fatalf("lines %v: %+v %v", lines, got, s.Err())
	}
}

func TestInvalidOffsetAcrossFormats(t *testing.T) {
	for _, off := range []string{"+24:00", "-00:60", "+02:60"} {
		stamp := "2026-07-18T12:34:56" + off
		if got, err := parseStamp(stamp, nil); err == nil {
			t.Errorf("text normalized %s to %s", stamp, got)
		}
		if got, err := parseAuditTimestamp(stamp, nil); err == nil {
			t.Errorf("audit normalized %s to %s", stamp, got)
		}
		s := NewJSONScanner(strings.NewReader(`{"time":"` + stamp + `","ts":1234,"msg":"bad"}` + "\n" + `{"time":"2026-07-18T12:34:56+05:45","msg":"ok"}`))
		s.SkipInvalid = true
		if !s.Scan() || s.Line() != 2 || s.Skipped() != 1 || s.Entry().Timestamp.Format(time.TimeOnly) != "06:49:56" {
			t.Errorf("JSON %s: %v line %d, %v", off, s.Entry().Timestamp, s.Line(), s.Err())
		}
	}
}

func TestNonexistentWallTime(t *testing.T) {
	for zone, stamp := range map[string]string{"America/New_York": "2026-03-08 02:30:00", "Europe/Berlin": "2026-03-29 02:30:00", "Australia/Lord_Howe": "2026-10-04 02:15:00", "Pacific/Apia": "2011-12-30 12:00:00"} {
		loc, err := time.LoadLocation(zone)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := parseStamp(stamp, loc); err == nil {
			t.Errorf("%s normalized %s to %v", zone, stamp, got.In(loc))
		}
		if got, err := parseAuditTimestamp(stamp, loc); err == nil {
			t.Errorf("audit %s normalized %s to %v", zone, stamp, got.In(loc))
		}
	}
}

func TestSyslogTimeGap(t *testing.T) {
	loc, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	s := AuditScanner{Location: loc, Reference: time.Date(2026, 3, 9, 12, 0, 0, 0, loc)}
	if ts, ok := s.syslogTime("Mar  8 02:30:00"); ok {
		t.Errorf("invented time %v", ts)
	}
	// The gap this coming March does not apply to last year's record.
	s.Reference = time.Date(2026, 1, 1, 12, 0, 0, 0, loc)
	if ts, ok := s.syslogTime("Mar  8 02:30:00"); !ok || ts != time.Date(2025, 3, 8, 7, 30, 0, 0, time.UTC) {
		t.Errorf("previous year: %v %v", ts, ok)
	}
}

func TestMalformedSlowHeaders(t *testing.T) {
	const header = "# Query_time: 1.000000  Lock_time: 0.000000 Rows_sent: 1  Rows_examined: 2\n"
	for _, v := range []string{"...", "1.2.3", "1.", ".1"} {
		sql := "SELECT 1\n# Query_time: " + v + " Lock_time: 0 Rows_sent: 1 Rows_examined: 2\n+ 2;"
		rows, _, s := scanAll(t, SlowLog, header+"SET timestamp=1;\n"+sql+"\n"+header+"SET timestamp=2;\nSELECT 3;\n")
		if s.Err() != nil || len(rows) != 2 || rows[0].Message != sql || rows[1].Message != "SELECT 3;" {
			t.Errorf("split SQL at %q: %d rows, %v", v, len(rows), s.Err())
		}
		if micros(v) != nil {
			t.Errorf("accepted duration %q", v)
		}
	}
	for _, sql := range []string{"SET timestamp=-0.5;", "SET timestamp=1,timestamp=2;", "SET insert_id=1,insert_id=2,timestamp=3;"} {
		rows, _, s := scanAll(t, SlowLog, header+sql+"\n")
		if s.Err() != nil || len(rows) != 1 || rows[0].Message != sql || !rows[0].Timestamp.IsZero() {
			t.Errorf("consumed SQL %q: %+v, %v", sql, rows, s.Err())
		}
	}
}

func TestMariaDBSingleDigitHour(t *testing.T) {
	// MariaDB formats timestamps with "%04d-%02d-%02d %2d:%02d:%02d", writing
	// two spaces before single-digit hours (00:00:00 through 09:59:59).
	errIn := "2026-07-18  3:10:56 0 [Note] started\n2026-07-18  9:05:01.123456 7 [Warning] ok\n"
	rows, _, s := scanAll(t, ErrorLog, errIn)
	if s.Err() != nil || s.Skipped() != 0 || len(rows) != 2 {
		t.Fatalf("error log: rows=%+v skipped=%d err=%v", rows, s.Skipped(), s.Err())
	}
	if !rows[0].Timestamp.Equal(time.Date(2026, 7, 18, 3, 10, 56, 0, time.UTC)) ||
		!rows[1].Timestamp.Equal(time.Date(2026, 7, 18, 9, 5, 1, 123456000, time.UTC)) {
		t.Errorf("unexpected error timestamps: %v, %v", rows[0].Timestamp, rows[1].Timestamp)
	}

	genIn := "2026-07-18  4:09:18\t5 Query\tSELECT 1\n"
	rows, _, s = scanAll(t, GeneralLog, genIn)
	if s.Err() != nil || s.Skipped() != 0 || len(rows) != 1 || !rows[0].Timestamp.Equal(time.Date(2026, 7, 18, 4, 9, 18, 0, time.UTC)) {
		t.Fatalf("general log: rows=%+v skipped=%d err=%v", rows, s.Skipped(), s.Err())
	}

	slowIn := "# Time: 2026-07-18  0:05:09\n# User@Host: root[root] @ localhost []\n# Query_time: 0.100000  Lock_time: 0.000000  Rows_sent: 1  Rows_examined: 1\nSET timestamp=1784333109;\nSELECT 1;\n"
	rows, _, s = scanAll(t, SlowLog, slowIn)
	if s.Err() != nil || s.Skipped() != 0 || len(rows) != 1 || !rows[0].Timestamp.Equal(time.Date(2026, 7, 18, 0, 5, 9, 0, time.UTC)) {
		t.Fatalf("slow log: rows=%+v skipped=%d err=%v", rows, s.Skipped(), s.Err())
	}
}

func TestGeneralLogMultilineTimestampNoSplit(t *testing.T) {
	// Lines inside a multiline SQL string that begin with a timestamp and number
	// separated by spaces (not tabs) must stay part of the query, not split it.
	const in = "2026-07-18T03:10:56.000000Z\t    9 Query\tINSERT INTO notes VALUES ('\n" +
		"2026-07-18 12:00:00 100 items sold\n" +
		"2026-07-18T12:00:00Z 42 Query SELECT 1\n" +
		"')\n" +
		"2026-07-18T03:10:57.000000Z\t    9 Quit\t\n"
	rows, _, s := scanAll(t, GeneralLog, in)
	if s.Err() != nil || s.Skipped() != 0 || len(rows) != 2 {
		t.Fatalf("rows=%+v skipped=%d err=%v", rows, s.Skipped(), s.Err())
	}
	want := "INSERT INTO notes VALUES ('\n2026-07-18 12:00:00 100 items sold\n2026-07-18T12:00:00Z 42 Query SELECT 1\n')"
	if rows[0].Command != "Query" || rows[0].Message != want || rows[1].Command != "Quit" {
		t.Errorf("unexpected rows: %+v", rows)
	}
}
