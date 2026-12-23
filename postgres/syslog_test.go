package postgres

import (
	"errors"
	"io"
	"strings"
	"testing"
)

func TestSyslogScanner(t *testing.T) {
	// Two interleaved processes, another program, a long line split at a
	// space, and rsyslog's escaped tabs.
	const log = `Jul 18 03:10:55 db1 postgres[7]: [9-2] tail of an entry in an earlier file
Jul 18 03:10:56 db1 postgres[8]: [1-1] 2026-07-18 03:10:56.123 UTC [8] ERROR:  boom
2026-07-18T03:10:56.200000+00:00 db1 postgres[9]: [1-1] 2026-07-18 03:10:56.200 UTC [9] LOG:  statement: SELECT 'a long
Jul 18 03:10:56 db1 postgres[8]: [1-2] 2026-07-18 03:10:56.123 UTC [8] STATEMENT:  SELECT 1,
Jul 18 03:10:56 db1 sshd[1]: Accepted publickey
2026-07-18T03:10:56.200000+00:00 db1 postgres[9]: [1-2]  line'
Jul 18 03:10:56 db1 postgres[8]: [1-3] #0112 AS "#011"
Jul 18 03:10:57 db1 postgres[8]: [2] 2026-07-18 03:10:57.123 UTC [8] LOG:  done #1 #999
`
	s := NewSyslogScanner(strings.NewReader(log))
	var got []Entry
	var lines []int64
	for s.Scan() {
		got, lines = append(got, s.Entry()), append(lines, s.Line())
	}
	if s.Err() != nil || len(got) != 3 || s.Skipped() != 2 {
		t.Fatalf("got %+v skipped %d err %v", got, s.Skipped(), s.Err())
	}
	if got[0].Message != "boom" || got[0].Statement != "SELECT 1,\n2 AS \"\t\"" || lines[0] != 2 {
		t.Errorf("line %d: %+v", lines[0], got[0])
	}
	if got[1].Message != "statement: SELECT 'a long line'" || lines[1] != 3 {
		t.Errorf("line %d: %+v", lines[1], got[1])
	}
	if got[2].Message != "done #1 #999" || lines[2] != 8 {
		t.Errorf("line %d: %+v", lines[2], got[2])
	}
}

func TestSyslogScannerErrors(t *testing.T) {
	const head = "Jul 18 03:10:56 db1 postgres[8]: "
	good := head + "[1-1] 2026-07-18 03:10:56.123 UTC [8] LOG:  a\n"
	bad := head + "[2-1] 2026-07-18 03:10:56.123 PDT [8] LOG:  b\n"
	s := NewSyslogScanner(strings.NewReader("noise\n" + good + bad))
	entries, err := collect(s)
	if len(entries) != 1 || err == nil || !strings.Contains(err.Error(), "line 3:") {
		t.Errorf("entries=%d err=%v", len(entries), err)
	}
	s.Reset(strings.NewReader(bad + good))
	s.SkipInvalid = true
	if entries, err := collect(s); len(entries) != 1 || err != nil || s.Skipped() != 1 {
		t.Errorf("entries=%d skipped=%d err=%v", len(entries), s.Skipped(), err)
	}
	boom := errors.New("boom")
	s.Reset(io.MultiReader(strings.NewReader(good), errReader{boom}))
	if _, err := collect(s); !errors.Is(err, boom) {
		t.Errorf("err=%v", err)
	}

	old := maxRecord
	maxRecord = 200
	defer func() { maxRecord = old }()
	long := head + "[3-1] 2026-07-18 03:10:56.123 UTC [8] LOG:  " + strings.Repeat("x", 300) + "\n"
	s.Reset(strings.NewReader(long + good))
	if entries, err := collect(s); len(entries) != 1 || err != nil || s.Skipped() != 1 {
		t.Errorf("long line: entries=%d skipped=%d err=%v", len(entries), s.Skipped(), err)
	}
	s.SkipInvalid = false
	s.Reset(strings.NewReader(long))
	if _, err := collect(s); err == nil {
		t.Error("accepted a long line")
	}
	s.Reset(strings.NewReader(good + strings.Repeat(head+"[1-2] \t"+strings.Repeat("y", 90)+"\n", 3)))
	if _, err := collect(s); err == nil {
		t.Error("accepted a long entry")
	}

	if _, err := NewSyslogScannerWithPrefix(strings.NewReader(""), "%Z"); err == nil {
		t.Error("accepted an invalid prefix")
	}
	p, err := NewSyslogScannerWithPrefix(strings.NewReader(head+"[1-1] 2026-07-18 03:10:56.123 UTC <bob> LOG:  a\n"), "%m <%u> ")
	if err != nil {
		t.Fatal(err)
	}
	if entries, err := collect(p); err != nil || len(entries) != 1 || entries[0].User != "bob" {
		t.Errorf("entries=%+v err=%v", entries, err)
	}
}

func TestSyslogDropsDamagedGroup(t *testing.T) {
	old := maxRecord
	maxRecord = 160
	defer func() { maxRecord = old }()
	const head = "Jul 18 03:10:56 db1 postgres[8]: "
	const first = head + "[1-1] 2026-07-18 03:10:56 UTC [8] LOG:  statement: SELECT 1\n"
	const good = head + "[2-1] 2026-07-18 03:10:57 UTC [8] LOG:  next\n"
	for _, middle := range []string{
		first,
		head + "[1-3] tail\n",
		head + "[1-2] " + strings.Repeat("x", 180) + "\n",
		head + "[1-2] " + strings.Repeat("x", 115) + "\n",
	} {
		in := first + middle + good
		s := NewSyslogScanner(strings.NewReader(in))
		if _, err := collect(s); err == nil {
			t.Errorf("accepted damaged group %q", middle)
		}
		s.Reset(strings.NewReader(in))
		s.SkipInvalid = true
		got, err := collect(s)
		if err != nil || len(got) != 1 || got[0].Message != "next" || s.Line() != 3 || s.Skipped() != 2 {
			t.Errorf("got %+v, skipped %d, err %v", got, s.Skipped(), err)
		}
	}
}

func TestSyslogSkippedLineMarks(t *testing.T) {
	const head = "Jul 18 03:10:56 db1 postgres[8]: "
	in := strings.Repeat(head+"[1] noise\n", 5000) + head + "[2] 2026-07-18 03:10:57 UTC [8] LOG:  good\n"
	s := NewSyslogScanner(strings.NewReader(in))
	got, err := collect(s)
	if err != nil || len(got) != 1 || s.Line() != 5001 || s.Skipped() != 5000 || len(s.src.marks) > 1 {
		t.Fatalf("line %d marks %d skipped %d err %v", s.Line(), len(s.src.marks), s.Skipped(), err)
	}
}

func TestSyslogInterleavingLimit(t *testing.T) {
	old := maxRecord
	maxRecord = 150
	defer func() { maxRecord = old }()
	const head = "Jul 18 03:10:56 host postgres[1]: [1-1] 2026-07-18 03:10:56 UTC [1] LOG:  pending\n"
	const other = "Jul 18 03:10:56 host postgres[2]: [2] 2026-07-18 03:10:56 UTC [2] LOG:  done\n"
	input := head + strings.Repeat(other, 12)
	s := NewSyslogScanner(strings.NewReader(input))
	if _, err := collect(s); err == nil {
		t.Fatal("accepted excessive buffering")
	}
	s.Reset(strings.NewReader(input))
	s.SkipInvalid = true
	if got, err := collect(s); err != nil || len(got) != 12 || s.Skipped() != 1 || s.src.buffered != 0 {
		t.Fatalf("got %d skipped %d buffered %d err %v", len(got), s.Skipped(), s.src.buffered, err)
	}
}

func TestSyslogSeparateHosts(t *testing.T) {
	const input = "Jul 18 03:10:56 host1 postgres[1]: [1] 2026-07-18 03:10:56 UTC [1] ERROR:  first\n" +
		"Jul 18 03:10:56 host2 postgres[1]: [2] 2026-07-18 03:10:56 UTC [1] DETAIL:  second\n"
	got, err := collect(NewSyslogScanner(strings.NewReader(input)))
	if err != nil || len(got) != 2 || got[0].Detail != "" || got[1].Message != "second" {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestSyslogInterleavingCountsHeaders(t *testing.T) {
	old := maxRecord
	maxRecord = 200
	defer func() { maxRecord = old }()
	input := "Jul 18 03:10:56 db postgres[1]: [1-1] pending\n" +
		strings.Repeat("Jul 18 03:10:56 "+strings.Repeat("a", 100)+" postgres[2]: [2] x\n", 4)
	s := NewSyslogScanner(strings.NewReader(input))
	if _, err := collect(s); err == nil || !strings.Contains(err.Error(), "too many interleaved") {
		t.Fatal(err)
	}
	s.Reset(strings.NewReader(input))
	s.SkipInvalid = true
	if _, err := collect(s); err != nil || s.src.buffered != 0 || s.Skipped() != 5 {
		t.Fatal(err, s.src.buffered, s.Skipped())
	}
}

// With syslog_split_messages off, rsyslog escapes the newlines of an entry.
func TestSyslogUnsplit(t *testing.T) {
	const (
		head = "Jul 18 03:10:56 db1 postgres[8]: "
		pre  = "2026-07-18 03:10:56.123 UTC [8] "
	)
	for _, end := range []string{"", "#012"} {
		log := head + "[1] " + pre + "ERROR:  boom#012" + pre + "STATEMENT:  SELECT '#012',#012#0112#012#011#012#0113" + end + "\n" +
			head + "[2] " + pre + "LOG:  literal #012 kept" + end + "\n"
		s := NewSyslogScanner(strings.NewReader(log))
		got, err := collect(s)
		if err != nil || len(got) != 2 || s.Skipped() != 0 || s.Line() != 2 {
			t.Fatalf("got %+v skipped=%d line=%d err=%v", got, s.Skipped(), s.Line(), err)
		}
		if got[0].Message != "boom" || got[0].Statement != "SELECT '#012',\n2\n\n3" || got[1].Message != "literal #012 kept" {
			t.Errorf("got %+v", got)
		}
	}
}

func TestSyslogEscapeDetection(t *testing.T) {
	const head = "Jul 18 03:10:56 db1 postgres[8]: "
	const prefix = "2026-07-18 03:10:56 UTC [8] LOG:  "
	for _, tc := range []struct{ input, want string }{
		{head + "[1-1] " + prefix + "SELECT#0111,\n" + head + "[1-2] #0112#011AS two\n", "SELECT\t1,\n2\tAS two"},
		{head + "[1-2] #011orphan\n" + head + "[2-1] " + prefix + "literal #011\n", "literal #011"},
	} {
		s := NewSyslogScanner(strings.NewReader(tc.input))
		got, err := collect(s)
		if err != nil || len(got) != 1 || got[0].Message != tc.want || s.src.buffered != 0 {
			t.Errorf("want %q, got %+v, err=%v", tc.want, got, err)
		}
	}
}

func TestSyslogRFC5424(t *testing.T) {
	const log = `<134>1 2026-07-18T03:10:56.123456Z db1 postgres 8 - - [1-1] 2026-07-18 03:10:56.123 UTC [8] ERROR:  boom
<134>1 2026-07-18T03:10:56.123456Z db1 postgres 8 - [meta k="a\]b"] [1-2] 2026-07-18 03:10:56.123 UTC [8] DETAIL:  details
<134>1 2026-07-18T03:10:57.000000Z db1 sshd 1 - - Accepted publickey
<134>1 2026-07-18T03:10:58.000000Z db1 postgres 8 - - ` + "\xef\xbb\xbf" + `[2] 2026-07-18 03:10:58 UTC [8] LOG:  done
`
	s := NewSyslogScanner(strings.NewReader(log))
	got, err := collect(s)
	if err != nil || len(got) != 2 || s.Skipped() != 1 {
		t.Fatalf("got %+v skipped=%d err=%v", got, s.Skipped(), err)
	}
	if got[0].Message != "boom" || got[0].Detail != "details" || got[1].Message != "done" {
		t.Errorf("unexpected entries: %+v", got)
	}
}

func TestSyslogPreservesTrailingCRAndStopsOnError(t *testing.T) {
	const head = "Jul 18 03:10:56 db1 postgres[8]: "
	const prefix = "2026-07-18 03:10:56 UTC [8] LOG:  "
	// #015 at the end of a message must remain a literal CR, not be stripped as CRLF.
	log := head + "[1-1] " + prefix + "first#015\n" + head + "[1-2] #011second#015\n"
	got, err := collect(NewSyslogScanner(strings.NewReader(log)))
	if err != nil || len(got) != 1 || got[0].Message != "first\r\nsecond\r" {
		t.Fatalf("got %+v err=%v", got, err)
	}

	// On a fatal framing error, an open group from another PID must not be flushed.
	const broken = "Jul 18 03:10:56 db1 postgres[1]: [1-1] 2026-07-18 03:10:56 UTC [1] LOG:  open\n" +
		"Jul 18 03:10:56 db1 postgres[2]: [1-1] 2026-07-18 03:10:56 UTC [2] LOG:  other\n" +
		"Jul 18 03:10:56 db1 postgres[2]: [1-3] gap\n"
	got, err = collect(NewSyslogScanner(strings.NewReader(broken)))
	if err == nil || len(got) != 0 {
		t.Fatalf("expected error without flushing open groups, got %+v err=%v", got, err)
	}
}
