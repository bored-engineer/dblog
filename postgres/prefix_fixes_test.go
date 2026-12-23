package postgres

import (
	"strings"
	"testing"
	"time"
)

func TestBackgroundErrorQuotesAnother(t *testing.T) {
	const line = "2026-07-18 03:10:56.123 UTC [77] ERROR:  could not connect to the publisher: connection to \"db@host\" failed: FATAL:  starting up\n"
	for _, prefix := range []string{"%m [%p] %q%a ", "%m [%p] %q%u@%d ", "%m [%p] %q%r ", "%m [%p] %q%u%d "} {
		s, err := NewTextScannerWithPrefix(strings.NewReader(line), prefix)
		if err != nil {
			t.Fatal(err)
		}
		entries, err := collect(s)
		if err != nil || len(entries) != 1 {
			t.Fatalf("%q: entries=%+v err=%v", prefix, entries, err)
		}
		if e := entries[0]; e.ErrorSeverity != "ERROR" || !strings.HasSuffix(e.Message, "FATAL:  starting up") || e.User+e.Dbname+e.ApplicationName+e.RemoteHost != "" {
			t.Errorf("%q: %+v", prefix, e)
		}
	}
}

func TestSessionLinesWithBackgroundPrefix(t *testing.T) {
	for _, tc := range []struct{ prefix, line, app, user, message string }{
		{"%m [%p] %q%a: ", "LOG: LOG:  hi", "LOG", "", "hi"},
		{"%m [%p] %q%a ", "psql ERROR:  a FATAL:  b", "psql", "", "a FATAL:  b"},
		{"%m [%p] <%b> %q%u@%d ", "<client backend> al@db LOG:  hi", "", "al", "hi"},
	} {
		s, err := NewTextScannerWithPrefix(strings.NewReader("2026-07-18 03:10:56.123 UTC [77] "+tc.line+"\n"), tc.prefix)
		if err != nil {
			t.Fatal(err)
		}
		entries, err := collect(s)
		if err != nil || len(entries) != 1 || entries[0].ApplicationName != tc.app || entries[0].User != tc.user || entries[0].Message != tc.message {
			t.Errorf("%q: entries=%+v err=%v", tc.prefix, entries, err)
		}
	}
}

func TestLocalHostNone(t *testing.T) {
	s, err := NewTextScannerWithPrefix(strings.NewReader("2026-07-18 03:10:56.123 UTC [none] LOG:  a\n2026-07-18 03:10:56.123 UTC 10.0.0.1 LOG:  b\n"), "%m %L ")
	if err != nil {
		t.Fatal(err)
	}
	entries, err := collect(s)
	if err != nil || len(entries) != 2 || entries[0].LocalHost != "" || entries[1].LocalHost != "10.0.0.1" {
		t.Fatalf("entries=%+v err=%v", entries, err)
	}
}

func TestDetectedPrefixesWithoutLineNumber(t *testing.T) {
	for _, ts := range []string{"2026-07-18 03:10:56 UTC", "2026-07-18 03:10:56.123 UTC"} {
		s := NewTextScanner(strings.NewReader(ts + " [77]: LOG:  a\n" + ts + " [78]: user=u,db=d,app=x y,client=::1 ERROR:  b\n"))
		entries, err := collect(s)
		if err != nil || len(entries) != 2 || entries[0].Pid != 77 || entries[0].Message != "a" {
			t.Fatalf("entries=%+v err=%v", entries, err)
		}
		if e := entries[1]; e.User != "u" || e.Dbname != "d" || e.ApplicationName != "x y" || e.RemoteHost != "::1" || e.Message != "b" {
			t.Errorf("%+v", e)
		}
	}
}

// Each of these took time quadratic in the length of the line.
func TestLongLinesAreLinear(t *testing.T) {
	const head = "2026-07-18 03:10:56.123 UTC [7] "
	for _, tc := range []struct{ name, prefix, line string }{
		{"user at database", "%m [%p] %q%u@%d ", head + "LOG:  " + strings.Repeat("a@b ", 1<<18)},
		{"no separators", "%m [%p] %q%u%d%a", head + "LOG:  " + strings.Repeat("ab, ", 1<<16)},
		{"missing port and delimiter", "%m [%p] %q%u@%r ", head + "LOG:  " + strings.Repeat("@x", 1<<17)},
		{"ports", "%m [%p] %q%u@%r ", head + "LOG:  " + strings.Repeat("@(1) ", 1<<17)},
		{"detected", "", head + "app " + strings.Repeat("ab, ", 1<<18)},
		{"process IDs", "", "2026-07-18 03:10:56 UTC::@:[7]:x" + strings.Repeat(":[1]:x", 1<<16)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := NewTextScanner(strings.NewReader(tc.line + "\n"))
			if tc.prefix != "" {
				var err error
				if s, err = NewTextScannerWithPrefix(strings.NewReader(tc.line+"\n"), tc.prefix); err != nil {
					t.Fatal(err)
				}
			}
			start := time.Now()
			if _, err := collect(s); err != nil {
				t.Fatal(err)
			}
			if d := time.Since(start); d > 20*time.Second {
				t.Errorf("took %v", d)
			}
		})
	}
}

func TestOversizedTextLines(t *testing.T) {
	old := maxRecord
	maxRecord = 200
	defer func() { maxRecord = old }()
	const head = "2026-07-18 03:10:56.123 UTC [7] LOG:  "
	long := head + strings.Repeat("x", 300) + "\n"

	// The entry before the long line is kept either way.
	s := NewTextScanner(strings.NewReader(head + "a\n" + long + head + "b\n"))
	if entries, err := collect(s); len(entries) != 1 || err == nil || !strings.Contains(err.Error(), "line 2:") {
		t.Errorf("entries=%+v err=%v", entries, err)
	}
	s.Reset(strings.NewReader(head + "a\n" + long + "\tmore\n" + head + "b\n"))
	s.SkipInvalid = true
	if entries, err := collect(s); err != nil || len(entries) != 2 || entries[1].Message != "b" || s.Skipped() != 2 {
		t.Errorf("entries=%+v skipped=%d err=%v", entries, s.Skipped(), err)
	}

	// An entry that grows too large is dropped with all of its lines.
	grow := head + "a\n\t" + strings.Repeat("x", 150) + "\n\t" + strings.Repeat("y", 150) + "\n\tz\n"
	fold := head + strings.Repeat("a", 120) + "\n" + strings.Replace(head, "LOG", "DETAIL", 1) + strings.Repeat("b", 120) + "\n"
	for _, tc := range []struct {
		log     string
		skipped int64
	}{{grow, 4}, {fold, 2}, {head + "a\n\t" + strings.Repeat("z", 300) + "\n", 2}} {
		s.Reset(strings.NewReader(tc.log + head + "b\n"))
		if entries, err := collect(s); err != nil || len(entries) != 1 || entries[0].Message != "b" || s.Skipped() != tc.skipped {
			t.Errorf("entries=%+v skipped=%d err=%v", entries, s.Skipped(), err)
		}
	}
}

func TestOversizedJSONLines(t *testing.T) {
	old := maxRecord
	maxRecord = 200
	defer func() { maxRecord = old }()
	good := `{"timestamp":"2026-07-18 03:10:56 UTC","message":"ok"}` + "\n"
	// The second length ends within the read buffer, the first does not.
	for _, n := range []int{100000, 300} {
		s := NewJSONScanner(strings.NewReader(good + `{"message":"` + strings.Repeat("x", n) + `"}` + "\n" + good))
		s.SkipInvalid = true
		var lines []int64
		for s.Scan() {
			lines = append(lines, s.Line())
		}
		if s.Err() != nil || len(lines) != 2 || lines[1] != 3 || s.Skipped() != 1 {
			t.Errorf("lines=%v skipped=%d err=%v", lines, s.Skipped(), s.Err())
		}
	}
}

func TestCSVCutOffRecord(t *testing.T) {
	row := "2026-07-18 03:10:56 UTC,,,1,,,,,,,,LOG,00000,\"ok\",,,,,,,,,\"\",\"\",,0\n"
	for _, cut := range []string{`LOG,00000`, `"ok",,,`, `"",`} {
		i := strings.Index(row, cut) + len(cut)
		s := NewCSVScanner(strings.NewReader(row + row[:i]))
		if entries, err := collect(s); len(entries) != 1 || err == nil {
			t.Errorf("cut after %q: entries=%d err=%v", cut, len(entries), err)
		}
		s.Reset(strings.NewReader(row + row[:i]))
		s.SkipInvalid = true
		if entries, err := collect(s); len(entries) != 1 || err != nil || s.Skipped() != 1 {
			t.Errorf("cut after %q: entries=%d skipped=%d err=%v", cut, len(entries), s.Skipped(), err)
		}
	}
	// A whole record needs no newline.
	if entries, err := collect(NewCSVScanner(strings.NewReader(row + strings.TrimSpace(row)))); len(entries) != 2 || err != nil {
		t.Errorf("entries=%d err=%v", len(entries), err)
	}
}

func TestMismatched(t *testing.T) {
	s := NewTextScanner(strings.NewReader("2026-07-18 03:10:56.123 UTC [7] LOG:  a\n" +
		"2026-07-18 03:10:56.123 UTC [7] [u=a] ERROR:  b\n2026-07-18 03:10:56.123 UTC-6b.1-x-LOG:  c\n2026-07-18 03:10:56.123 UTC note:  d\n* curl trace\n"))
	if entries, err := collect(s); err != nil || len(entries) != 1 || s.Skipped() != 4 || s.Mismatched() != 2 {
		t.Errorf("entries=%d skipped=%d mismatched=%d err=%v", len(entries), s.Skipped(), s.Mismatched(), err)
	}
}

func TestCustomPrefixInvalidValues(t *testing.T) {
	for _, tc := range []struct{ prefix, line string }{
		{"%m %p ", "99999999999"},
		{"%m P%P ", "P99999999999"},
		{"%m l%l ", "l99999999999999999999"},
		{"%m x%x ", "x99999999999"},
		{"%m Q%Q ", "Q99999999999999999999"},
		{"%m v%v/ ", "v3"},
		{"%m c%c. ", "c6b"},
	} {
		s, err := NewTextScannerWithPrefix(strings.NewReader("2026-07-18 03:10:56.123 UTC "+tc.line+" LOG:  a\n"), tc.prefix)
		if err != nil {
			t.Fatal(err)
		}
		if entries, err := collect(s); err != nil || len(entries) != 0 || s.Skipped() != 1 {
			t.Errorf("%q: entries=%+v err=%v", tc.prefix, entries, err)
		}
	}
	for _, tc := range []struct{ prefix, line string }{
		{"%m [%s] ", "2026-07-18 03:10:56.123 UTC [2026-07-18 03:10:56 PDT] LOG:  a\n"},
		{"%t ", "2026-13-18 03:10:56 UTC LOG:  a\n"},
		{"%n ", "999999999999999.000 LOG:  a\n"},
	} {
		s, err := NewTextScannerWithPrefix(strings.NewReader(tc.line), tc.prefix)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := collect(s); err == nil {
			t.Errorf("%q: accepted %q", tc.prefix, tc.line)
		}
	}
}

func TestEmailInPrefixAndMessage(t *testing.T) {
	const msg = "statement: SELECT 'b@example.org ERROR:  a'"
	s, err := NewTextScannerWithPrefix(strings.NewReader("2026-07-18 03:10:56 UTC alice@example.com@shop LOG:  "+msg), "%t %u@%d ")
	if err != nil {
		t.Fatal(err)
	}
	got, err := collect(s)
	if err != nil || len(got) != 1 || got[0].User != "alice@example.com" || got[0].Dbname != "shop" || got[0].Message != msg {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestRemotePortInsideMessage(t *testing.T) {
	const query = "statement: SELECT 'client(1234) ERROR:  quoted'"
	for _, prefix := range []string{"%m [%p] %r ", "%m [%p] %-8r "} {
		s, err := NewTextScannerWithPrefix(strings.NewReader("2026-07-18 03:10:56.123 UTC [7] [local] LOG:  "+query+"\n"), prefix)
		if err != nil {
			t.Fatal(err)
		}
		if !s.Scan() || s.Entry().RemoteHost != "[local]" || s.Entry().RemotePort != 0 || s.Entry().Message != query || s.Entry().ErrorSeverity != "LOG" {
			t.Errorf("%s: %+v %v", prefix, s.Entry(), s.Err())
		}
	}
}

func TestLeadingQuietPrefix(t *testing.T) {
	s, err := NewTextScannerWithPrefix(strings.NewReader("LOG:  checkpoint starting: time\nalice@db LOG:  statement: SELECT 1\n"), "%q%u@%d ")
	if err != nil {
		t.Fatal(err)
	}
	got, err := collect(s)
	if err != nil || len(got) != 2 || got[0].Message != "checkpoint starting: time" || got[1].User != "alice" || s.Skipped() != 0 {
		t.Fatalf("%+v skipped %d err %v", got, s.Skipped(), err)
	}
}
