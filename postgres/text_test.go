package postgres

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// erroringReader returns an error after yielding some initial content, used
// to exercise the scanner error path in ParseText.
type erroringReader struct {
	data []byte
	err  error
}

func (r *erroringReader) Read(p []byte) (int, error) {
	if len(r.data) > 0 {
		n := copy(p, r.data)
		r.data = r.data[n:]
		return n, nil
	}
	return 0, r.err
}

func TestTextScanner(t *testing.T) {
	t.Run("empty input", func(t *testing.T) {
		entries, err := collect(NewTextScanner(strings.NewReader("")))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(entries) != 0 {
			t.Fatalf("got %d entries, want 0", len(entries))
		}
	})

	t.Run("simple prefix format", func(t *testing.T) {
		const log = `2026-07-18 03:10:56 UTC::@:[1333]:LOG:  starting PostgreSQL 18.3
2026-07-18 03:10:57 UTC:127.0.0.1(54321):alice@mydb:[1334]:ERROR:  syntax error at or near "SELET"
`
		entries, err := collect(NewTextScanner(strings.NewReader(log)))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(entries) != 2 {
			t.Fatalf("got %d entries, want 2", len(entries))
		}

		want := []Entry{
			{
				Timestamp:     time.Date(2026, 7, 18, 3, 10, 56, 0, time.UTC),
				Pid:           1333,
				ErrorSeverity: "LOG",
				Message:       "starting PostgreSQL 18.3",
			},
			{
				Timestamp:     time.Date(2026, 7, 18, 3, 10, 57, 0, time.UTC),
				RemoteHost:    "127.0.0.1",
				RemotePort:    54321,
				User:          "alice",
				Dbname:        "mydb",
				Pid:           1334,
				ErrorSeverity: "ERROR",
				Message:       `syntax error at or near "SELET"`,
			},
		}
		for i, w := range want {
			got := entries[i]
			if !got.Timestamp.Equal(w.Timestamp) {
				t.Fatalf("entry %d: got timestamp %v, want %v", i, got.Timestamp, w.Timestamp)
			}
			got.Timestamp, w.Timestamp = time.Time{}, time.Time{}
			if got != w {
				t.Errorf("entry %d: got %+v, want %+v", i, got, w)
			}
		}
	})

	t.Run("verbose prefix format with application name", func(t *testing.T) {
		const log = `2026-07-18 03:10:56.123 UTC:127.0.0.1(54321):alice@mydb:[1333]:5:00000:2026-07-18 03:00:00 UTC:3/47:1001:5f2b1a3c.1335:myapp:LOG:  duration: 1.234 ms
`
		entries, err := collect(NewTextScanner(strings.NewReader(log)))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(entries) != 1 {
			t.Fatalf("got %d entries, want 1", len(entries))
		}

		want := Entry{
			Timestamp:       time.Date(2026, 7, 18, 3, 10, 56, 123000000, time.UTC),
			RemoteHost:      "127.0.0.1",
			RemotePort:      54321,
			User:            "alice",
			Dbname:          "mydb",
			Pid:             1333,
			LineNum:         5,
			StateCode:       "00000",
			SessionStart:    time.Date(2026, 7, 18, 3, 0, 0, 0, time.UTC),
			VXID:            "3/47",
			TXID:            1001,
			SessionID:       "5f2b1a3c.1335",
			ApplicationName: "myapp",
			ErrorSeverity:   "LOG",
			Message:         "duration: 1.234 ms",
		}
		got := entries[0]
		if !got.Timestamp.Equal(want.Timestamp) || !got.SessionStart.Equal(want.SessionStart) {
			t.Fatalf("got timestamps %v/%v, want %v/%v", got.Timestamp, got.SessionStart, want.Timestamp, want.SessionStart)
		}
		got.Timestamp, want.Timestamp = time.Time{}, time.Time{}
		got.SessionStart, want.SessionStart = time.Time{}, time.Time{}
		if got != want {
			t.Fatalf("got %+v, want %+v", got, want)
		}
	})

	t.Run("verbose prefix format without application name (background process)", func(t *testing.T) {
		const log = `2026-07-18 03:10:56.456 UTC::@:[1339]:2:00000:2026-07-18 03:00:00 UTC:0/0:0:5f2b1a3c.1339:LOG:  checkpoint starting: time
`
		entries, err := collect(NewTextScanner(strings.NewReader(log)))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(entries) != 1 {
			t.Fatalf("got %d entries, want 1", len(entries))
		}
		got := entries[0]
		if got.ApplicationName != "" {
			t.Errorf("got application_name %q, want empty", got.ApplicationName)
		}
		if got.ErrorSeverity != "LOG" {
			t.Errorf("got severity %q, want LOG", got.ErrorSeverity)
		}
		if got.Message != "checkpoint starting: time" {
			t.Errorf("got message %q", got.Message)
		}
	})

	t.Run("multi-line message continuation", func(t *testing.T) {
		const log = "2026-07-18 03:10:56 UTC::@:[1333]:LOG:  duration: 1.234 ms  statement: SELECT *\n\tFROM foo\n\tWHERE bar = 1\n"
		entries, err := collect(NewTextScanner(strings.NewReader(log)))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(entries) != 1 {
			t.Fatalf("got %d entries, want 1", len(entries))
		}
		const want = "duration: 1.234 ms  statement: SELECT *\nFROM foo\nWHERE bar = 1"
		if entries[0].Message != want {
			t.Errorf("got message %q, want %q", entries[0].Message, want)
		}
	})

	t.Run("STATEMENT from the same process folds into the entry", func(t *testing.T) {
		const log = `2026-07-18 03:10:56 UTC::@:[1333]:ERROR:  syntax error at or near "SELET"
2026-07-18 03:10:56 UTC::@:[1333]:STATEMENT:  SELET 1
`
		entries, err := collect(NewTextScanner(strings.NewReader(log)))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(entries) != 1 {
			t.Fatalf("got %d entries, want 1", len(entries))
		}
		if entries[0].ErrorSeverity != "ERROR" || entries[0].Statement != "SELET 1" {
			t.Errorf("got %+v", entries[0])
		}
	})

	t.Run("STATEMENT from another process is its own entry", func(t *testing.T) {
		const log = `2026-07-18 03:10:56 UTC::@:[1333]:ERROR:  syntax error at or near "SELET"
2026-07-18 03:10:56 UTC::@:[1444]:STATEMENT:  SELET 1
`
		entries, err := collect(NewTextScanner(strings.NewReader(log)))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(entries) != 2 || entries[1].ErrorSeverity != "STATEMENT" || entries[1].Message != "SELET 1" || entries[0].Statement != "" {
			t.Errorf("got %+v", entries)
		}
	})

	t.Run("continuation line before any entry is dropped", func(t *testing.T) {
		const log = "some garbage line with no prefix\n2026-07-18 03:10:56 UTC::@:[1333]:LOG:  hello\n"
		entries, err := collect(NewTextScanner(strings.NewReader(log)))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(entries) != 1 {
			t.Fatalf("got %d entries, want 1", len(entries))
		}
		if entries[0].Message != "hello" {
			t.Errorf("got message %q, want %q", entries[0].Message, "hello")
		}
	})

	t.Run("reader error is propagated", func(t *testing.T) {
		wantErr := errors.New("boom")
		// Entry 1 is finalized when entry 2 starts; entry 2 is discarded because
		// the I/O error interrupts reading its potential continuations.
		r := &erroringReader{
			data: []byte("2026-07-18 03:10:56 UTC::@:[1333]:LOG:  first\n2026-07-18 03:10:57 UTC::@:[1333]:LOG:  truncated\n"),
			err:  wantErr,
		}
		entries, err := collect(NewTextScanner(r))
		if err == nil || !errors.Is(err, wantErr) {
			t.Fatalf("got err=%v, want it to wrap %v", err, wantErr)
		}
		if len(entries) != 1 || entries[0].Message != "first" {
			t.Fatalf("got %+v, want only the completed first entry", entries)
		}
	})

	t.Run("all severity levels recognized", func(t *testing.T) {
		severities := []string{"LOG", "ERROR", "FATAL", "PANIC", "WARNING", "NOTICE", "INFO", "DEBUG", "DEBUG1", "DEBUG5"}
		var sb strings.Builder
		for _, sev := range severities {
			sb.WriteString("2026-07-18 03:10:56 UTC::@:[1333]:")
			sb.WriteString(sev)
			sb.WriteString(":  message\n")
		}
		entries, err := collect(NewTextScanner(strings.NewReader(sb.String())))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(entries) != len(severities) {
			t.Fatalf("got %d entries, want %d", len(entries), len(severities))
		}
		for i, sev := range severities {
			if entries[i].ErrorSeverity != sev {
				t.Errorf("entry %d: got severity %q, want %q", i, entries[i].ErrorSeverity, sev)
			}
		}
	})
}

func TestScanTimestamp(t *testing.T) {
	testCases := []struct {
		name      string
		s         string
		wantOK    bool
		wantEnd   int
		wantMilli bool
	}{
		{name: "no milliseconds", s: "2026-07-18 03:10:56 UTC:", wantOK: true, wantEnd: 23},
		{name: "with milliseconds", s: "2026-07-18 03:10:56.123 UTC:", wantOK: true, wantEnd: 27, wantMilli: true},
		{name: "too short", s: "2026-07-18", wantOK: false},
		{name: "missing dashes", s: "2026x07x18 03:10:56 UTC:", wantOK: false},
		{name: "missing colons in time", s: "2026-07-18 03x10x56 UTC:", wantOK: false},
		{name: "non-digit milliseconds", s: "2026-07-18 03:10:56.abc UTC:", wantOK: false},
		{name: "no trailing colon", s: "2026-07-18 03:10:56 UTC", wantOK: false},
		{name: "empty zone", s: "2026-07-18 03:10:56 :", wantOK: false},
		{name: "empty string", s: "", wantOK: false},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, end, ok := scanTimestamp(tc.s)
			if ok != tc.wantOK {
				t.Fatalf("got ok=%v, want %v", ok, tc.wantOK)
			}
			if !ok {
				return
			}
			if end != tc.wantEnd {
				t.Errorf("got end=%d, want %d", end, tc.wantEnd)
			}
			if tc.s[end] != ':' {
				t.Errorf("s[end]=%q, want ':'", tc.s[end])
			}
			hasMilli := strings.IndexByte(tc.s[:end], '.') >= 0
			if hasMilli != tc.wantMilli {
				t.Errorf("got hasMilli=%v, want %v", hasMilli, tc.wantMilli)
			}
		})
	}
}

func TestCutSeverityWords(t *testing.T) {
	testCases := []struct {
		s    string
		want bool
	}{
		{"LOG", true},
		{"ERROR", true},
		{"FATAL", true},
		{"PANIC", true},
		{"WARNING", true},
		{"NOTICE", true},
		{"INFO", true},
		{"STATEMENT", true},
		{"DEBUG", true},
		{"DEBUG1", true},
		{"DEBUG5", true},
		{"DEBUG6", false},
		{"log", false},
		{"", false},
		{"myapp", false},
	}
	for _, tc := range testCases {
		t.Run(tc.s, func(t *testing.T) {
			_, _, got := cutSeverity(tc.s + ":  message")
			if got != tc.want {
				t.Errorf("cutSeverity(%q) ok = %v, want %v", tc.s+":  message", got, tc.want)
			}
		})
	}
}

func TestScanPrefixHead(t *testing.T) {
	testCases := []struct {
		name   string
		s      string
		wantOK bool
	}{
		{name: "valid, no remote", s: ":@:[1333]:tail", wantOK: true},
		{name: "valid, with remote and user@db", s: "127.0.0.1(54321):alice@mydb:[1333]:tail", wantOK: true},
		{name: "missing second colon", s: "127.0.0.1(54321)", wantOK: false},
		{name: "missing @ in user/db field", s: "127.0.0.1(54321):alicemydb:[1333]:tail", wantOK: false},
		{name: "missing opening bracket", s: ":@:1333]:tail", wantOK: false},
		{name: "missing closing bracket", s: ":@:[1333:tail", wantOK: false},
		{name: "non-numeric pid", s: ":@:[notapid]:tail", wantOK: false},
		{name: "missing colon after bracket", s: ":@:[1333]tail", wantOK: false},
		{name: "empty string", s: "", wantOK: false},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, ok := scanPrefixHead(tc.s)
			if ok != tc.wantOK {
				t.Errorf("got ok=%v, want %v", ok, tc.wantOK)
			}
		})
	}
}

func TestParseSimpleTail(t *testing.T) {
	testCases := []struct {
		name   string
		tail   string
		wantOK bool
	}{
		{name: "valid", tail: "LOG:  message", wantOK: true},
		{name: "no colon", tail: "LOG", wantOK: false},
		{name: "unrecognized severity", tail: "NOTASEVERITY:  message", wantOK: false},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			entry := parseSimpleTail(prefixHead{tail: tc.tail})
			if (entry != nil) != tc.wantOK {
				t.Errorf("got entry=%v, want ok=%v", entry, tc.wantOK)
			}
		})
	}
}

func TestParseVerboseTail(t *testing.T) {
	const validTail = "5:00000:2026-07-18 03:00:00 UTC:3/47:1001:5f2b1a3c.1335:myapp:LOG:  message"
	testCases := []struct {
		name   string
		tail   string
		wantOK bool
	}{
		{name: "valid with application name", tail: validTail, wantOK: true},
		{name: "valid without application name", tail: "5:00000:2026-07-18 03:00:00 UTC:3/47:1001:5f2b1a3c.1335:LOG:  message", wantOK: true},
		{name: "valid with empty session_start", tail: "5:00000::3/47:1001:5f2b1a3c.1335:LOG:  message", wantOK: true},
		{name: "missing line_num colon", tail: "5", wantOK: false},
		{name: "invalid line_num", tail: "notanumber:00000:2026-07-18 03:00:00 UTC:3/47:1001:5f2b1a3c.1335:LOG:  message", wantOK: false},
		{name: "missing sqlstate colon", tail: "5:00000", wantOK: false},
		{name: "invalid session_start", tail: "5:00000:not-a-timestamp:3/47:1001:5f2b1a3c.1335:LOG:  message", wantOK: false},
		{name: "missing vxid colon", tail: "5:00000:2026-07-18 03:00:00 UTC:3/47", wantOK: false},
		{name: "invalid txid", tail: "5:00000:2026-07-18 03:00:00 UTC:3/47:notanumber:5f2b1a3c.1335:LOG:  message", wantOK: false},
		{name: "missing session_id colon", tail: "5:00000:2026-07-18 03:00:00 UTC:3/47:1001", wantOK: false},
		{name: "missing severity colon after app", tail: "5:00000:2026-07-18 03:00:00 UTC:3/47:1001:5f2b1a3c.1335:myapp", wantOK: false},
		{name: "unrecognized severity after app", tail: "5:00000:2026-07-18 03:00:00 UTC:3/47:1001:5f2b1a3c.1335:myapp:NOTASEVERITY:  message", wantOK: false},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			entry, _ := parseVerboseTail(prefixHead{tail: tc.tail})
			if (entry != nil) != tc.wantOK {
				t.Errorf("got entry=%v, want ok=%v", entry, tc.wantOK)
			}
		})
	}
}

func TestTextScannerLargeMultilineStatement(t *testing.T) {
	const prefix = "2026-12-21 05:51:18 UTC::@:[123]:LOG:  "
	message := "statement: SELECT 1 /*BEGIN_A00000\n" +
		strings.Repeat("A00000 "+strings.Repeat("x", 55)+"\n", 25000) + "END_A00000*/"
	input := prefix + strings.ReplaceAll(message, "\n", "\n\t") + "\n" + prefix + "next\n\tcontinued\n"
	entries, err := collect(NewTextScanner(strings.NewReader(input)))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 || entries[0].Message != message || entries[1].Message != "next\ncontinued" {
		t.Fatal("multiline messages changed or crossed entry boundaries")
	}
}

func TestStandardPrefix(t *testing.T) {
	input := "2026-07-18 03:10:56.123 UTC [1333] LOG:  ready\n2026-07-18 03:10:56.124 UTC [1444] ERROR:  failed\n"
	entries, err := collect(NewTextScanner(strings.NewReader(input)))
	if err != nil || len(entries) != 2 || entries[0].Pid != 1333 || entries[1].ErrorSeverity != "ERROR" {
		t.Fatal(entries, err)
	}
}

func TestForeignStderrBreaksContinuation(t *testing.T) {
	input := "2026-07-18 03:10:56.123 UTC [1333] LOG:  archive command failed\n" +
		"sh: 1: /usr/local/bin/archive.sh: not found\n" +
		"\tforeign stack frame\n" +
		"2026-07-18 03:10:56.124 UTC [1333] LOG:  next\n"
	s := NewTextScanner(strings.NewReader(input))
	entries, err := collect(s)
	if err != nil || len(entries) != 2 || s.Skipped() != 2 {
		t.Fatalf("entries=%+v skipped=%d err=%v", entries, s.Skipped(), err)
	}
	if entries[0].Message != "archive command failed" || entries[1].Message != "next" {
		t.Fatalf("foreign tab line folded into pending: %+v", entries)
	}
}

func TestDebianPrefixWithSpacesInIdentifiers(t *testing.T) {
	input := "2026-07-18 03:10:56.123 UTC [1333] my user@my db LOG:  statement: SELECT 1\n"
	entries, err := collect(NewTextScanner(strings.NewReader(input)))
	if err != nil || len(entries) != 1 {
		t.Fatalf("entries=%+v err=%v", entries, err)
	}
	if entries[0].User != "my user" || entries[0].Dbname != "my db" || entries[0].Message != "statement: SELECT 1" {
		t.Fatalf("got %+v", entries[0])
	}
}

func TestInterleavedCurlOutput(t *testing.T) {
	const p = "2026-07-18 03:10:56 UTC:10.0.0.1(54321):alice@mydb:[1334]:"

	t.Run("RDS split after star preserves entry and folds DETAIL", func(t *testing.T) {
		in := "* Connected to rdsauthproxy (127.0.0.1) port 1108\n" +
			"* " + p + "LOG:  execute s1: SELECT $1\n" +
			p + "DETAIL:  parameters: $1 = 'abc'\n" +
			"Connection #0 to host rdsauthproxy left intact\n"
		s := NewTextScanner(strings.NewReader(in))
		if !s.Scan() {
			t.Fatalf("expected entry, err=%v", s.Err())
		}
		if s.Line() != 2 {
			t.Errorf("line=%d, want 2", s.Line())
		}
		got := s.Entry()
		if got.User != "alice" || got.Dbname != "mydb" || got.Pid != 1334 ||
			got.ErrorSeverity != SeverityLog ||
			got.Message != "execute s1: SELECT $1" ||
			got.Detail != "parameters: $1 = 'abc'" {
			t.Errorf("got %+v", got)
		}
		if s.Scan() || s.Err() != nil {
			t.Fatalf("unexpected extra entry %+v or err %v", s.Entry(), s.Err())
		}
		if s.Skipped() != 2 || s.Mismatched() != 0 {
			t.Errorf("skipped=%d mismatched=%d, want 2, 0", s.Skipped(), s.Mismatched())
		}
	})

	t.Run("all curl markers and stacked markers", func(t *testing.T) {
		markers := []string{"* ", "< ", "> ", "{ ", "} ", "* * ", "< * ", "> < "}
		var sb strings.Builder
		for _, m := range markers {
			sb.WriteString(m + p + "LOG:  msg " + m + "\n")
		}
		s := NewTextScanner(strings.NewReader(sb.String()))
		entries, err := collect(s)
		if err != nil || len(entries) != len(markers) || s.Skipped() != 0 {
			t.Fatalf("entries=%d skipped=%d err=%v", len(entries), s.Skipped(), err)
		}
		for i, m := range markers {
			if want := "msg " + m; entries[i].Message != want {
				t.Errorf("entry %d: got %q, want %q", i, entries[i].Message, want)
			}
		}
	})

	t.Run("interleaved auxiliary line folds into pending", func(t *testing.T) {
		in := p + "ERROR:  division by zero\n" +
			"< " + p + "STATEMENT:  SELECT 1/0\n" +
			"HTTP/1.1 200 OK\r\n"
		s := NewTextScanner(strings.NewReader(in))
		entries, err := collect(s)
		if err != nil || len(entries) != 1 || s.Skipped() != 1 {
			t.Fatalf("entries=%+v skipped=%d err=%v", entries, s.Skipped(), err)
		}
		if entries[0].ErrorSeverity != SeverityError || entries[0].Statement != "SELECT 1/0" {
			t.Errorf("got %+v", entries[0])
		}
	})

	t.Run("multiline continuation after interleaved entry and tab-star stays continuation", func(t *testing.T) {
		in := "* " + p + "LOG:  statement: SELECT\n" +
			"\t1\n" +
			"\t* " + p + "LOG:  not a separate entry\n" +
			"Connection #0 to host rdsauthproxy left intact\n" +
			"\tforeign indented line\n"
		s := NewTextScanner(strings.NewReader(in))
		entries, err := collect(s)
		if err != nil || len(entries) != 1 || s.Skipped() != 2 {
			t.Fatalf("entries=%+v skipped=%d err=%v", entries, s.Skipped(), err)
		}
		want := "statement: SELECT\n1\n* " + p + "LOG:  not a separate entry"
		if entries[0].Message != want {
			t.Errorf("got %q, want %q", entries[0].Message, want)
		}
	})

	t.Run("custom prefixes including leading star", func(t *testing.T) {
		for _, tc := range []struct {
			name, prefix, in string
		}{
			{"bracketed", "[%t] [%p] ", "* [2026-07-18 03:10:56 UTC] [1334] LOG:  hi\n"},
			{"leading star normal", "* %m [%p] ", "* 2026-07-18 03:10:56.123 UTC [1334] LOG:  hi\n"},
			{"leading star interleaved", "* %m [%p] ", "* * 2026-07-18 03:10:56.123 UTC [1334] LOG:  hi\n"},
			{"leading star after lt", "* %m [%p] ", "< * 2026-07-18 03:10:56.123 UTC [1334] LOG:  hi\n"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				s, err := NewTextScannerWithPrefix(strings.NewReader(tc.in), tc.prefix)
				if err != nil {
					t.Fatal(err)
				}
				entries, err := collect(s)
				if err != nil || len(entries) != 1 || s.Skipped() != 0 || entries[0].Message != "hi" || entries[0].Pid != 1334 {
					t.Fatalf("entries=%+v skipped=%d err=%v", entries, s.Skipped(), err)
				}
			})
		}
	})

	t.Run("timezone errors and mismatched prefixes after curl marker", func(t *testing.T) {
		badZone := "* 2026-07-18 03:10:56 PDT:10.0.0.1(54321):alice@mydb:[1334]:LOG:  hi\n"
		var zerr *UnsupportedZoneError
		if _, err := collect(NewTextScanner(strings.NewReader(badZone))); !errors.As(err, &zerr) {
			t.Fatalf("got err=%v, want UnsupportedZoneError", err)
		}
		s := NewTextScanner(strings.NewReader(badZone))
		s.SkipInvalid = true
		if entries, err := collect(s); err != nil || len(entries) != 0 || s.Skipped() != 1 {
			t.Fatalf("SkipInvalid: entries=%+v skipped=%d err=%v", entries, s.Skipped(), err)
		}

		// A curl line with a date and unsupported zone that is not a PG prefix is not an error.
		notPG := "* 2026-07-18 03:10:56 PDT not a prefix\n"
		s = NewTextScanner(strings.NewReader(notPG))
		if entries, err := collect(s); err != nil || len(entries) != 0 || s.Skipped() != 1 || s.Mismatched() != 0 {
			t.Fatalf("notPG: entries=%+v skipped=%d mismatched=%d err=%v", entries, s.Skipped(), s.Mismatched(), err)
		}

		// A mismatched PG prefix after "* " is still reported in Mismatched.
		mismatched := "* 2026-07-18 03:10:56 UTC [1334] [u=alice] ERROR:  boom\n"
		s = NewTextScanner(strings.NewReader(mismatched))
		if entries, err := collect(s); err != nil || len(entries) != 0 || s.Skipped() != 1 || s.Mismatched() != 1 {
			t.Fatalf("mismatched: entries=%+v skipped=%d mismatched=%d err=%v", entries, s.Skipped(), s.Mismatched(), err)
		}
	})

	t.Run("long repeated curl markers stay linear", func(t *testing.T) {
		in := strings.Repeat("* ", 1<<18) + "not a record\n"
		start := time.Now()
		s := NewTextScanner(strings.NewReader(in))
		if entries, err := collect(s); err != nil || len(entries) != 0 || s.Skipped() != 1 {
			t.Fatalf("entries=%d skipped=%d err=%v", len(entries), s.Skipped(), err)
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Fatalf("took %v", d)
		}
	})
}
