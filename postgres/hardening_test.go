package postgres

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"
)

func TestTextFoldsBySession(t *testing.T) {
	const in = "2026-07-18 03:10:56 UTC-6a5af000.111-ERROR:  boom\n" +
		"2026-07-18 03:10:56 UTC-6a5af000.222-STATEMENT:  SELECT other\n" +
		"2026-07-18 03:10:57 UTC-6a5af000.111-ERROR:  bang\n" +
		"2026-07-18 03:10:57 UTC-6a5af000.111-STATEMENT:  SELECT mine\n"
	entries, err := collect(NewTextScanner(strings.NewReader(in)))
	if err != nil || len(entries) != 3 {
		t.Fatalf("%+v %v", entries, err)
	}
	if entries[0].Statement != "" || entries[0].Pid != 0x111 {
		t.Errorf("another session's line was attached: %+v", entries[0])
	}
	if entries[1].ErrorSeverity != "STATEMENT" || entries[1].Pid != 0x222 {
		t.Errorf("%+v", entries[1])
	}
	if entries[2].Statement != "SELECT mine" {
		t.Errorf("same session's line was not attached: %+v", entries[2])
	}
}

func TestTextSkipInvalid(t *testing.T) {
	const in = "2026-07-18 03:10:56.123 UTC [1] LOG:  a\n" +
		"2026-07-18 03:10:56.123 PDT [1] LOG:  b\n" +
		"\tcontinuation of b\n" +
		"2026-07-18 03:10:56.123 UTC [1] LOG:  c\n"
	s := NewTextScanner(strings.NewReader(in))
	s.SkipInvalid = true
	entries, err := collect(s)
	if err != nil || len(entries) != 2 || entries[0].Message != "a" || entries[1].Message != "c" || s.Skipped() != 2 || s.Line() != 4 {
		t.Fatalf("%+v skipped=%d line=%d %v", entries, s.Skipped(), s.Line(), err)
	}
	if _, err := collect(NewTextScanner(strings.NewReader(in))); err == nil {
		t.Fatal("accepted an invalid timestamp without SkipInvalid")
	}
}

func TestTextPositionOnlyOnErrors(t *testing.T) {
	const suffix = "SELECT 1 -- look at character 12"
	for severity, want := range map[string]int32{"LOG": 0, "ERROR": 12} {
		entries, err := collect(NewTextScanner(strings.NewReader("2026-07-18 03:10:56.123 UTC [1] " + severity + ":  " + suffix + "\n")))
		if err != nil || len(entries) != 1 || entries[0].CursorPosition != want || (entries[0].Message == suffix) != (want == 0) {
			t.Errorf("%s: %+v %v", severity, entries, err)
		}
	}
}

func TestCSVSkipInvalidResumesAtNextLine(t *testing.T) {
	row := func(message string) string {
		return "2026-07-18 03:10:56.123 UTC,,,1,,s,1,,,,0,LOG,00000," + message + "\n"
	}
	for name, tc := range map[string]struct {
		in      string
		skipped int64
	}{
		"to end of input":  {row(`"open`) + strings.Repeat(row("plain"), 1000), 1},
		"to another quote": {row(`"open`) + strings.Repeat(row(`"quoted"`), 1000), 1},
		"two in a row":     {row(`"open`) + row(`"open`) + strings.Repeat(row("plain"), 1000), 2},
	} {
		t.Run(name, func(t *testing.T) {
			s := NewCSVScanner(strings.NewReader(tc.in))
			s.SkipInvalid = true
			entries, err := collect(s)
			if err != nil || len(entries) != 1000 || s.Skipped() != tc.skipped || s.Line() != 1000+tc.skipped {
				t.Fatalf("rows=%d skipped=%d line=%d %v", len(entries), s.Skipped(), s.Line(), err)
			}
		})
	}

	defer func(n int) { maxRecord = n }(maxRecord)
	maxRecord = 256
	s := NewCSVScanner(strings.NewReader(row(`"open`) + strings.Repeat(row("plain"), 100)))
	s.SkipInvalid = true
	if entries, err := collect(s); err != nil || len(entries) != 100 || s.Skipped() != 1 {
		t.Fatalf("over the size limit: rows=%d skipped=%d %v", len(entries), s.Skipped(), err)
	}
}

func TestTextLiveInput(t *testing.T) {
	pr, pw := io.Pipe()
	defer pw.Close()
	go func() {
		for i := range 3 {
			fmt.Fprintf(pw, "2026-07-18 03:10:56.123 UTC [1] LOG:  m%d\n", i)
		}
	}()
	done := make(chan bool, 1)
	go func() { done <- NewTextScanner(pr).Scan() }()
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("no entry")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Scan waits for more input than the next entry")
	}
}

// Before the label search was bounded, this took minutes.
func TestTextLongLineWithoutSeverity(t *testing.T) {
	in := "2026-07-18 03:10:56 UTC [1]: [1-1] user=a,db=b,app=c,client=" + strings.Repeat("a ", 4<<20) + "\n"
	start := time.Now()
	s := NewTextScanner(strings.NewReader(in))
	if entries, err := collect(s); err != nil || len(entries) != 0 || s.Skipped() != 1 {
		t.Fatalf("%d entries, skipped %d, %v", len(entries), s.Skipped(), err)
	}
	if d := time.Since(start); d > 30*time.Second {
		t.Fatalf("took %v", d)
	}
}

func TestEpochPrefixErrors(t *testing.T) {
	for in, ok := range map[string]bool{
		"1784344256.789 [1] LOG:  x\n":      true,
		"1784344256.78 [1] LOG:  x\n":       false,
		"1784344256 [1] LOG:  x\n":          false,
		"x.789 [1] LOG:  x\n":               false,
		"999999999999999.000 [1] LOG:  x\n": false,
	} {
		s, err := NewTextScannerWithPrefix(strings.NewReader(in), "%n [%p] ")
		if err != nil {
			t.Fatal(err)
		}
		s.SkipInvalid = true
		if entries, err := collect(s); err != nil || (len(entries) == 1) != ok || (s.Skipped() == 0) != ok {
			t.Errorf("%q: %+v skipped=%d %v", in, entries, s.Skipped(), err)
		}
	}
}

func TestProbeErrors(t *testing.T) {
	// A single read error followed by EOF must survive buffered lookahead.
	for _, input := range []string{"x", "2026-07-18 03:10:56 UTC [1] LOG:  hi\r\n"} {
		r := io.MultiReader(strings.NewReader(input), &onceError{})
		s := NewTextScanner(r)
		s.SkipInvalid = true
		if _, err := collect(s); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("input %q: %v", input, err)
		}
	}
}

type onceError struct{ done bool }

func (r *onceError) Read([]byte) (int, error) {
	if r.done {
		return 0, io.EOF
	}
	r.done = true
	return 0, io.ErrUnexpectedEOF
}

func TestAlternatingFields(t *testing.T) {
	const head = "2026-07-18 03:10:56 UTC [1] "
	const pair = head + "DETAIL:  a\n\tb\n" + head + "HINT:  c\n"
	in := head + "ERROR:  boom\n" + strings.Repeat(pair, 1000)
	got, err := collect(NewTextScanner(strings.NewReader(in)))
	if err != nil || len(got) != 1 || got[0].Detail != strings.TrimSuffix(strings.Repeat("a\nb\n", 1000), "\n") || got[0].Hint != strings.TrimSuffix(strings.Repeat("c\n", 1000), "\n") {
		t.Fatalf("got %d entries err %v", len(got), err)
	}
}

func TestOversizedAuxiliaryDropsPending(t *testing.T) {
	old := maxRecord
	maxRecord = 200
	defer func() { maxRecord = old }()

	const head = "2026-07-18 03:10:56 UTC [1] "
	in := head + "ERROR:  boom\n" +
		head + "STATEMENT:  SELECT '" + strings.Repeat("x", 300) + "'\n" +
		head + "LOG:  after\n"

	// Without SkipInvalid, the incomplete ERROR must not be emitted before the error.
	got, err := collect(NewTextScanner(strings.NewReader(in)))
	if err == nil || len(got) != 0 {
		t.Fatalf("strict: got %+v err=%v", got, err)
	}

	// With SkipInvalid, the damaged entry (both lines) is dropped and the next entry is emitted.
	s := NewTextScanner(strings.NewReader(in))
	s.SkipInvalid = true
	got, err = collect(s)
	if err != nil || len(got) != 1 || got[0].Message != "after" || s.Line() != 3 || s.Skipped() != 2 {
		t.Fatalf("skip: got %+v line=%d skipped=%d err=%v", got, s.Line(), s.Skipped(), err)
	}
}
