package pgcsv

import (
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
	"testing/iotest"
)

func readAll(t *testing.T, r io.Reader) []byte {
	t.Helper()
	b, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestNormalizeNewlines(t *testing.T) {
	testCases := []struct{ name, in, want string }{
		{"lf kept", "a\r\nb\nc\n", "a\r\nb\nc\n"},
		{"bare cr kept", "a\rb\n", "a\rb\n"},
		{"crlf file", "a\r\nb\r\r\nc\r\n", "a\nb\r\nc\n"},
		{"crlf file keeps bare cr", "a\rb\r\nc\r\n", "a\rb\nc\n"},
		{"crlf file ending in cr", "a\r\nb\r", "a\nb\r"},
		{"no newline", "abc\r", "abc\r"},
		{"empty", "", ""},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := string(readAll(t, NormalizeNewlines(strings.NewReader(tc.in)))); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
			// A CR and its LF may arrive in separate reads.
			if got := string(readAll(t, iotest.OneByteReader(NormalizeNewlines(iotest.OneByteReader(strings.NewReader(tc.in)))))); got != tc.want {
				t.Errorf("one byte at a time: got %q, want %q", got, tc.want)
			}
		})
	}
	// Detection looks only at the first 64 KiB when newlines appear within it.
	long := strings.Repeat("x\r\n", detectWindow) + "y\nz\r\n"
	if got := string(readAll(t, NormalizeNewlines(strings.NewReader(long)))); got != strings.Repeat("x\n", detectWindow)+"y\nz\n" {
		t.Errorf("long CRLF file not normalized throughout")
	}
	// When line 1 exceeds 64 KiB (including CR right at offset 65535 and LF at 65536),
	// detection defers until the first LF rather than locking into LF mode.
	for _, tc := range []struct {
		name string
		in   string
		want string
	}{
		{
			name: "crlf boundary at detectWindow",
			in:   strings.Repeat("a", detectWindow-1) + "\r\nline2\r\n",
			want: strings.Repeat("a", detectWindow-1) + "\nline2\n",
		},
		{
			name: "crlf well past detectWindow with bare cr",
			in:   strings.Repeat("a", detectWindow+100) + "\r" + "more\r\nline2\r\n",
			want: strings.Repeat("a", detectWindow+100) + "\rmore\nline2\n",
		},
		{
			name: "lf past detectWindow",
			in:   strings.Repeat("a", detectWindow+100) + "\nline2\r\n",
			want: strings.Repeat("a", detectWindow+100) + "\nline2\r\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := string(readAll(t, NormalizeNewlines(strings.NewReader(tc.in)))); got != tc.want {
				t.Errorf("mismatch (got len %d, want len %d)", len(got), len(tc.want))
			}
			if got := string(readAll(t, iotest.OneByteReader(NormalizeNewlines(iotest.HalfReader(strings.NewReader(tc.in)))))); got != tc.want {
				t.Errorf("chunked mismatch (got len %d, want len %d)", len(got), len(tc.want))
			}
		})
	}
}

func TestReader(t *testing.T) {
	in := "a,\"b,\"\"q\"\"\",\n" +
		"\n" +
		"\"multi\r\nline\",\"bare\rcr\",3\n" +
		",,\n" +
		"\"\"\n" +
		"last,\"no newline\""
	want := [][]string{
		{"a", "b,\"q\"", ""},
		{"multi\r\nline", "bare\rcr", "3"},
		{"", "", ""},
		{""},
		{"last", "no newline"},
	}
	wantLines := []int64{1, 3, 5, 6, 7}
	r := NewReader(iotest.HalfReader(strings.NewReader(in)))
	for i, w := range want {
		got, err := r.Read()
		if err != nil {
			t.Fatalf("record %d: %v", i, err)
		}
		if !reflect.DeepEqual(got, w) {
			t.Errorf("record %d: got %q, want %q", i, got, w)
		}
		if r.Line() != wantLines[i] {
			t.Errorf("record %d: line %d, want %d", i, r.Line(), wantLines[i])
		}
	}
	if _, err := r.Read(); err != io.EOF {
		t.Fatalf("got %v, want EOF", err)
	}
}

func TestReaderLongField(t *testing.T) {
	long := strings.Repeat("x\n", 100000)
	r := NewReader(strings.NewReader("\"" + long + "\",1\n"))
	got, err := r.Read()
	if err != nil || len(got) != 2 || got[0] != long || got[1] != "1" {
		t.Fatalf("long field: %d fields, %v", len(got), err)
	}
}

func TestReaderErrors(t *testing.T) {
	testCases := []struct {
		in   string
		want error
	}{
		{"a\"b\n", ErrQuote},
		{"\"a\"b\n", ErrQuote},
		{"\"open\n", ErrUnterminated},
	}
	for _, tc := range testCases {
		if _, err := NewReader(strings.NewReader(tc.in)).Read(); !errors.Is(err, tc.want) {
			t.Errorf("%q: got %v, want %v", tc.in, err, tc.want)
		}
	}
	if _, err := NewReader(strings.NewReader("ok\n\"x\ny\"z\n")).Read(); err != nil {
		t.Fatal(err)
	}
	r := NewReader(strings.NewReader("ok\n\"x\ny\"z\n"))
	r.Read()
	if _, err := r.Read(); err == nil || !strings.HasPrefix(err.Error(), "line 3:") {
		t.Errorf("error %v does not name line 3", err)
	}
}

func TestSplit(t *testing.T) {
	got, err := Split("SESSION,1,1,READ,SELECT,,,\"SELECT 'a\r\nb'\",<none>", 10)
	if err != nil || len(got) != 9 || got[7] != "SELECT 'a\r\nb'" {
		t.Fatalf("got %q, %v", got, err)
	}
	if _, err := Split("a\nb", 10); err == nil {
		t.Error("two records accepted")
	}
	if _, err := Split("", 10); err == nil {
		t.Error("empty input accepted")
	}
}

func TestNormalizeNewlinesLazy(t *testing.T) {
	pr, pw := io.Pipe()
	defer pr.Close()
	defer pw.Close()
	done := make(chan struct{})
	go func() {
		_ = NormalizeNewlines(pr)
		close(done)
	}()
	<-done
}

func TestReaderMaxRecordSize(t *testing.T) {
	for _, in := range []string{
		strings.Repeat("a", 65) + "\n",
		`"` + strings.Repeat("a", 65) + `"` + "\n",
		strings.Repeat("a", 40) + "," + strings.Repeat("b", 40) + "\n",
		strings.Repeat(",", 65) + "\n",
		strings.Repeat(`"",`, 65) + "\n",
	} {
		r := NewReader(strings.NewReader(in))
		r.MaxRecordSize = 64
		if _, err := r.Read(); !errors.Is(err, ErrRecordTooLong) {
			t.Errorf("%q: got %v, want ErrRecordTooLong", in, err)
		}
	}
}

func TestReaderReplayCompaction(t *testing.T) {
	bad := `"` + strings.Repeat("x", 1024) + "\n"
	in := strings.Repeat(bad, 2500) + "ok,1\n"
	r := NewReader(strings.NewReader(in))
	r.KeepRecord = true
	var got []string
	rewinds := 0
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			rewinds++
			if err := r.Rewind(); err != nil {
				t.Fatal(err)
			}
			if cap(r.r.replay) > 2*maxRetainedRecord {
				t.Fatalf("replay buffer grew unbounded: cap=%d len=%d pos=%d", cap(r.r.replay), len(r.r.replay), r.r.pos)
			}
			continue
		}
		got = rec
	}
	if rewinds != 2500 || !reflect.DeepEqual(got, []string{"ok", "1"}) {
		t.Fatalf("rewinds=%d got=%q", rewinds, got)
	}
}

func TestFieldLimit(t *testing.T) {
	r := NewReader(strings.NewReader("a,b\n" + strings.Repeat(",", 10000) + "\nc,d\n"))
	r.MaxFields = 2
	r.KeepRecord = true
	if _, err := r.Read(); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Read(); !errors.Is(err, ErrRecordTooLong) {
		t.Fatal(err)
	}
	if err := r.Rewind(); err != nil {
		t.Fatal(err)
	}
	if got, err := r.Read(); err != nil || len(got) != 2 || got[0] != "c" {
		t.Fatalf("got %q err %v", got, err)
	}
}

func TestKeepRecordSkipsBlankLines(t *testing.T) {
	r := NewReader(strings.NewReader("one\n" + strings.Repeat("\n", 100000) + "two\n"))
	r.KeepRecord = true
	for _, want := range []string{"one", "two"} {
		if got, err := r.Read(); err != nil || len(got) != 1 || got[0] != want {
			t.Fatal(got, err)
		}
	}
	if cap(r.r.raw) > 4096 {
		t.Fatalf("retained %d bytes for a four-byte record", cap(r.r.raw))
	}
}

func TestCRLFRecordBoundaries(t *testing.T) {
	const input = "\r\n\"\"\r\n\"a\r\nb\"\r\na\rb\r\n\"open\r\nvalid,2\r\nlast\r"
	r := NewReader(iotest.OneByteReader(strings.NewReader(input)))
	r.KeepRecord = true
	for _, tc := range []struct {
		line int64
		want []string
	}{{2, []string{""}}, {3, []string{"a\r\nb"}}, {5, []string{"a\rb"}}, {6, nil}, {7, []string{"valid", "2"}}, {8, []string{"last\r"}}} {
		got, err := r.Read()
		if r.Line() != tc.line {
			t.Fatalf("line %d, want %d", r.Line(), tc.line)
		}
		if tc.want == nil {
			if !errors.Is(err, ErrUnterminated) {
				t.Fatalf("expected unterminated field, got %v", err)
			}
			if err := r.Rewind(); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err != nil || !reflect.DeepEqual(got, tc.want) || r.CRLF() != (tc.line != 8) {
			t.Fatalf("line %d: %q CRLF=%v err=%v", tc.line, got, r.CRLF(), err)
		}
	}
}
