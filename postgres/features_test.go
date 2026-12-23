package postgres

import (
	"errors"
	"io"
	"strings"
	"testing"
	"time"
	_ "time/tzdata"
)

func TestScannerLocations(t *testing.T) {
	loc, err := time.LoadLocation("America/Los_Angeles")
	if err != nil {
		t.Fatal(err)
	}
	const stamp = "2026-01-18 03:10:56 PST"
	const event = `{"timestamp":"` + stamp + `","pid":1}`
	const csv = stamp + ",alice,db,1,,,,,,,,LOG,00000,hello\n"
	js := NewJSONScanner(strings.NewReader("\ninvalid\n" + event + "\n"))
	js.Location = loc
	js.SkipInvalid = true
	cs := NewCSVScanner(strings.NewReader("bad\"quote\nshort\n" + csv))
	cs.Location = loc
	cs.SkipInvalid = true
	ts := NewTextScanner(strings.NewReader("noise\n\n" + stamp + " [1] alice@db LOG:  hello\n\tworld\n"))
	ts.Location = loc
	for _, s := range []Scanner{js, cs, ts} {
		if !s.Scan() || s.Line() != 3 || s.Entry().Timestamp.Hour() != 11 || s.Scan() || s.Err() != nil {
			t.Errorf("%T line %d: %+v %v", s, s.Line(), s.Entry(), s.Err())
		}
	}
	if js.Skipped() != 1 || cs.Skipped() != 2 || ts.Skipped() != 2 {
		t.Fatal(js.Skipped(), cs.Skipped(), ts.Skipped())
	}
	if e := ts.Entry(); e.User != "alice" || e.Dbname != "db" || e.Message != "hello\nworld" {
		t.Fatal(e)
	}
	if _, err := timestampIn("2026-07-18 03:10:56 PST", loc); err == nil {
		t.Fatal("accepted out-of-season abbreviation")
	}
}

func TestPhysicalLines(t *testing.T) {
	const event = `{"timestamp":"2026-07-18 03:10:56 UTC"}`
	s := NewJSONScanner(strings.NewReader("\n" + event + event + "\n\n{\n" + event[1:] + "\n" + event))
	for _, line := range []int64{2, 2, 4, 6} {
		if !s.Scan() || s.Line() != line {
			t.Fatalf("line %d, want %d: %v", s.Line(), line, s.Err())
		}
	}
	ts := NewTextScanner(strings.NewReader("2026-07-18 03:10:56.123 UTC::alice@db:[2]:LOG:  first\n\tcontinued\n2026-07-18 03:10:57.123 UTC::alice@db:[2]:LOG:  next"))
	for _, line := range []int64{1, 3} {
		if !ts.Scan() || ts.Line() != line {
			t.Fatalf("line %d, want %d: %v", ts.Line(), line, ts.Err())
		}
	}
}

func TestHardeningAndEdgeCases(t *testing.T) {
	t.Run("named zone out of range", func(t *testing.T) {
		tokyo, err := time.LoadLocation("Asia/Tokyo")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := timestampIn("0001-01-01 00:00:00 JST", tokyo); err == nil {
			t.Fatal("accepted year-0 UTC timestamp from named zone")
		}
	})

	t.Run("bare IPv6 connection_from in CSV", func(t *testing.T) {
		for _, tc := range []struct {
			in, host string
			port     uint16
		}{
			{"::1", "::1", 0},
			{"fe80::1234", "fe80::1234", 0},
			{"2001:db8:0:0:0:0:0:1", "2001:db8:0:0:0:0:0:1", 0},
			{"::1:5432", "::1", 5432},
			{"::1:61338", "::1", 61338},
			{"[::1]:5432", "::1", 5432},
			{"2001:db8::1:5432", "2001:db8::1", 5432},
			{"127.0.0.1:5432", "127.0.0.1", 5432},
			{"[local]", "[local]", 0},
		} {
			h, p := parseCSVConnectionFrom(tc.in)
			if h != tc.host || p != tc.port {
				t.Errorf("%q -> (%q, %d), want (%q, %d)", tc.in, h, p, tc.host, tc.port)
			}
		}
	})

	t.Run("username with paren-colon in text prefix", func(t *testing.T) {
		for _, tc := range []struct {
			line, host, user, db string
		}{
			{"2026-07-18 03:10:56 UTC:[local]:foo):bar@db:[123]:LOG:  hi\n", "[local]", "foo):bar", "db"},
			{"2026-07-18 03:10:56 UTC::foo):bar@db:[123]:LOG:  hi\n", "", "foo):bar", "db"},
		} {
			entries, err := collect(NewTextScanner(strings.NewReader(tc.line)))
			if err != nil || len(entries) != 1 || entries[0].RemoteHost != tc.host || entries[0].User != tc.user || entries[0].Dbname != tc.db {
				t.Fatalf("%q: %+v %v", tc.line, entries, err)
			}
		}
	})

	t.Run("text scanner does not emit truncated pending on IO error", func(t *testing.T) {
		boom := errors.New("disk read failed")
		r := io.MultiReader(strings.NewReader("2026-07-18 03:10:56 UTC [1] LOG:  hello\n"), errReader{boom})
		entries, err := collect(NewTextScanner(r))
		if !errors.Is(err, boom) || len(entries) != 0 {
			t.Fatalf("got %d entries, err=%v", len(entries), err)
		}
	})

	t.Run("UTF-8 BOM stripped without blocking constructors", func(t *testing.T) {
		pr, pw := io.Pipe()
		defer pr.Close()
		defer pw.Close()
		_ = NewTextScanner(pr)
		_ = NewCSVScanner(pr)
		_ = NewJSONScanner(pr)

		bom := "\xef\xbb\xbf"
		ts := NewTextScanner(strings.NewReader(bom + "2026-07-18 03:10:56 UTC [1] LOG:  hi\n"))
		if !ts.Scan() || ts.Entry().Message != "hi" || ts.Err() != nil {
			t.Fatalf("text BOM: %+v %v", ts.Entry(), ts.Err())
		}
		cs := NewCSVScanner(strings.NewReader(bom + "2026-07-18 03:10:56 UTC,,,1,,,,,,,,LOG,00000,hi\n"))
		if !cs.Scan() || cs.Entry().Message != "hi" || cs.Err() != nil {
			t.Fatalf("csv BOM: %+v %v", cs.Entry(), cs.Err())
		}
		js := NewJSONScanner(strings.NewReader(bom + `{"timestamp":"2026-07-18 03:10:56 UTC","message":"hi"}` + "\n"))
		if !js.Scan() || js.Entry().Message != "hi" || js.Err() != nil {
			t.Fatalf("json BOM: %+v %v", js.Entry(), js.Err())
		}
	})

	t.Run("direct Entry.UnmarshalJSON depth and number validation", func(t *testing.T) {
		deep := `{"timestamp":"2026-07-18 03:10:56 UTC","x":` + strings.Repeat("[", 10005) + strings.Repeat("]", 10005) + `}`
		var e Entry
		if err := e.UnmarshalJSON([]byte(deep)); err == nil {
			t.Fatal("accepted overly nested JSON")
		}
		for _, bad := range []string{
			`{"timestamp":"2026-07-18 03:10:56 UTC","x":---}`,
			`{"timestamp":"2026-07-18 03:10:56 UTC","pid":+1}`,
			`{"timestamp":"2026-07-18 03:10:56 UTC","x":01}`,
			`{"timestamp":"2026-07-18 03:10:56 UTC","x":1.}`,
			`{"timestamp":"2026-07-18 03:10:56 UTC","x":1e}`,
		} {
			if err := e.UnmarshalJSON([]byte(bad)); err == nil {
				t.Errorf("accepted invalid JSON number: %s", bad)
			}
		}
	})

	t.Run("maxRecord enforced across scanners", func(t *testing.T) {
		old := maxRecord
		maxRecord = 256
		defer func() { maxRecord = old }()

		long := strings.Repeat("x", 300)
		if _, err := collect(NewTextScanner(strings.NewReader("2026-07-18 03:10:56 UTC [1] LOG:  " + long + "\n"))); err == nil {
			t.Error("text scanner accepted oversized line")
		}
		if _, err := collect(NewTextScanner(strings.NewReader("2026-07-18 03:10:56 UTC [1] LOG:  a\n\t" + strings.Repeat("x", 150) + "\n\t" + strings.Repeat("y", 150) + "\n"))); err == nil {
			t.Error("text scanner accepted oversized multiline entry")
		}
		if _, err := collect(NewCSVScanner(strings.NewReader("2026-07-18 03:10:56 UTC,,,1,,,,,,,,LOG,00000," + long + "\n"))); err == nil {
			t.Error("csv scanner accepted oversized record")
		}
		if _, err := collect(NewJSONScanner(strings.NewReader(`{"timestamp":"2026-07-18 03:10:56 UTC","message":"` + long + `"}` + "\n"))); err == nil {
			t.Error("json scanner accepted oversized record")
		}
		js := NewJSONScanner(strings.NewReader(`{"timestamp":"2026-07-18 03:10:56 UTC","message":"` + long + `"}` + "\n"))
		js.SkipInvalid = true
		if entries, err := collect(js); err != nil || len(entries) != 0 || js.Skipped() != 1 {
			t.Errorf("json scanner (SkipInvalid): entries=%+v skipped=%d err=%v", entries, js.Skipped(), err)
		}
	})

	t.Run("errors do not echo raw secret payloads", func(t *testing.T) {
		_, err := collect(NewCSVScanner(strings.NewReader("secret_pw,,,1,,,,,,,,LOG,00000,hi\n")))
		if err == nil || strings.Contains(err.Error(), "secret_pw") {
			t.Fatalf("leaked field in timestamp error: %v", err)
		}
		_, err = collect(NewCSVScanner(strings.NewReader("2026-07-18 03:10:56 UTC,,,secret_pw,,,,,,,,LOG,00000,hi\n")))
		if err == nil || strings.Contains(err.Error(), "secret_pw") {
			t.Fatalf("leaked field in int error: %v", err)
		}
	})

	t.Run("JSONScanner SkipInvalid preserves invalid UTF-8 bytes", func(t *testing.T) {
		js := NewJSONScanner(strings.NewReader("broken\n{\"timestamp\":\"2026-07-18 03:10:56 UTC\",\"message\":\"caf\xe9\"}\n"))
		js.SkipInvalid = true
		entries, err := collect(js)
		if err != nil || len(entries) != 1 || entries[0].Message != "caf\xe9" || js.Skipped() != 1 {
			t.Fatalf("entries=%+v skipped=%d err=%v", entries, js.Skipped(), err)
		}
	})

	t.Run("RDS prefix with bracketed digits in dbname", func(t *testing.T) {
		line := "2026-07-18 03:10:56 UTC:127.0.0.1(54321):alice@app:[1]:prod:[999]:LOG:  hello\n"
		entries, err := collect(NewTextScanner(strings.NewReader(line)))
		if err != nil || len(entries) != 1 || entries[0].Dbname != "app:[1]:prod" || entries[0].Pid != 999 || entries[0].Message != "hello" {
			t.Fatalf("entries=%+v err=%v", entries, err)
		}
	})

	t.Run("JSONScanner SkipInvalid CRLF at exact maxRecord", func(t *testing.T) {
		old := maxRecord
		maxRecord = 128
		defer func() { maxRecord = old }()
		prefix := `{"timestamp":"2026-07-18 03:10:56 UTC","message":"`
		pad := strings.Repeat("x", maxRecord-len(prefix)-2)
		line := prefix + pad + `"}`
		if len(line) != maxRecord {
			t.Fatalf("len=%d", len(line))
		}
		js := NewJSONScanner(strings.NewReader(line + "\r\n"))
		js.SkipInvalid = true
		entries, err := collect(js)
		if err != nil || len(entries) != 1 || entries[0].Message != pad {
			t.Fatalf("entries=%+v err=%v", entries, err)
		}
	})
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }
