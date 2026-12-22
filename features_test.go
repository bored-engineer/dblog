package pglog

import (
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
	for _, s := range []interface {
		Scanner
		Line() int
		Skipped() int
	}{js, cs, ts} {
		if !s.Scan() || s.Line() != 3 || s.Entry().Timestamp.Hour() != 11 || s.Scan() || s.Error() != nil {
			t.Errorf("%T line %d: %+v %v", s, s.Line(), s.Entry(), s.Error())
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
	for _, line := range []int{2, 2, 4, 6} {
		if !s.Scan() || s.Line() != line {
			t.Fatalf("line %d, want %d: %v", s.Line(), line, s.Error())
		}
	}
	ts := NewTextScanner(strings.NewReader("2026-07-18 03:10:56.123 UTC::alice@db:[2]:LOG:  first\n\tcontinued\n2026-07-18 03:10:57.123 UTC::alice@db:[2]:LOG:  next"))
	for _, line := range []int{1, 3} {
		if !ts.Scan() || ts.Line() != line {
			t.Fatalf("line %d, want %d: %v", ts.Line(), line, ts.Error())
		}
	}
}
