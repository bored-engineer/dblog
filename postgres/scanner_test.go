package postgres

import (
	"strings"
	"testing"
)

// collect drains s into a slice, mirroring the pre-Scanner ParseX
// signatures the rest of the tests were originally written against.
func collect(s Scanner) ([]Entry, error) {
	var entries []Entry
	for s.Scan() {
		entries = append(entries, s.Entry())
	}
	return entries, s.Err()
}

func TestScannerReset(t *testing.T) {
	const jsonA = `{"timestamp":"2026-07-18 03:10:56.000 UTC","pid":1}`
	const jsonB = `{"timestamp":"2026-07-18 03:10:57.000 UTC","pid":2}`
	const csvA = "2026-07-18 03:10:56.123 UTC,,,1,,,,,,,,LOG,,a\n"
	const csvB = "2026-07-18 03:10:56.123 UTC,,,2,,,,,,,,LOG,,b\n"
	const textA = "2026-07-18 03:10:56 UTC::@:[1]:LOG:  a\n"
	const textB = "2026-07-18 03:10:56 UTC::@:[2]:LOG:  b\n"

	testCases := []struct {
		name string
		s    Scanner
		a, b string
	}{
		{name: "JSONScanner", s: NewJSONScanner(strings.NewReader(jsonA)), a: jsonA, b: jsonB},
		{name: "CSVScanner", s: NewCSVScanner(strings.NewReader(csvA)), a: csvA, b: csvB},
		{name: "TextScanner", s: NewTextScanner(strings.NewReader(textA)), a: textA, b: textB},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			entries, err := collect(tc.s)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(entries) != 1 || entries[0].Pid != 1 {
				t.Fatalf("got %+v, want a single entry with pid 1", entries)
			}

			tc.s.Reset(strings.NewReader(strings.Repeat("\x00", 100000) + "\ufeff" + tc.b))
			entries, err = collect(tc.s)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(entries) != 1 || entries[0].Pid != 2 || tc.s.Line() != 1 || tc.s.Skipped() != 0 {
				t.Fatalf("got %+v, want a single entry with pid 2", entries)
			}
		})
	}
}

func TestScannerStopsAfterExhausted(t *testing.T) {
	testCases := []struct {
		name string
		s    Scanner
	}{
		{name: "JSONScanner", s: NewJSONScanner(strings.NewReader(""))},
		{name: "CSVScanner", s: NewCSVScanner(strings.NewReader(""))},
		{name: "TextScanner", s: NewTextScanner(strings.NewReader(""))},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.s.Scan() {
				t.Fatalf("expected Scan to return false on empty input")
			}
			if err := tc.s.Err(); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			// Calling Scan again after exhaustion must keep returning false.
			if tc.s.Scan() {
				t.Fatalf("expected Scan to keep returning false once exhausted")
			}
		})
	}
}

func TestScannerStopsAfterError(t *testing.T) {
	testCases := []struct {
		name string
		s    Scanner
	}{
		{name: "JSONScanner", s: NewJSONScanner(strings.NewReader(`not valid json`))},
		{name: "CSVScanner", s: NewCSVScanner(strings.NewReader(`"unterminated quote`))},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.s.Scan() {
				t.Fatalf("expected Scan to return false on invalid input")
			}
			if err := tc.s.Err(); err == nil {
				t.Fatalf("expected a non-nil error")
			}
			// Calling Scan again after an error must keep returning false.
			if tc.s.Scan() {
				t.Fatalf("expected Scan to keep returning false once errored")
			}
		})
	}
}
