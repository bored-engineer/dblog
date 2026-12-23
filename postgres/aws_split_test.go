package postgres_test

import (
	"compress/gzip"
	"os"
	"strings"
	"testing"
)

// CloudWatch splits an entry over 256 KiB into events, between lines or within
// one, without marking them.
func TestAWSSplitEvents(t *testing.T) {
	for _, c := range []struct {
		name string
		// line is the least length of the longest line, if it was cut.
		line int
	}{
		{"rds-split-line.filter.json.gz", 300000},
		{"rds-split-line.export.gz", 300000},
		{"rds-split-lines.filter.json.gz", 0},
	} {
		f, err := os.Open("testdata/aws/" + c.name)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		r, err := gzip.NewReader(f)
		if err != nil {
			t.Fatal(err)
		}
		s := cloudWatch(r)
		var n, size, longest int
		for s.Scan() {
			n++
			e := s.Entry()
			for _, text := range []string{e.Message, e.Statement} {
				size = max(size, len(text))
				for line := range strings.SplitSeq(text, "\n") {
					longest = max(longest, len(line))
				}
			}
		}
		if s.Err() != nil || s.Skipped() != 0 || n == 0 {
			t.Errorf("%s: %d entries, %d skipped, %v", c.name, n, s.Skipped(), s.Err())
		}
		// Joining the lines of the other capture must not merge any.
		if size <= 262144 || (c.line > 0 && longest < c.line) || (c.line == 0 && longest > 1000) {
			t.Errorf("%s: entry of %d bytes, longest line %d", c.name, size, longest)
		}
	}
}
