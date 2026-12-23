package postgres

import (
	"bytes"
	"io"
	"os"
	"testing"
)

func BenchmarkScanners(b *testing.B) {
	for _, bc := range []struct {
		name, file string
		scanner    func(io.Reader) Scanner
	}{
		{"text", "postgresql.log", func(r io.Reader) Scanner { return NewTextScanner(r) }},
		{"custom prefix", "postgresql.log", func(r io.Reader) Scanner {
			s, err := NewTextScannerWithPrefix(r, "%m [%p]: [%l-1] %quser=%u,db=%d,app=%a,client=%h ")
			if err != nil {
				b.Fatal(err)
			}
			return s
		}},
		{"csv", "postgresql.csv", func(r io.Reader) Scanner { return NewCSVScanner(r) }},
		{"json", "postgresql.json", func(r io.Reader) Scanner { return NewJSONScanner(r) }},
		{"syslog", "syslog", func(r io.Reader) Scanner { return NewSyslogScanner(r) }},
	} {
		b.Run(bc.name, func(b *testing.B) {
			data, err := os.ReadFile(versionPath(18, bc.file))
			if err != nil {
				b.Fatal(err)
			}
			// Replaying the same process IDs and sequence numbers inside
			// the syslog interleaving window creates duplicate chunks.
			if bc.name != "syslog" {
				data = bytes.Repeat(data, 20)
			}
			b.SetBytes(int64(len(data)))
			b.ReportAllocs()
			for b.Loop() {
				s := bc.scanner(bytes.NewReader(data))
				for s.Scan() {
				}
				if s.Err() != nil {
					b.Fatal(s.Err())
				}
			}
		})
	}
}
