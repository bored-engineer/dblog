package pgcsv

import (
	"bufio"
	"encoding/csv"
	"io"
	"reflect"
	"strings"
	"testing"
	"testing/iotest"
)

// Without carriage returns, Reader agrees with encoding/csv.
func FuzzReader(f *testing.F) {
	for _, s := range []string{"a,b\n", "\"a\"\"b\",\"c\nd\"\n\n,\n", "x\"y\n", "\"open", "a,\"b\"c\n"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		ours := NewReader(strings.NewReader(in))
		std := csv.NewReader(strings.NewReader(in))
		std.FieldsPerRecord = -1
		for {
			got, err := ours.Read()
			want, stdErr := std.Read()
			if strings.ContainsRune(in, '\r') {
				if err != nil {
					return
				}
				continue
			}
			if (err == nil) != (stdErr == nil) {
				t.Fatalf("%q: error %v, encoding/csv %v", in, err, stdErr)
			}
			if err != nil {
				if (err == io.EOF) != (stdErr == io.EOF) {
					t.Fatalf("%q: error %v, encoding/csv %v", in, err, stdErr)
				}
				return
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("%q: got %q, encoding/csv %q", in, got, want)
			}
		}
	})
}

func FuzzNormalizeNewlines(f *testing.F) {
	for _, s := range []string{"a\r\nb\r\n", "a\rb\n", "\r", "\r\r\n\r\n"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		b, err := io.ReadAll(NormalizeNewlines(strings.NewReader(in)))
		if err != nil {
			t.Fatal(err)
		}
		want := in
		state, _ := detectCRLF(bufio.NewReaderSize(strings.NewReader(in), detectWindow))
		if state == crlfUndecided {
			if i := strings.IndexByte(in, '\n'); i > 0 && in[i-1] == '\r' {
				state = crlfCRLF
			}
		}
		if state == crlfCRLF {
			want = strings.ReplaceAll(in, "\r\n", "\n")
		}
		if string(b) != want {
			t.Fatalf("%q: got %q, want %q", in, b, want)
		}
	})
}

// Skipping bad records never loses a line that parses on its own after a
// stray quote, and always terminates.
func FuzzRewind(f *testing.F) {
	for _, s := range []string{"\"open\na,b\nc,d\n", "a\"b\n\"x\ny\"z\n1,2\n", "\"", "\n\"a\n\n\"b\"c\nd"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		r := NewReader(iotest.HalfReader(strings.NewReader(in)))
		r.KeepRecord = true
		lines := strings.SplitAfter(in, "\n")
		var last int64
		for {
			got, err := r.Read()
			if err == io.EOF {
				return
			}
			if r.Line() <= last {
				t.Fatalf("%q: line %d after %d", in, r.Line(), last)
			}
			last = r.Line()
			if err != nil {
				if err := r.Rewind(); err != nil {
					t.Fatal(err)
				}
				continue
			}
			// Reading from the record's first line on must give the same record.
			want, err := NewReader(strings.NewReader(strings.Join(lines[last-1:], ""))).Read()
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("%q: line %d: got %q, want %q, %v", in, last, got, want, err)
			}
		}
	})
}
