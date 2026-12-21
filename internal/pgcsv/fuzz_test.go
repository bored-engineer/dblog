package pgcsv

import (
	"encoding/csv"
	"io"
	"reflect"
	"strings"
	"testing"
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
		if isCRLF([]byte(in)) {
			want = strings.ReplaceAll(in, "\r\n", "\n")
		}
		if string(b) != want {
			t.Fatalf("%q: got %q, want %q", in, b, want)
		}
	})
}
