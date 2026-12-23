package postgres

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestJSONStringDecoding(t *testing.T) {
	testCases := []struct{ in, want string }{
		{`"plain"`, "plain"},
		{`"a\"b\\c\/d\b\f\n\r\t"`, "a\"b\\c/d\b\f\n\r\t"},
		{`"\u00e9\u0001"`, "é\x01"},
		{`"\ud83d\ude00"`, "😀"},
		{`"\ud83dx"`, "\uFFFDx"},
		{`"\ud83d\u0041"`, "\uFFFDA"},
		{`"\ude00\ud83d\ude00"`, "\uFFFD😀"},
		{"\"raw \xff\xfe \xe9\"", "raw \xff\xfe \xe9"},
		{"\"esc \\n then \xe9\"", "esc \n then \xe9"},
	}
	for _, tc := range testCases {
		p := jsonParser{data: []byte(tc.in)}
		got, err := p.string()
		if err != nil || got != tc.want || p.i != len(tc.in) {
			t.Errorf("string(%q) = %q, %v (at %d), want %q", tc.in, got, err, p.i, tc.want)
		}
		// encoding/json agrees wherever the input is valid UTF-8.
		var std string
		if err := json.Unmarshal([]byte(tc.in), &std); err == nil && std != tc.want && tc.in[0] == '"' && validUTF8(tc.in) {
			t.Errorf("encoding/json decodes %q as %q, parser as %q", tc.in, std, got)
		}
	}
	for _, bad := range []string{`"open`, `"bad \x"`, `"\u12"`, "\"ctl \x01\"", `x`} {
		p := jsonParser{data: []byte(bad)}
		if got, err := p.string(); err == nil {
			t.Errorf("string(%q) = %q, want error", bad, got)
		}
	}
}

func validUTF8(s string) bool {
	for _, r := range s {
		if r == 0xFFFD {
			return false
		}
	}
	return true
}

func TestJSONInvalidUTF8RoundTrip(t *testing.T) {
	in := "{\"timestamp\":\"2026-12-21 19:11:29.722 UTC\",\"message\":\"statement: SELECT '\xff\xfe latin1 \xe9'\",\"extra\":{\"a\":[1,\"x\",null,true]},\"pid\":null}"
	var e Entry
	if err := json.Unmarshal([]byte(in), &e); err != nil {
		t.Fatal(err)
	}
	if want := "statement: SELECT '\xff\xfe latin1 \xe9'"; e.Message != want {
		t.Fatalf("message %q, want %q", e.Message, want)
	}
	b, err := e.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	var back Entry
	if err := back.UnmarshalJSON(b); err != nil || back != e {
		t.Fatalf("round trip %q: %+v, %v", b, back, err)
	}
	for _, bad := range []string{
		`{"timestamp":"2026-12-21 19:11:29 UTC","pid":"7"}`,
		`{"timestamp":"2026-12-21 19:11:29 UTC","pid":1.5}`,
		`{"timestamp":"2026-12-21 19:11:29 UTC","pid":99999999999999999999}`,
		`{"timestamp":"2026-12-21 19:11:29 UTC","message":7}`,
		`{"timestamp":"2026-12-21 19:11:29 UTC"} x`,
		`{"timestamp" "x"}`,
		`[]`,
	} {
		if err := new(Entry).UnmarshalJSON([]byte(bad)); err == nil {
			t.Errorf("UnmarshalJSON(%s) succeeded", bad)
		}
	}
}

// On valid UTF-8 the string decoder agrees with encoding/json.
func FuzzJSONString(f *testing.F) {
	for _, s := range []string{`"a\u00e9"`, `"\ud83d\ude00"`, `"\ud83d"`, `"\\\"\/"`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		if strings.TrimSpace(in) != in {
			return // callers skip whitespace before a value
		}
		p := jsonParser{data: []byte(in)}
		got, err := p.string()
		if err == nil && p.i != len(in) {
			return // trailing data: not a lone string
		}
		var want string
		stdErr := json.Unmarshal([]byte(in), &want)
		if !utf8.ValidString(in) {
			return
		}
		if (err == nil) != (stdErr == nil) {
			t.Fatalf("%q: error %v, encoding/json %v", in, err, stdErr)
		}
		if err == nil && got != want {
			t.Fatalf("%q: got %q, encoding/json %q", in, got, want)
		}
		// MarshalJSON's escaping reads back.
		q := jsonParser{data: appendJSONString(nil, got)}
		if back, err := q.string(); err != nil || back != got {
			t.Fatalf("%q: escaped form reads back as %q, %v", got, back, err)
		}
	})
}
