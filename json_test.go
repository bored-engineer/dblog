package mysqllog

import (
	"strings"
	"testing"
	"time"
)

func TestJSONErrorLog(t *testing.T) {
	const raw = `{ "time":"2026-01-01T03:04:05.123456+02:00","thread":0,"prio":2,"err_code":10068,"subsystem":"Server","msg":"hello\nworld","extra":{"key":1} }`
	s := NewJSONScanner(strings.NewReader(raw + "\r\n\n" + `{"thread":18446744073709551615,"prio":0,"label":"Custom","err_symbol":"ER_TEST","msg":"next"}`))
	if !s.Scan() {
		t.Fatal(s.Err())
	}
	want := Entry{Stream: ErrorLog, Timestamp: time.Date(2026, 1, 1, 1, 4, 5, 123456000, time.UTC), ThreadID: "0", Severity: "Warning", Code: "MY-010068", Component: "Server", Message: "hello\nworld", Raw: raw}
	e := s.Entry()
	if e.Timestamp.Location() != time.UTC || e.Priority == nil || *e.Priority != 2 {
		t.Fatal(e)
	}
	want.Priority = e.Priority
	if e != want {
		t.Fatalf("%+v", e)
	}
	if !s.Scan() {
		t.Fatal(s.Err())
	}
	e = s.Entry()
	if e.ThreadID != "18446744073709551615" || e.Severity != "Custom" || e.Code != "ER_TEST" || !e.Timestamp.IsZero() || e.Component != "" {
		t.Fatal(e)
	}
	if s.Scan() || s.Err() != nil {
		t.Fatal(s.Err())
	}
}

func TestJSONInvalid(t *testing.T) {
	for _, bad := range []string{`{"msg":"secret"`, `{"time":"secret","msg":"x"}`, `{"time":"0001-01-01T00:00:00+05:00","msg":"x"}`, `{"time":"9999-12-31T23:59:59-05:00","msg":"x"}`, `{"ts":9223372036854775807,"msg":"x"}`, `{"ts":-999999999999999999,"msg":"x"}`, `{"msg":"x","thread":1.2}`, `null`, `{}`, `[]`, `{"msg":"x"}{}`} {
		s := NewScanner(strings.NewReader("{\"msg\":\"ok\"}\n\n"+bad), JSONLog)
		if !s.Scan() || s.Scan() || s.Err() == nil || !strings.Contains(s.Err().Error(), "line 3") || strings.Contains(s.Err().Error(), "secret") {
			t.Fatal(bad, s.Err())
		}
	}
}

func TestJSONBOMAndTS(t *testing.T) {
	s := NewJSONScanner(strings.NewReader("\ufeff{\"ts\":1767225600123,\"msg\":\"x\"}\n{\"time\":\"2026-01-01T00:00:00Z\",\"ts\":1,\"msg\":\"y\"}\n"))
	if !s.Scan() || !s.Entry().Timestamp.Equal(time.UnixMilli(1767225600123)) || s.Entry().Raw != `{"ts":1767225600123,"msg":"x"}` || s.Line() != 1 {
		t.Fatal(s.Entry(), s.Err())
	}
	if !s.Scan() || s.Entry().Timestamp.Year() != 2026 || s.Line() != 2 || s.Scan() || s.Err() != nil {
		t.Fatal(s.Entry(), s.Err())
	}
}

func TestJSONSkipInvalid(t *testing.T) {
	s := NewJSONScanner(strings.NewReader("{\"msg\":\"a\"}\nbroken\n{}\n{\"msg\":\"b\"}\n"))
	s.SkipInvalid = true
	var got []string
	for s.Scan() {
		got = append(got, s.Entry().Message)
	}
	if s.Err() != nil || len(got) != 2 || got[1] != "b" || s.Skipped() != 2 || s.Line() != 4 {
		t.Fatal(got, s.Skipped(), s.Err())
	}
}

func TestJSONLongLine(t *testing.T) {
	defer func(v int) { maxRecord = v }(maxRecord)
	maxRecord = 1 << 10
	s := NewJSONScanner(strings.NewReader("{\"msg\":\"a\"}\n{\"msg\":\"" + strings.Repeat("x", 2<<10) + "\"}\n"))
	if !s.Scan() || s.Scan() || s.Err() == nil || !strings.Contains(s.Err().Error(), "line 2:") {
		t.Fatal(s.Err())
	}
}
