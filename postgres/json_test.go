package postgres

import (
	"strings"
	"testing"
	"time"
)

func TestJSONScanner(t *testing.T) {
	t.Run("empty input", func(t *testing.T) {
		entries, err := collect(NewJSONScanner(strings.NewReader("")))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(entries) != 0 {
			t.Fatalf("got %d entries, want 0", len(entries))
		}
	})

	t.Run("single entry with all fields", func(t *testing.T) {
		const line = `{"timestamp":"2026-07-18 03:10:56.123 UTC","user":"alice","dbname":"mydb","pid":1333,"remote_host":"127.0.0.1","remote_port":54321,"session_id":"5f2b1a3c.1335","line_num":5,"ps":"SELECT","session_start":"2026-07-18 03:00:00 UTC","vxid":"3/47","txid":1001,"error_severity":"LOG","state_code":"00000","message":"duration: 1.234 ms","detail":"some detail","hint":"some hint","internal_query":"SELECT 2","internal_position":3,"context":"some context","statement":"SELECT 1","cursor_position":7,"func_name":"CopyFrom","file_name":"copy.c","file_line_num":123,"application_name":"myapp","backend_type":"client backend","leader_pid":42,"query_id":99}`

		entries, err := collect(NewJSONScanner(strings.NewReader(line)))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(entries) != 1 {
			t.Fatalf("got %d entries, want 1", len(entries))
		}

		want := Entry{
			Timestamp:        time.Date(2026, 7, 18, 3, 10, 56, 123000000, time.UTC),
			User:             "alice",
			Dbname:           "mydb",
			Pid:              1333,
			RemoteHost:       "127.0.0.1",
			RemotePort:       54321,
			SessionID:        "5f2b1a3c.1335",
			LineNum:          5,
			PS:               "SELECT",
			SessionStart:     time.Date(2026, 7, 18, 3, 0, 0, 0, time.UTC),
			VXID:             "3/47",
			TXID:             1001,
			ErrorSeverity:    "LOG",
			StateCode:        "00000",
			Message:          "duration: 1.234 ms",
			Detail:           "some detail",
			Hint:             "some hint",
			InternalQuery:    "SELECT 2",
			InternalPosition: 3,
			Context:          "some context",
			Statement:        "SELECT 1",
			CursorPosition:   7,
			FuncName:         "CopyFrom",
			FileName:         "copy.c",
			FileLineNum:      123,
			ApplicationName:  "myapp",
			BackendType:      "client backend",
			LeaderPid:        42,
			QueryID:          99,
		}
		got := entries[0]
		if !got.Timestamp.Equal(want.Timestamp) || !got.SessionStart.Equal(want.SessionStart) {
			t.Fatalf("got timestamps %v/%v, want %v/%v", got.Timestamp, got.SessionStart, want.Timestamp, want.SessionStart)
		}
		got.Timestamp, want.Timestamp = time.Time{}, time.Time{}
		got.SessionStart, want.SessionStart = time.Time{}, time.Time{}
		if got != want {
			t.Fatalf("got %+v, want %+v", got, want)
		}
	})

	t.Run("multiple entries", func(t *testing.T) {
		const lines = `{"timestamp":"2026-07-18 03:10:56.000 UTC","pid":1}
{"timestamp":"2026-07-18 03:10:57.000 UTC","pid":2}
{"timestamp":"2026-07-18 03:10:58.000 UTC","pid":3}
`
		entries, err := collect(NewJSONScanner(strings.NewReader(lines)))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(entries) != 3 {
			t.Fatalf("got %d entries, want 3", len(entries))
		}
		for i, want := range []int32{1, 2, 3} {
			if entries[i].Pid != want {
				t.Errorf("entry %d: got pid %d, want %d", i, entries[i].Pid, want)
			}
		}
	})

	t.Run("optional fields omitted", func(t *testing.T) {
		const line = `{"timestamp":"2026-07-18 03:10:56.000 UTC","pid":1333}`
		entries, err := collect(NewJSONScanner(strings.NewReader(line)))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(entries) != 1 {
			t.Fatalf("got %d entries, want 1", len(entries))
		}
		if entries[0].User != "" || entries[0].Dbname != "" || !entries[0].SessionStart.IsZero() {
			t.Errorf("got %+v, want all optional fields zero", entries[0])
		}
	})

	t.Run("malformed JSON returns error", func(t *testing.T) {
		entries, err := collect(NewJSONScanner(strings.NewReader(`{"timestamp": not valid json`)))
		if err == nil {
			t.Fatalf("expected an error, got nil")
		}
		if len(entries) != 0 {
			t.Fatalf("got %d entries, want 0", len(entries))
		}
	})

	t.Run("malformed timestamp returns error", func(t *testing.T) {
		entries, err := collect(NewJSONScanner(strings.NewReader(`{"timestamp":"not a timestamp","pid":1}`)))
		if err == nil {
			t.Fatalf("expected an error, got nil")
		}
		if len(entries) != 0 {
			t.Fatalf("got %d entries, want 0", len(entries))
		}
	})

	t.Run("malformed session_start returns error", func(t *testing.T) {
		entries, err := collect(NewJSONScanner(strings.NewReader(`{"timestamp":"2026-07-18 03:10:56.000 UTC","session_start":"not a timestamp","pid":1}`)))
		if err == nil {
			t.Fatalf("expected an error, got nil")
		}
		if len(entries) != 0 {
			t.Fatalf("got %d entries, want 0", len(entries))
		}
	})

	t.Run("partial results returned alongside error", func(t *testing.T) {
		const lines = `{"timestamp":"2026-07-18 03:10:56.000 UTC","pid":1}
not valid json
`
		entries, err := collect(NewJSONScanner(strings.NewReader(lines)))
		if err == nil {
			t.Fatalf("expected an error, got nil")
		}
		if len(entries) != 1 {
			t.Fatalf("got %d entries, want 1", len(entries))
		}
		if entries[0].Pid != 1 {
			t.Errorf("got pid %d, want 1", entries[0].Pid)
		}
	})
}

func TestJSONScannerReleasesLineBuffer(t *testing.T) {
	big := `{"timestamp":"2026-07-18 03:10:56.000 UTC","pid":1,"message":"` + strings.Repeat("a", maxRetainedLine+1024) + `"}` + "\n"
	small := `{"timestamp":"2026-07-18 03:10:57.000 UTC","pid":2,"message":"ok"}` + "\n"
	s := NewJSONScanner(strings.NewReader(big + small))
	if !s.Scan() || len(s.Entry().Message) != maxRetainedLine+1024 {
		t.Fatalf("first scan failed: err=%v", s.Err())
	}
	if !s.Scan() || s.Entry().Message != "ok" {
		t.Fatalf("second scan failed: err=%v", s.Err())
	}
	if cap(s.stream.Buf) > maxRetainedLine {
		t.Fatalf("lineBuf retained %d bytes, want <= %d", cap(s.stream.Buf), maxRetainedLine)
	}
	if s.Scan() || s.Err() != nil {
		t.Fatalf("expected clean EOF, err=%v", s.Err())
	}
}

func TestJSONScannerAdjacentLargeRecords(t *testing.T) {
	old := maxRecord
	maxRecord = 256
	defer func() { maxRecord = old }()

	rec := func(pid string) string {
		return `{"timestamp":"2026-07-18 03:10:56.000 UTC","pid":` + pid + `,"message":"` + strings.Repeat("x", 150) + `"}` + "\n"
	}
	// Combined input exceeds maxRecord, while each individual record fits.
	entries, err := collect(NewJSONScanner(strings.NewReader(rec("1") + rec("2") + rec("3"))))
	if err != nil || len(entries) != 3 {
		t.Fatalf("got %d entries, err=%v", len(entries), err)
	}
	// Duplicate key overwritten with null clears the earlier value.
	var e Entry
	if err := e.UnmarshalJSON([]byte(`{"timestamp":"2026-07-18 03:10:56.000 UTC","user":"alice","user":null,"pid":5,"pid":null}`)); err != nil {
		t.Fatal(err)
	}
	if e.User != "" || e.Pid != 0 {
		t.Fatalf("expected null overwrite to clear fields: %+v", e)
	}
	for _, field := range []string{"pid", "line_num", "internal_position", "cursor_position", "file_line_num", "leader_pid"} {
		raw := `{"timestamp":"2026-07-18 03:10:56.000 UTC","` + field + `":-1}`
		if err := e.UnmarshalJSON([]byte(raw)); err == nil {
			t.Errorf("accepted negative %s", field)
		}
	}
	if err := e.UnmarshalJSON([]byte(`{"timestamp":"2026-07-18 03:10:56.000 UTC","query_id":-42}`)); err != nil || e.QueryID != -42 {
		t.Errorf("rejected negative query_id: %+v err=%v", e, err)
	}
}
