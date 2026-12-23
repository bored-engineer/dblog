package postgres

import (
	"bytes"
	"encoding/csv"
	"strings"
	"testing"
	"time"
)

// writeCSV encodes records into a single CSV-formatted buffer.
func writeCSV(t *testing.T, records ...[]string) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	for _, record := range records {
		if err := w.Write(record); err != nil {
			t.Fatalf("failed to write CSV record: %v", err)
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		t.Fatalf("failed to flush CSV writer: %v", err)
	}
	return &buf
}

func fullCSVRecord() []string {
	return []string{
		"2026-07-18 03:10:56.123 UTC", // log_time
		"alice",                       // user_name
		"mydb",                        // database_name
		"1333",                        // process_id
		"127.0.0.1:54321",             // connection_from
		"5f2b1a3c.1335",               // session_id
		"5",                           // session_line_num
		"SELECT",                      // command_tag
		"2026-07-18 03:00:00 UTC",     // session_start_time
		"3/47",                        // virtual_transaction_id
		"1001",                        // transaction_id
		"LOG",                         // error_severity
		"00000",                       // sql_state_code
		"duration: 1.234 ms",          // message
		"some detail",                 // detail
		"some hint",                   // hint
		"SELECT 2",                    // internal_query
		"3",                           // internal_query_pos
		"some context",                // context
		"SELECT 1",                    // query
		"7",                           // query_pos
		"CopyFrom, copy.c:123",        // location
		"myapp",                       // application_name
		"client backend",              // backend_type
		"42",                          // leader_pid
		"99",                          // query_id
	}
}

func TestCSVScanner(t *testing.T) {
	t.Run("empty input", func(t *testing.T) {
		entries, err := collect(NewCSVScanner(strings.NewReader("")))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(entries) != 0 {
			t.Fatalf("got %d entries, want 0", len(entries))
		}
	})

	t.Run("full record", func(t *testing.T) {
		entries, err := collect(NewCSVScanner(writeCSV(t, fullCSVRecord())))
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

	t.Run("multiple records", func(t *testing.T) {
		r1, r2 := fullCSVRecord(), fullCSVRecord()
		r1[3], r2[3] = "1", "2" // process_id
		entries, err := collect(NewCSVScanner(writeCSV(t, r1, r2)))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(entries) != 2 {
			t.Fatalf("got %d entries, want 2", len(entries))
		}
		if entries[0].Pid != 1 || entries[1].Pid != 2 {
			t.Errorf("got pids %d/%d, want 1/2", entries[0].Pid, entries[1].Pid)
		}
	})

	t.Run("fewer columns than current format", func(t *testing.T) {
		// Older PostgreSQL versions (pre-13) lack the trailing
		// application_name/backend_type/leader_pid/query_id columns.
		record := fullCSVRecord()[:22]
		entries, err := collect(NewCSVScanner(writeCSV(t, record)))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(entries) != 1 {
			t.Fatalf("got %d entries, want 1", len(entries))
		}
		if entries[0].ApplicationName != "" || entries[0].BackendType != "" || entries[0].LeaderPid != 0 || entries[0].QueryID != 0 {
			t.Errorf("got %+v, want trailing fields zero", entries[0])
		}
	})

	t.Run("malformed CSV returns error", func(t *testing.T) {
		entries, err := collect(NewCSVScanner(strings.NewReader(`"unterminated quote`)))
		if err == nil {
			t.Fatalf("expected an error, got nil")
		}
		if len(entries) != 0 {
			t.Fatalf("got %d entries, want 0", len(entries))
		}
	})

	t.Run("invalid process_id returns error", func(t *testing.T) {
		record := fullCSVRecord()
		record[3] = "not-a-pid"
		_, err := collect(NewCSVScanner(writeCSV(t, record)))
		if err == nil {
			t.Fatalf("expected an error, got nil")
		}
	})

	t.Run("invalid log_time returns error", func(t *testing.T) {
		record := fullCSVRecord()
		record[0] = "not-a-timestamp"
		_, err := collect(NewCSVScanner(writeCSV(t, record)))
		if err == nil {
			t.Fatalf("expected an error, got nil")
		}
	})

	t.Run("invalid session_start_time returns error", func(t *testing.T) {
		record := fullCSVRecord()
		record[8] = "not-a-timestamp"
		_, err := collect(NewCSVScanner(writeCSV(t, record)))
		if err == nil {
			t.Fatalf("expected an error, got nil")
		}
	})

	invalidIntFieldTestCases := []struct {
		name string
		col  int
	}{
		{name: "session_line_num", col: csvSessionLineNum},
		{name: "transaction_id", col: csvTransactionID},
		{name: "internal_query_pos", col: csvInternalQueryPos},
		{name: "query_pos", col: csvQueryPos},
		{name: "leader_pid", col: csvLeaderPID},
		{name: "query_id", col: csvQueryID},
	}
	for _, tc := range invalidIntFieldTestCases {
		t.Run("invalid "+tc.name+" returns error", func(t *testing.T) {
			record := fullCSVRecord()
			record[tc.col] = "not-a-number"
			_, err := collect(NewCSVScanner(writeCSV(t, record)))
			if err == nil {
				t.Fatalf("expected an error, got nil")
			}
		})
	}
	for _, tc := range []struct {
		name string
		col  int
	}{
		{"process_id", csvProcessID},
		{"session_line_num", csvSessionLineNum},
		{"internal_query_pos", csvInternalQueryPos},
		{"query_pos", csvQueryPos},
		{"leader_pid", csvLeaderPID},
	} {
		t.Run("negative "+tc.name+" returns error", func(t *testing.T) {
			record := fullCSVRecord()
			record[tc.col] = "-1"
			if _, err := collect(NewCSVScanner(writeCSV(t, record))); err == nil {
				t.Fatalf("accepted negative %s", tc.name)
			}
		})
	}
}

func TestParseConnectionFrom(t *testing.T) {
	testCases := []struct {
		name     string
		s        string
		wantHost string
		wantPort uint16
	}{
		{name: "empty", s: "", wantHost: ""},
		{name: "host and port", s: "127.0.0.1(54321)", wantHost: "127.0.0.1", wantPort: 54321},
		{name: "unix socket", s: "[local]", wantHost: "[local]"},
		{name: "ipv6 host and port", s: "::1(54321)", wantHost: "::1", wantPort: 54321},
		{name: "malformed port falls back to host", s: "127.0.0.1(notaport)", wantHost: "127.0.0.1(notaport)"},
		{name: "trailing paren with no opening", s: "weird)", wantHost: "weird)"},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			host, port := parseConnectionFrom(tc.s)
			if host != tc.wantHost || port != tc.wantPort {
				t.Errorf("got (%q, %d), want (%q, %d)", host, port, tc.wantHost, tc.wantPort)
			}
		})
	}
	for _, tc := range []struct {
		s        string
		wantHost string
		wantPort uint16
	}{
		{s: "::1:54321", wantHost: "::1", wantPort: 54321},
		{s: "[::1]:54321", wantHost: "::1", wantPort: 54321},
		{s: "[local]", wantHost: "[local]", wantPort: 0},
	} {
		host, port := parseCSVConnectionFrom(tc.s)
		if host != tc.wantHost || port != tc.wantPort {
			t.Errorf("parseCSVConnectionFrom(%q) = (%q, %d), want (%q, %d)", tc.s, host, port, tc.wantHost, tc.wantPort)
		}
	}
}

func TestParseLocation(t *testing.T) {
	testCases := []struct {
		name        string
		s           string
		wantFunc    string
		wantFile    string
		wantLineNum int32
	}{
		{name: "empty", s: ""},
		{name: "func and file", s: "CopyFrom, copy.c:123", wantFunc: "CopyFrom", wantFile: "copy.c", wantLineNum: 123},
		{name: "file only", s: "copy.c:123", wantFile: "copy.c", wantLineNum: 123},
		{name: "no line number", s: "copy.c", wantFile: "copy.c"},
		{name: "non-numeric suffix falls back to whole string", s: "copy.c:abc", wantFile: "copy.c:abc"},
		{name: "negative line falls back to whole string", s: "copy.c:-5", wantFile: "copy.c:-5"},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			funcName, fileName, lineNum := parseLocation(tc.s)
			if funcName != tc.wantFunc || fileName != tc.wantFile || lineNum != tc.wantLineNum {
				t.Errorf("got (%q, %q, %d), want (%q, %q, %d)", funcName, fileName, lineNum, tc.wantFunc, tc.wantFile, tc.wantLineNum)
			}
		})
	}
}

// A lone record cannot be compared with the one before it.
func TestCSVFirstRecordCutOff(t *testing.T) {
	const head = `2026-07-18 03:10:56.123 UTC,"u","d",8,"[local]",6a.8,1,"SELECT",2026-07-18 03:10:56 UTC,1/2,0,LOG,00000,"m"`
	for columns := csvMinColumns; columns <= csvNumColumns+1; columns++ {
		record := head + strings.Repeat(",", columns-csvMinColumns)
		want := columns == 22 || columns == 23 || columns == 24 || columns >= 26
		if got, err := collect(NewCSVScanner(strings.NewReader(record))); (err == nil && len(got) == 1) != want {
			t.Errorf("%d columns: entries=%d err=%v", columns, len(got), err)
		}
	}
}

func TestCSVRecordLineEndings(t *testing.T) {
	for _, msg := range []string{strings.Repeat("x", 70000), "a\r\n" + strings.Repeat("x", 70000) + "\r\nb"} {
		record := fullCSVRecord()
		record[csvMessage] = msg
		lf := writeCSV(t, record).String()
		win := strings.ReplaceAll(lf, "\n", "\r\n")
		for _, input := range []string{lf + win, win + lf, win + strings.TrimSuffix(win, "\r\n")} {
			s := NewCSVScanner(strings.NewReader(input))
			got, err := collect(s)
			if err != nil || len(got) != 2 || got[0].Message != msg || got[1].Message != msg {
				t.Errorf("CSV message changed or rejected: rows=%d, error=%v", len(got), err)
			}
		}
	}
}
