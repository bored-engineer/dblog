package sqlserver

import (
	"bytes"
	"encoding/binary"
	"os"
	"reflect"
	"strings"
	"testing"
	"testing/iotest"
	"time"
	"unicode/utf16"
)

func encodeUTF16(s string, order binary.ByteOrder, withBOM bool) []byte {
	var buf bytes.Buffer
	if withBOM {
		if order == binary.LittleEndian {
			buf.Write([]byte{0xff, 0xfe})
		} else {
			buf.Write([]byte{0xfe, 0xff})
		}
	}
	for _, u := range utf16.Encode([]rune(s)) {
		var b [2]byte
		order.PutUint16(b[:], u)
		buf.Write(b[:])
	}
	return buf.Bytes()
}

func collectEntries(t *testing.T, s *Scanner) ([]Entry, []int64) {
	t.Helper()
	var entries []Entry
	var lines []int64
	for s.Scan() {
		entries = append(entries, s.Entry())
		lines = append(lines, s.Line())
	}
	if err := s.Err(); err != nil {
		t.Fatal(err)
	}
	return entries, lines
}

func TestErrorLogFixturesAndUTF16(t *testing.T) {
	utf8Data, err := os.ReadFile("testdata/ERRORLOG")
	if err != nil {
		t.Fatal(err)
	}
	want, wantLines := collectEntries(t, NewScanner(bytes.NewReader(utf8Data), ErrorLog))
	if len(want) != 14 {
		t.Fatalf("got %d entries, want 14", len(want))
	}
	if !strings.Contains(want[0].Message, "Copyright (c) 2022") || wantLines[0] != 1 {
		t.Fatalf("entry 0: line=%d msg=%q", wantLines[0], want[0].Message)
	}
	if want[4].SPID == nil || *want[4].SPID != 9 || want[4].ProcessInfo != "spid9s" {
		t.Fatalf("spid9s: %+v", want[4])
	}
	// Line 12 + 13 fold into a single record starting at line 12.
	loginFail := want[8]
	if wantLines[8] != 12 || loginFail.ErrorNumber == nil || *loginFail.ErrorNumber != 18456 ||
		loginFail.Severity == nil || *loginFail.Severity != 14 || loginFail.State == nil || *loginFail.State != 8 ||
		!strings.HasPrefix(loginFail.Message, "Login failed for user 'sa'.") ||
		strings.Count(loginFail.Raw, "\n") != 1 {
		t.Fatalf("folded login failure: line=%d %+v", wantLines[8], loginFail)
	}

	// Identical results across UTF-16LE with BOM, UTF-16BE with BOM, BOM-less
	// UTF-16LE after a leading NUL hole, CRLF endings, and 1-byte streaming reads.
	crlfText := strings.ReplaceAll(string(utf8Data), "\n", "\r\n")
	variants := map[string][]byte{
		"utf8-bom":        append([]byte{0xef, 0xbb, 0xbf}, utf8Data...),
		"utf16le-bom":     encodeUTF16(crlfText, binary.LittleEndian, true),
		"utf16be-bom":     encodeUTF16(crlfText, binary.BigEndian, true),
		"utf16le-no-bom":  append(make([]byte, 17), encodeUTF16(string(utf8Data), binary.LittleEndian, false)...),
		"utf16le-crlf-1b": encodeUTF16(crlfText, binary.LittleEndian, true),
	}
	for name, payload := range variants {
		t.Run(name, func(t *testing.T) {
			s := NewScanner(bytes.NewReader(payload), ErrorLog)
			if strings.HasSuffix(name, "-1b") {
				s = NewScanner(iotest.OneByteReader(bytes.NewReader(payload)), ErrorLog)
			}
			got, gotLines := collectEntries(t, s)
			if !reflect.DeepEqual(got, want) || !reflect.DeepEqual(gotLines, wantLines) {
				t.Fatalf("%s mismatch:\ngotLines=%v wantLines=%v\ngot[8]=%+v\nwant[8]=%+v", name, gotLines, wantLines, got[8], want[8])
			}
		})
	}
}

func TestErrorHeaderFoldingEdgeCases(t *testing.T) {
	const log = `preamble line
2026-07-18 14:23:05.00 Logon       Error: 18456, Severity: 14, State: 5.
2026-07-18 14:23:05.00 Logon       Error: 18456, Severity: 14, State: 8.
2026-07-18 14:23:05.01 Logon       Login failed for user 'bob'. [CLIENT: 10.0.0.1]
2026-07-18 14:23:06.00 spid52      Error: 50000, Severity: 16, State: 1.
2026-07-18 14:23:06.00 spid53      Different session interleaved.
2026-07-18 14:23:15.00 spid60      Error: 50001, Severity: 16, State: 2.
2026-07-18 14:23:30.00 spid60      Too late to fold (> 5s).
2026-07-18 14:23:31.00 spid61      Error: 50002, Severity: 16, State: 3.
`
	s := NewScanner(strings.NewReader(log), ErrorLog)
	got, lines := collectEntries(t, s)
	if s.Skipped() != 1 {
		t.Fatalf("skipped=%d, want 1", s.Skipped())
	}
	if len(got) != 7 {
		t.Fatalf("got %d entries, want 7: %+v", len(got), got)
	}
	// First Error: followed by another Error: remains standalone at line 2.
	if lines[0] != 2 || *got[0].State != 5 || got[0].Message != "Error: 18456, Severity: 14, State: 5." {
		t.Fatalf("entry 0: line=%d %+v", lines[0], got[0])
	}
	// Second Error: folds with line 4.
	if lines[1] != 3 || *got[1].State != 8 || !strings.HasPrefix(got[1].Message, "Login failed") {
		t.Fatalf("entry 1: line=%d %+v", lines[1], got[1])
	}
	// Different ProcessInfo (spid52 vs spid53) does not fold.
	if lines[2] != 5 || *got[2].ErrorNumber != 50000 || lines[3] != 6 || got[3].ErrorNumber != nil {
		t.Fatalf("entries 2..3: %+v %+v", got[2], got[3])
	}
	// > 5s gap does not fold.
	if lines[4] != 7 || *got[4].ErrorNumber != 50001 || lines[5] != 8 || got[5].ErrorNumber != nil {
		t.Fatalf("entries 4..5: %+v %+v", got[4], got[5])
	}
	// Trailing header at EOF stays standalone.
	if lines[6] != 9 || *got[6].ErrorNumber != 50002 {
		t.Fatalf("entry 6: %+v", got[6])
	}
}

func TestUTF16Repair(t *testing.T) {
	// Unpaired high surrogate (0xD800) followed by 'A', plus trailing odd byte.
	var raw bytes.Buffer
	raw.Write([]byte{0xff, 0xfe})
	for _, r := range "2026-07-18 14:23:01.00 Server      bad " {
		var b [2]byte
		binary.LittleEndian.PutUint16(b[:], uint16(r))
		raw.Write(b[:])
	}
	raw.Write([]byte{0x00, 0xd8}) // unpaired high surrogate
	raw.Write([]byte{'!', 0x00, '\n', 0x00})
	raw.WriteByte(0x42) // trailing odd byte on next line
	s := NewScanner(&raw, ErrorLog)
	entries, _ := collectEntries(t, s)
	if len(entries) != 1 || !entries[0].Repaired || !strings.Contains(entries[0].Message, "\uFFFD!") {
		t.Fatalf("got %+v", entries)
	}
}

func TestAgentLogFixtureAndTimezone(t *testing.T) {
	data, err := os.ReadFile("testdata/SQLAGENT.OUT")
	if err != nil {
		t.Fatal(err)
	}
	loc, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	s := NewScanner(bytes.NewReader(data), AgentLog)
	s.Location = loc
	entries, lines := collectEntries(t, s)
	if len(entries) != 5 || !reflect.DeepEqual(lines, []int64{1, 2, 3, 4, 5}) {
		t.Fatalf("got %d entries, lines=%v", len(entries), lines)
	}
	// 2026-07-18 14:23:10 EDT (-04:00) == 18:23:10 UTC.
	if entries[0].Timestamp.Hour() != 18 || entries[0].Level != SeverityInfo || *entries[0].MessageID != 100 {
		t.Fatalf("entry 0: %+v", entries[0])
	}
	if entries[2].Level != SeverityError || *entries[2].MessageID != 298 ||
		entries[2].ErrorNumber == nil || *entries[2].ErrorNumber != 15404 || entries[2].SQLState != "42000" {
		t.Fatalf("entry 2: %+v", entries[2])
	}
	if entries[3].Level != SeverityWarning || *entries[3].MessageID != 396 {
		t.Fatalf("entry 3: %+v", entries[3])
	}
	if entries[4].Level != SeverityInfo || *entries[4].MessageID != 98 {
		t.Fatalf("entry 4: %+v", entries[4])
	}
}

func TestAuditScannerCSVAndJSON(t *testing.T) {
	csvData, err := os.ReadFile("testdata/audit.csv")
	if err != nil {
		t.Fatal(err)
	}
	s := NewAuditScanner(bytes.NewReader(csvData))
	s.KeepRaw = true
	var got []AuditEntry
	var lines []int64
	for s.Scan() {
		got = append(got, s.Entry())
		lines = append(lines, s.Line())
	}
	if err := s.Err(); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || !reflect.DeepEqual(lines, []int64{2, 3}) {
		t.Fatalf("got %d entries at %v", len(got), lines)
	}
	if got[0].ActionID != "LGIF" || got[0].Succeeded == nil || *got[0].Succeeded || got[0].ClientIP != "10.0.0.5" {
		t.Fatalf("got[0]: %+v", got[0])
	}
	if got[1].ActionID != "SL" || !*got[1].Succeeded || *got[1].DurationUS != 12000 ||
		!strings.Contains(got[1].Statement, "\nFROM dbo.orders") || got[1].Raw == "" {
		t.Fatalf("got[1]: %+v", got[1])
	}

	// Also verify UTF-16LE CSV and JSON array with SkipInvalid recovery.
	utf16CSV := encodeUTF16(string(csvData), binary.LittleEndian, true)
	s.Reset(bytes.NewReader(utf16CSV))
	var gotUTF16 []AuditEntry
	for s.Scan() {
		gotUTF16 = append(gotUTF16, s.Entry())
	}
	if s.Err() != nil || len(gotUTF16) != 2 || gotUTF16[1].Statement != got[1].Statement {
		t.Fatalf("utf16 csv: err=%v got=%+v", s.Err(), gotUTF16)
	}

	jsonStream := "[\n" +
		`{"event_time":"2026-07-18 14:23:05.1200000 +00:00","action_id":"LGIS","succeeded":1,"session_id":55,"server_principal_name":"alice","statement":"-- ok"},` + "\n" +
		`{"broken":"cut` + "\n" +
		`{"event_time":"2026-07-18T14:23:09Z","action_id":"BCM ","succeeded":true,"session_id":55,"database_name":"shop","statement":"SELECT 42","duration_milliseconds":7}` + "\n]\n"
	s = NewAuditScanner(strings.NewReader(jsonStream))
	if !s.Scan() || s.Scan() || s.Err() == nil {
		t.Fatalf("expected strict JSON failure, err=%v", s.Err())
	}
	s.Reset(strings.NewReader(jsonStream))
	s.SkipInvalid = true
	var jsonEntries []AuditEntry
	for s.Scan() {
		jsonEntries = append(jsonEntries, s.Entry())
	}
	if s.Err() != nil || len(jsonEntries) != 2 || s.Skipped() == 0 || *jsonEntries[1].DurationUS != 7000 {
		t.Fatalf("recovered json: err=%v skipped=%d entries=%+v", s.Err(), s.Skipped(), jsonEntries)
	}
}

func TestUnsupportedStreamAndDST(t *testing.T) {
	s := NewScanner(strings.NewReader("anything"), "unknown")
	if s.Scan() || s.Err() == nil {
		t.Fatal("accepted unknown stream")
	}

	ny, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	// Nonexistent spring-forward time (2026-03-08 02:30:00 in America/New_York) is not treated as a valid record head.
	gap := "2026-03-08 02:30:00.00 Server      Spring gap\n"
	s = NewScanner(strings.NewReader(gap), ErrorLog)
	s.Location = ny
	if s.Scan() || s.Skipped() != 1 {
		t.Fatalf("accepted nonexistent local time: skipped=%d", s.Skipped())
	}
	// Repeated fall-back time (2026-11-01 01:30:00) resolves to the first occurrence (EDT, -04:00 -> 05:30 UTC).
	fold := "2026-11-01 01:30:00.00 Server      Fall fold\n"
	s = NewScanner(strings.NewReader(fold), ErrorLog)
	s.Location = ny
	if !s.Scan() || s.Entry().Timestamp.Hour() != 5 {
		t.Fatalf("fold resolved to %v, want 05:30 UTC", s.Entry().Timestamp)
	}
}
