package pglog

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func scanText(t *testing.T, log string) ([]Entry, *TextScanner) {
	t.Helper()
	s := NewTextScanner(strings.NewReader(log))
	entries, err := collect(s)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	return entries, s
}

func TestTextRemoteAddresses(t *testing.T) {
	testCases := []struct {
		name, remote, wantHost string
		wantPort               uint16
	}{
		{"ipv6 loopback", "::1(54321)", "::1", 54321},
		{"ipv6", "2001:db8::5(5432)", "2001:db8::5", 5432},
		{"ipv4-mapped ipv6", "::ffff:10.0.0.1(5432)", "::ffff:10.0.0.1", 5432},
		{"unix socket", "[local]", "[local]", 0},
		{"background", "", "", 0},
	}
	for _, tc := range testCases {
		for _, prefix := range []string{
			"2026-07-18 03:10:57 UTC:" + tc.remote + ":alice@mydb:[1334]:",
			"2026-07-18 03:10:57.000 UTC:" + tc.remote + ":alice@mydb:[1334]:7:00000:2026-07-18 03:00:00 UTC:3/4:0:5f2b.536:psql:",
		} {
			t.Run(tc.name, func(t *testing.T) {
				entries, s := scanText(t, prefix+"LOG:  hi\n")
				if len(entries) != 1 || s.Skipped() != 0 {
					t.Fatalf("got %d entries, %d skipped", len(entries), s.Skipped())
				}
				e := entries[0]
				if e.RemoteHost != tc.wantHost || e.RemotePort != tc.wantPort || e.User != "alice" || e.Dbname != "mydb" || e.Pid != 1334 || e.Message != "hi" {
					t.Errorf("got %+v", e)
				}
			})
		}
	}
}

func TestTextIdentifiersWithSeparators(t *testing.T) {
	entries, _ := scanText(t, "2026-07-18 03:10:57 UTC:10.0.0.1(5):we:ird@user@example.com@my:db:[7]:LOG:  hi\n")
	if len(entries) != 1 || entries[0].User != "we:ird@user@example.com" || entries[0].Dbname != "my:db" || entries[0].Pid != 7 {
		t.Fatalf("got %+v", entries)
	}

	const verbose = "2026-07-18 03:10:56.123 UTC:1.2.3.4(5):a@b:[1]:5:00000:2026-07-18 03:00:00 UTC:3/47:1001:5f2b.1:"
	for app, want := range map[string]string{"LOG": "LOG", "my:app": "my:app", "": "", "x: LOG": "x: LOG"} {
		entries, _ := scanText(t, verbose+app+":ERROR:  boom\n")
		if len(entries) != 1 || entries[0].ApplicationName != want || entries[0].ErrorSeverity != "ERROR" || entries[0].Message != "boom" {
			t.Errorf("app %q: got %+v", app, entries)
		}
	}
}

func TestTextAuxiliaryLines(t *testing.T) {
	const p = "2026-07-18 03:10:57 UTC:10.0.0.1(5):a@b:[1]:"
	log := p + "ERROR:  duplicate key value\n" +
		p + "DETAIL:  Key (id)=(1)\n\talready exists.\n" +
		p + "HINT:  Try another.\n" +
		p + "QUERY:  SELECT 1\n" +
		p + "CONTEXT:  PL/pgSQL function f()\n" +
		p + "CONTEXT:  second context\n" +
		p + "LOCATION:  _bt_check_unique, nbtinsert.c:666\n" +
		p + "STATEMENT:  INSERT INTO t\n\tVALUES (1)\n" +
		p + "LOG:  next\n"
	entries, s := scanText(t, log)
	if len(entries) != 2 || s.Skipped() != 0 {
		t.Fatalf("got %d entries, %d skipped: %+v", len(entries), s.Skipped(), entries)
	}
	e := entries[0]
	want := Entry{
		Timestamp: e.Timestamp, RemoteHost: "10.0.0.1", RemotePort: 5, User: "a", Dbname: "b", Pid: 1,
		ErrorSeverity: "ERROR", Message: "duplicate key value",
		Detail: "Key (id)=(1)\nalready exists.", Hint: "Try another.", InternalQuery: "SELECT 1",
		Context: "PL/pgSQL function f()\nsecond context", FuncName: "_bt_check_unique", FileName: "nbtinsert.c", FileLineNum: 666,
		Statement: "INSERT INTO t\nVALUES (1)",
	}
	if e != want {
		t.Errorf("got  %+v\nwant %+v", e, want)
	}
	if entries[1].Message != "next" || entries[1].Statement != "" {
		t.Errorf("auxiliary lines leaked into the next entry: %+v", entries[1])
	}
}

func TestTextAuxiliaryLineWithoutEntry(t *testing.T) {
	entries, _ := scanText(t, "2026-07-18 03:10:57.000 UTC [9] DETAIL:  orphan\n")
	if len(entries) != 1 || entries[0].ErrorSeverity != "DETAIL" || entries[0].Message != "orphan" {
		t.Fatalf("got %+v", entries)
	}
}

func TestTextUnindentedLinesAreSkipped(t *testing.T) {
	entries, s := scanText(t, "junk before\n2026-07-18 03:10:57 UTC::@:[1]:LOG:  hi\n\tmore\nTRAP: failed Assert\n\tafter junk\n")
	if len(entries) != 1 || entries[0].Message != "hi\nmore\nafter junk" || s.Skipped() != 2 {
		t.Fatalf("got %+v, %d skipped", entries, s.Skipped())
	}
	s.Reset(strings.NewReader(""))
	if s.Skipped() != 0 {
		t.Error("Reset kept the skipped count")
	}
}

func TestTextContinuationKeepsUserTabs(t *testing.T) {
	entries, _ := scanText(t, "2026-07-18 03:10:57 UTC::@:[1]:LOG:  SELECT\n\t\tFROM t\n")
	if len(entries) != 1 || entries[0].Message != "SELECT\n\tFROM t" {
		t.Fatalf("got %q", entries[0].Message)
	}
}

func TestTextTimeZones(t *testing.T) {
	entries, _ := scanText(t, "2026-07-18 03:10:57.000 -03 [1] LOG:  hi\n")
	if len(entries) != 1 || !entries[0].Timestamp.Equal(time.Date(2026, 7, 18, 6, 10, 57, 0, time.UTC)) {
		t.Fatalf("got %+v", entries)
	}

	for _, log := range []string{
		"2026-07-18 03:10:57.000 PST [1] LOG:  hi\n",
		"2026-07-18 03:10:57 CEST:1.2.3.4(5):a@b:[1]:LOG:  hi\n",
		"2026-07-18 03:10:56.123 UTC:1.2.3.4(5):a@b:[1]:5:00000:2026-07-18 03:00:00 EST:3/47:1001:5f2b.1:app:LOG:  hi\n",
	} {
		_, err := collect(NewTextScanner(strings.NewReader("2026-07-18 03:10:57 UTC::@:[1]:LOG:  first\n" + log)))
		var zerr *UnsupportedZoneError
		if !errors.As(err, &zerr) || !strings.Contains(err.Error(), "line 2") {
			t.Errorf("%q: got %v, want an UnsupportedZoneError on line 2", log, err)
		}
	}

	// A line that is not a log prefix is not an error, whatever its zone.
	entries, s := scanText(t, "2026-07-18 03:10:57 PST is not a prefix\n")
	if len(entries) != 0 || s.Skipped() != 1 {
		t.Fatalf("got %+v", entries)
	}
}

func TestCSVErrors(t *testing.T) {
	testCases := []struct{ name, input, want string }{
		{"too few columns", "2026-07-18 03:10:57.000 UTC,a,b\n", "line 1: csvlog record has 3 columns"},
		{"missing log_time", ",,,1,,,,,,,,LOG,00000,hi\n", "line 1: csvlog record has no log_time"},
		{"bad zone", "2026-07-18 03:10:57.000 UTC,,,1,,,,,,,,LOG,00000,a\n2026-07-18 03:10:57.000 CEST,,,1,,,,,,,,LOG,00000,b\n", "line 2: failed to parse log_time"},
		{"bad session start", "2026-07-18 03:10:57.000 UTC,,,1,,,,,nope,,,LOG,00000,a\n", "session_start_time"},
		{"multi-line record", "2026-07-18 03:10:57.000 UTC,,,1,,,,,,,,LOG,00000,\"a\nb\"\n2026-07-18 03:10:57.000 UTC,,,x,,,,,,,,LOG,00000,c\n", "line 3: failed to parse process_id"},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := collect(NewCSVScanner(strings.NewReader(tc.input)))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

func TestJSONErrors(t *testing.T) {
	const good = `{"timestamp":"2026-07-18 03:10:57.000 UTC","pid":1}` + "\n"
	testCases := []struct{ name, input, want string }{
		{"missing timestamp", good + `{"pid":1}`, "byte offset 51 has no timestamp"},
		{"bad zone", good + `{"timestamp":"2026-07-18 03:10:57.000 CEST"}`, "byte offset 51"},
		{"syntax", good + `{"timestamp":`, "byte offset 51"},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			entries, err := collect(NewJSONScanner(strings.NewReader(tc.input)))
			if len(entries) != 1 || err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %d entries, err %v, want %q", len(entries), err, tc.want)
			}
		})
	}
}

func TestEntryJSONRoundTrip(t *testing.T) {
	want := Entry{
		Timestamp:    time.Date(2026, 7, 18, 3, 10, 56, 123000000, time.UTC),
		SessionStart: time.Date(2026, 7, 18, 3, 0, 0, 0, time.UTC),
		User:         "alice", Pid: 7, TXID: 9, QueryID: -5, Message: "hi\nthere", RemotePort: 5432,
		StateCode: "00000",
	}
	b, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "state_code") {
		t.Fatalf("successful completion SQLSTATE not omitted: %s", b)
	}
	if !strings.Contains(string(b), `"timestamp":"2026-07-18 03:10:56.123 UTC"`) || !strings.Contains(string(b), `"session_start":"2026-07-18 03:00:00 UTC"`) {
		t.Fatalf("unexpected encoding %s", b)
	}
	var got Entry
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}

	b, err = json.Marshal(Entry{Timestamp: want.Timestamp})
	if err != nil || strings.Contains(string(b), "session_start") || strings.Contains(string(b), "user") {
		t.Fatalf("zero fields not omitted: %s %v", b, err)
	}
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
}

func TestTextNormalization(t *testing.T) {
	const p = "2026-07-18 03:10:57 UTC:10.0.0.1(5):[unknown]@[unknown]:[1]:"
	testCases := []struct {
		name, line string
		want       Entry
	}{
		{"verbose sqlstate", "LOG:  00000: ready", Entry{StateCode: "00000", Message: "ready"}},
		{"verbose custom sqlstate", "ERROR:  P0001: custom", Entry{StateCode: "P0001", Message: "custom"}},
		{"pgaudit is not a sqlstate", "LOG:  AUDIT: SESSION,1,1,READ,SELECT,,,SELECT 1,<none>", Entry{Message: "AUDIT: SESSION,1,1,READ,SELECT,,,SELECT 1,<none>"}},
		{"lowercase is not a sqlstate", "LOG:  ab123: x", Entry{Message: "ab123: x"}},
		{"cursor position", "ERROR:  42601: syntax error at or near \"SELET\" at character 1", Entry{StateCode: "42601", Message: `syntax error at or near "SELET"`, CursorPosition: 1}},
		{"not a position", "LOG:  stopped at character 0", Entry{Message: "stopped at character 0"}},
		{"position needs digits", "LOG:  stopped at character x", Entry{Message: "stopped at character x"}},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			entries, _ := scanText(t, p+tc.line+"\n")
			if len(entries) != 1 {
				t.Fatalf("got %+v", entries)
			}
			got := entries[0]
			want := tc.want
			want.Timestamp, want.RemoteHost, want.RemotePort, want.Pid = got.Timestamp, "10.0.0.1", 5, 1
			want.ErrorSeverity = got.ErrorSeverity
			if got != want {
				t.Errorf("got  %+v\nwant %+v", got, want)
			}
		})
	}

	// A position on an entry with an internal query belongs to that query.
	entries, _ := scanText(t, p+"ERROR:  42703: column \"x\" does not exist at character 8\n"+p+"QUERY:  SELECT x\n")
	if len(entries) != 1 || entries[0].InternalPosition != 8 || entries[0].CursorPosition != 0 || entries[0].Message != `column "x" does not exist` {
		t.Fatalf("got %+v", entries)
	}

	// The verbose SQLSTATE must agree with %e when both are present.
	entries, _ = scanText(t, "2026-07-18 03:10:56.123 UTC:1.2.3.4(5):a@b:[1]:5:42601:2026-07-18 03:00:00 UTC:3/47:0:5f2b.1:[unknown]:LOG:  00000: mismatch\n")
	if len(entries) != 1 || entries[0].Message != "00000: mismatch" || entries[0].ApplicationName != "" {
		t.Fatalf("got %+v", entries)
	}
}

func TestParseCSVConnectionFrom(t *testing.T) {
	for in, want := range map[string]struct {
		host string
		port uint16
	}{
		"127.0.0.1:54321":  {"127.0.0.1", 54321},
		"::1:54321":        {"::1", 54321},
		"2001:db8::5:5432": {"2001:db8::5", 5432},
		"[local]":          {"[local]", 0},
		"":                 {"", 0},
		"host.example":     {"host.example", 0},
		"127.0.0.1(54321)": {"127.0.0.1", 54321},
		"bad:port":         {"bad:port", 0},
		"neg:-1":           {"neg:-1", 0},
		"trailing:":        {"trailing:", 0},
	} {
		if host, port := parseCSVConnectionFrom(in); host != want.host || port != want.port {
			t.Errorf("parseCSVConnectionFrom(%q) = %q, %d; want %q, %d", in, host, port, want.host, want.port)
		}
	}
}

func TestJSONDefaultStateCode(t *testing.T) {
	entries, err := collect(NewJSONScanner(strings.NewReader(`{"timestamp":"2026-07-18 03:10:57.000 UTC","pid":1}{"timestamp":"2026-07-18 03:10:57.000 UTC","pid":1,"state_code":"42601"}`)))
	if err != nil || len(entries) != 2 || entries[0].StateCode != "00000" || entries[1].StateCode != "42601" {
		t.Fatalf("got %+v, %v", entries, err)
	}
}

func TestTranslatedText(t *testing.T) {
	const p = "2026-12-21 19:22:15.126 UTC:127.0.0.1(61339):postgres@postgres:[93980]:"
	const tail = ":42883:2026-12-21 19:22:15 UTC:1/3:0:6b297c67.16f1c:app:"
	in := strings.Join([]string{
		p + "1" + tail + "FEHLER:  42883: Funktion f() existiert nicht bei Zeichen 8",
		p + "2" + tail + "TIPP:  Ein Tipp.",
		p + "3" + tail + "ORT:  ParseFuncOrColumn, parse_func.c:629",
		p + "4" + tail + "ANWEISUNG:  SELECT f()",
		p + "5" + tail + "HATA:  42883: hata 9 karakterinde ",
		p + "6" + tail + "AYRINTI:ayrıntı",
		p + "7" + tail + "SORGU:SELECT x",
		p + "8" + tail + "ERROR:  42883: エラー(12文字目)",
		p + "9" + tail + "ОШИБКА:  42883: ошибка (символ 3)",
		p + "10" + tail + "PILE D'APPEL : \n\t1 frame\n\t2 frame",
		p + "11" + tail + "გაფრთხილება:  ambiguous",
		"2026-12-21 19:22:15.088 UTC:127.0.0.1(61338):[unbekannt]@[unbekannt]:[93977]:1:00000:2026-12-21 19:22:15 UTC::0:6b297c67.16f19:[unbekannt]:LOG:  00000: Verbindung empfangen",
	}, "\n") + "\n"
	entries, err := collect(NewTextScanner(strings.NewReader(in)))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 6 {
		t.Fatalf("got %d entries: %+v", len(entries), entries)
	}
	de, tr, ja, ru, ka, unknown := entries[0], entries[1], entries[2], entries[3], entries[4], entries[5]
	if de.ErrorSeverity != "ERROR" || de.Message != "Funktion f() existiert nicht" || de.CursorPosition != 8 ||
		de.Hint != "Ein Tipp." || de.FuncName != "ParseFuncOrColumn" || de.FileLineNum != 629 || de.Statement != "SELECT f()" {
		t.Errorf("German: %+v", de)
	}
	// With an internal query, the position belongs to it.
	if tr.ErrorSeverity != "ERROR" || tr.Message != "hata" || tr.InternalPosition != 9 || tr.Detail != "ayrıntı" ||
		tr.InternalQuery != "SELECT x" {
		t.Errorf("Turkish: %+v", tr)
	}
	if ja.Message != "エラー" || ja.CursorPosition != 12 {
		t.Errorf("Japanese: %+v", ja)
	}
	if ru.ErrorSeverity != "ERROR" || ru.Message != "ошибка" || ru.CursorPosition != 3 || ru.Backtrace != "1 frame\n2 frame" {
		t.Errorf("Russian with French backtrace: %+v", ru)
	}
	// Georgian uses one word for NOTICE and WARNING.
	if ka.ErrorSeverity != "გაფრთხილება" || ka.Message != "ambiguous" {
		t.Errorf("Georgian: %+v", ka)
	}
	if unknown.User != "" || unknown.Dbname != "" || unknown.ApplicationName != "" || unknown.Message != "Verbindung empfangen" {
		t.Errorf("translated [unknown]: %+v", unknown)
	}
}

func TestCutPosition(t *testing.T) {
	testCases := []struct {
		in, rest string
		pos      int32
	}{
		{"x at character 8", "x", 8},
		{"x at character 08", "x at character 08", 0},
		{"x at character ", "x at character ", 0},
		{"x bei Zeichen 12", "x", 12},
		{"x 5 karakterinde ", "x", 5},
		{"x(3文字目)", "x", 3},
		{"x 在第 4 個字元處", "x", 4},
		{"x 7 번째 문자 부근", "x", 7},
		{"no position", "no position", 0},
	}
	for _, tc := range testCases {
		rest, pos, ok := cutPosition(tc.in)
		if rest != tc.rest || pos != tc.pos || ok != (tc.pos != 0) {
			t.Errorf("cutPosition(%q) = %q, %d, %v", tc.in, rest, pos, ok)
		}
	}
}

func TestTextLongLine(t *testing.T) {
	// PostgreSQL logs statements of up to 1 GB on one line.
	statement := "INSERT INTO t VALUES " + strings.Repeat("(1),", 5<<20) + "(1)"
	in := "2026-07-18 03:10:56.123 UTC [1] LOG:  statement: " + statement + "\n" +
		"2026-07-18 03:10:56.124 UTC [1] LOG:  next\n"
	entries, err := collect(NewTextScanner(strings.NewReader(in)))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 || entries[0].Message != "statement: "+statement || entries[1].Message != "next" {
		t.Fatalf("got %d entries", len(entries))
	}
}

func TestTextCarriageReturns(t *testing.T) {
	in := "2026-07-18 03:10:56.123 UTC [1] LOG:  statement: SELECT 'a\r\n\tb',\r\n\t 1\n" +
		"2026-07-18 03:10:56.123 UTC [1] LOG:  bare\rcr\n"
	entries, err := collect(NewTextScanner(strings.NewReader(in)))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 || entries[0].Message != "statement: SELECT 'a\r\nb',\r\n 1" || entries[1].Message != "bare\rcr" {
		t.Fatalf("got %+v", entries)
	}
}

func TestCSVTranslatedSeverity(t *testing.T) {
	in := `2026-12-21 19:11:29.590 UTC,"postgres","postgres",93088,"127.0.0.1:61280",6b297a71.16ba0,4,"SELECT",2026-12-21 19:11:29 UTC,3/3,0,FEHLER,22012,"Division durch Null",,,,,,"SELECT 1/0",,,"psql","client backend",,0` + "\n"
	entries, err := collect(NewCSVScanner(strings.NewReader(in)))
	if err != nil || len(entries) != 1 || entries[0].ErrorSeverity != "ERROR" {
		t.Fatalf("got %+v, %v", entries, err)
	}
}
