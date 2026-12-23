package postgres

import (
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// The fixtures in testdata/pg18 are the stderr, csvlog and jsonlog output of
// the same events from a real PostgreSQL 18 server; see
// testdata/pg18/generate.sh. csvlog is the reference: jsonlog must match it
// exactly, and stderr must match it in every field its prefix carries.
var realCaptures = []struct {
	dir string
	// precision of %t (seconds) or %m (milliseconds)
	precision time.Duration
	// whether the prefix carries %r, %u and %d
	connection bool
	// whether the prefix carries %l %e %s %v %x %c %a
	session bool
	// whether the SQLSTATE is available, from %e or from
	// log_error_verbosity = verbose
	sqlstate bool
}{
	{"verbose", time.Millisecond, true, true, true},
	{"terse", time.Millisecond, true, true, true},
	{"simple", time.Second, true, false, true},
	{"standard", time.Millisecond, false, false, true},
	{"pgaudit-rds", time.Second, true, false, false},
	{"pgaudit-verbose", time.Millisecond, true, true, true},
	// backtraces, carriage returns, and bytes that are not UTF-8
	{"edge", time.Millisecond, true, true, true},
	// lc_messages in German, French, Turkish, Japanese, Korean and Russian
	{"localized", time.Millisecond, true, true, true},
	// auto_explain plans, bound parameters and fastpath calls
	{"structured", time.Millisecond, true, false, true},
}

func loadReal[S Scanner](t *testing.T, path string, newScanner func(io.Reader) S) ([]Entry, S) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	s := newScanner(f)
	entries, err := collect(s)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return entries, s
}

func TestRealLogsAgreeAcrossFormats(t *testing.T) {
	for _, c := range realCaptures {
		t.Run(c.dir, func(t *testing.T) {
			base := filepath.Join("testdata", "pg18", c.dir, "postgresql")
			csvs, _ := loadReal(t, base+".csv", NewCSVScanner)
			jsons, _ := loadReal(t, base+".json", NewJSONScanner)
			texts, text := loadReal(t, base+".log", NewTextScanner)
			if len(csvs) < 50 || len(jsons) != len(csvs) || len(texts) != len(csvs) || text.Skipped() != 0 {
				t.Fatalf("csv=%d json=%d text=%d skipped=%d", len(csvs), len(jsons), len(texts), text.Skipped())
			}
			for i := range csvs {
				if !reflect.DeepEqual(csvs[i], jsons[i]) {
					t.Errorf("entry %d:\ncsv  %+v\njson %+v", i, csvs[i], jsons[i])
				}
				// %l counts prefixed lines, not entries; see Entry.LineNum.
				got := texts[i]
				if c.session && got.LineNum == 0 {
					t.Errorf("entry %d: no line number", i)
				}
				got.LineNum = 0
				// Only stderr records backtraces.
				if got.Backtrace != "" && got.ErrorSeverity != "ERROR" {
					t.Errorf("entry %d: backtrace on a %s", i, got.ErrorSeverity)
				}
				got.Backtrace = ""
				if want := textView(csvs[i], c.precision, c.connection, c.session, c.sqlstate); !reflect.DeepEqual(got, want) {
					t.Errorf("entry %d:\nwant %+v\ntext %+v", i, want, got)
				}
			}
		})
	}
}

// textView returns the part of a csvlog entry a stderr prefix reproduces.
func textView(e Entry, precision time.Duration, connection, session, sqlstate bool) Entry {
	v := Entry{
		Timestamp:        e.Timestamp.Truncate(precision),
		Pid:              e.Pid,
		ErrorSeverity:    e.ErrorSeverity,
		Message:          e.Message,
		Detail:           e.Detail,
		Hint:             e.Hint,
		InternalQuery:    e.InternalQuery,
		InternalPosition: e.InternalPosition,
		Context:          e.Context,
		Statement:        e.Statement,
		CursorPosition:   e.CursorPosition,
		FuncName:         e.FuncName,
		FileName:         e.FileName,
		FileLineNum:      e.FileLineNum,
	}
	if connection {
		v.User, v.Dbname, v.RemoteHost, v.RemotePort = e.User, e.Dbname, e.RemoteHost, e.RemotePort
	}
	// %e carries the SQLSTATE, and so does log_error_verbosity = verbose,
	// which writes it before each message.
	if sqlstate {
		v.StateCode = e.StateCode
	}
	if session {
		v.SessionStart, v.VXID, v.TXID, v.SessionID = e.SessionStart, e.VXID, e.TXID, e.SessionID
		// %q omits application_name for processes without a client
		// connection, such as parallel workers.
		if e.BackendType != "parallel worker" {
			v.ApplicationName = e.ApplicationName
		}
	}
	return v
}

func TestRealLogsCoverage(t *testing.T) {
	var entries []Entry
	for _, dir := range []string{"verbose", "edge", "localized"} {
		e, _ := loadReal(t, filepath.Join("testdata", "pg18", dir, "postgresql.log"), NewTextScanner)
		entries = append(entries, e...)
	}
	has := map[string]bool{}
	for _, e := range entries {
		for name, ok := range map[string]bool{
			"detail":             e.Detail != "",
			"multi-line detail":  strings.Contains(e.Detail, "\n"),
			"hint":               e.Hint != "",
			"context":            e.Context != "",
			"statement":          e.Statement != "",
			"internal query":     e.InternalQuery != "",
			"internal position":  e.InternalPosition != 0,
			"cursor position":    e.CursorPosition != 0,
			"location":           e.FileName != "",
			"ipv6":               e.RemoteHost == "::1",
			"user with @":        e.User == "alice@example.com",
			"database with :":    e.Dbname == "my:db",
			"app with :":         e.ApplicationName == "my:app",
			"app named LOG":      e.ApplicationName == "LOG",
			"FATAL":              e.ErrorSeverity == "FATAL",
			"WARNING":            e.ErrorSeverity == "WARNING",
			"NOTICE":             e.ErrorSeverity == "NOTICE",
			"txid":               e.TXID != 0,
			"backtrace":          strings.HasPrefix(e.Backtrace, "2 ") && strings.Contains(e.Backtrace, "\n3 "),
			"CRLF in statement":  strings.Contains(e.Statement, "'crlf\r\nline' AS a,\r\n 1/0"),
			"bare CR":            strings.Contains(e.Message, "'bare\rcr'"),
			"invalid UTF-8":      strings.Contains(e.Message, "caf\xe9 \xff\xfe"),
			"error in SQL_ASCII": e.Dbname == "ascii_db" && strings.Contains(e.Message, "nosuch_caf\xe9"),
			"German":             strings.Contains(e.Message, "Division durch Null"),
			"French hint":        e.Hint != "" && e.ApplicationName == "app-fr_FR",
			"Turkish detail":     e.Detail == "detail" && e.ApplicationName == "app-tr_TR",
			"Japanese position":  e.CursorPosition != 0 && e.ApplicationName == "app-ja_JP",
			"Korean location":    e.FileName != "" && e.ApplicationName == "app-ko_KR",
			"Russian context":    e.Context != "" && e.ApplicationName == "app-ru_RU",
			"translated query":   e.InternalQuery != "" && e.InternalPosition != 0 && e.ApplicationName == "app-fr_FR",
		} {
			has[name] = has[name] || ok
		}
	}
	for name, ok := range has {
		if !ok {
			t.Errorf("fixtures no longer exercise %s", name)
		}
	}
}

// PostgreSQL on Windows writes its log files in text mode, which turns
// every line feed, those inside values included, into CRLF.
func TestRealLogsWindowsLineEndings(t *testing.T) {
	for _, c := range realCaptures {
		t.Run(c.dir, func(t *testing.T) {
			base := filepath.Join("testdata", "pg18", c.dir, "postgresql")
			for _, f := range []struct {
				ext        string
				newScanner func(io.Reader) Scanner
			}{
				{".csv", func(r io.Reader) Scanner { return NewCSVScanner(r) }},
				{".json", func(r io.Reader) Scanner { return NewJSONScanner(r) }},
				{".log", func(r io.Reader) Scanner { return NewTextScanner(r) }},
			} {
				b, err := os.ReadFile(base + f.ext)
				if err != nil {
					t.Fatal(err)
				}
				want, err := collect(f.newScanner(strings.NewReader(string(b))))
				if err != nil {
					t.Fatal(err)
				}
				windows := strings.ReplaceAll(string(b), "\n", "\r\n")
				got, err := collect(f.newScanner(strings.NewReader(windows)))
				if err != nil {
					t.Fatalf("%s: %v", f.ext, err)
				}
				if !reflect.DeepEqual(got, want) {
					t.Errorf("%s: CRLF file reads differently", f.ext)
				}
			}
		})
	}
}

// The rds-iam capture comes from an RDS instance whose IAM authentication
// writes a libcurl trace to the stderr log for every IAM login; see
// testdata/rds-iam/README.md.
func TestRDSIAMCurlTrace(t *testing.T) {
	const startup = 13 // entries logged before RDS turned on csvlog
	csvs, _ := loadReal(t, filepath.Join("testdata", "rds-iam", "postgresql.csv"), NewCSVScanner)
	raw, err := os.ReadFile(filepath.Join("testdata", "rds-iam", "postgresql.log"))
	if err != nil {
		t.Fatal(err)
	}
	// On the server the trace's HTTP header lines end in CRLF; the RDS
	// download API drops the carriage returns.
	lines := strings.Split(string(raw), "\n")
	for i, l := range lines {
		for _, p := range []string{"> ", "< ", "Host: rdsauthproxy", "Accept: */*", "Content-Length: ", "Content-Type: multipart/"} {
			if strings.HasPrefix(l, p) {
				lines[i] += "\r"
			}
		}
		if l == "" && i < len(lines)-1 {
			lines[i] = "\r"
		}
	}
	// Also verify mid-line interleaving, where libcurl's 2-byte prefix lands on
	// the PostgreSQL entry's line and the trace body lands after it.
	interleaved := strings.Replace(string(raw),
		"* Connection #0 to host rdsauthproxy:1108 left intact\n2026-12-22 03:51:54 UTC:203.0.113.10(52006):iam_user@postgres:[1589]:LOG:  ",
		"* 2026-12-22 03:51:54 UTC:203.0.113.10(52006):iam_user@postgres:[1589]:LOG:  ", 1)
	interleaved = strings.Replace(interleaved,
		"connection authenticated: identity=\"iam_user\" method=pam (/rdsdbdata/config/pg_hba.conf:13)\n",
		"connection authenticated: identity=\"iam_user\" method=pam (/rdsdbdata/config/pg_hba.conf:13)\nConnection #0 to host rdsauthproxy:1108 left intact\n", 1)
	interleaved = strings.Replace(interleaved,
		"2026-12-22 03:51:54 UTC:203.0.113.10(52009):[unknown]@[unknown]:[1601]:LOG:  connection received: host=203.0.113.10 port=52009\n< HTTP/1.1 200 OK\n",
		"< 2026-12-22 03:51:54 UTC:203.0.113.10(52009):[unknown]@[unknown]:[1601]:LOG:  connection received: host=203.0.113.10 port=52009\nHTTP/1.1 200 OK\n", 1)
	if interleaved == string(raw) {
		t.Fatal("failed to construct interleaved curl fixture")
	}
	for name, log := range map[string]string{"downloaded": string(raw), "on server": strings.Join(lines, "\n"), "interleaved": interleaved} {
		t.Run(name, func(t *testing.T) {
			s := NewTextScanner(strings.NewReader(log))
			texts, err := collect(s)
			if err != nil {
				t.Fatal(err)
			}
			// 9 IAM logins, about 17 trace lines each.
			if s.Skipped() < 9*15 {
				t.Errorf("skipped %d lines, want the curl trace", s.Skipped())
			}
			if len(texts) != startup+len(csvs) {
				t.Fatalf("text=%d csv=%d", len(texts), len(csvs))
			}
			for i, c := range csvs {
				got := texts[startup+i]
				if want := textView(c, time.Second, true, false, false); !reflect.DeepEqual(got, want) {
					t.Errorf("entry %d:\nwant %+v\ntext %+v", i, want, got)
				}
			}
			for _, e := range texts {
				b, _ := e.MarshalJSON()
				for _, trace := range []string{"rdsauthproxy", "authenticateRequest", "Content-Length", "upload completely", "\r"} {
					if strings.Contains(string(b), trace) {
						t.Errorf("curl trace %q in entry %s", trace, b)
					}
				}
			}
		})
	}
}
