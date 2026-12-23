package postgres

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestCustomPrefixMatchesRealCaptures(t *testing.T) {
	prefixes := map[string]string{
		"verbose":         "%m:%r:%u@%d:[%p]:%l:%e:%s:%v:%x:%c:%q%a:",
		"terse":           "%m:%r:%u@%d:[%p]:%l:%e:%s:%v:%x:%c:%q%a:",
		"edge":            "%m:%r:%u@%d:[%p]:%l:%e:%s:%v:%x:%c:%q%a:",
		"localized":       "%m:%r:%u@%d:[%p]:%l:%e:%s:%v:%x:%c:%q%a:",
		"pgaudit-verbose": "%m:%r:%u@%d:[%p]:%l:%e:%s:%v:%x:%c:%q%a:",
		"simple":          "%t:%r:%u@%d:[%p]:",
		"pgaudit-rds":     "%t:%r:%u@%d:[%p]:",
		"standard":        "%m [%p] ",
	}
	for dir, prefix := range prefixes {
		t.Run(dir, func(t *testing.T) {
			path := filepath.Join("testdata", "pg18", dir, "postgresql.log")
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			want, err := collect(NewTextScanner(strings.NewReader(string(data))))
			if err != nil {
				t.Fatal(err)
			}
			custom, err := NewTextScannerWithPrefix(strings.NewReader(string(data)), prefix)
			if err != nil {
				t.Fatal(err)
			}
			got, err := collect(custom)
			if err != nil {
				t.Fatal(err)
			}
			if custom.Skipped() != 0 || len(got) != len(want) {
				t.Fatalf("got %d (skipped %d), want %d", len(got), custom.Skipped(), len(want))
			}
			for i := range want {
				if !reflect.DeepEqual(got[i], want[i]) {
					t.Errorf("entry %d:\ngot  %+v\nwant %+v", i, got[i], want[i])
				}
			}
		})
	}
}

func TestBuiltinCloudAndPgBadgerPrefixes(t *testing.T) {
	testCases := []struct {
		name  string
		line  string
		check func(t *testing.T, e Entry)
	}{
		{
			name: "pgBadger",
			line: "2026-07-18 03:10:56 UTC [1333]: [5-1] user=alice,db=mydb,app=psql,client=10.0.0.5 LOG:  statement: SELECT 1\n",
			check: func(t *testing.T, e Entry) {
				if e.Pid != 1333 || e.LineNum != 5 || e.User != "alice" || e.Dbname != "mydb" || e.ApplicationName != "psql" || e.RemoteHost != "10.0.0.5" || e.Message != "statement: SELECT 1" {
					t.Fatalf("%+v", e)
				}
			},
		},
		{
			name: "Cloud SQL",
			line: "2026-07-18 03:10:56.123 UTC [42]: [3-1] db=appdb,user=appuser ERROR:  relation \"t\" does not exist\n",
			check: func(t *testing.T, e Entry) {
				if e.Pid != 42 || e.LineNum != 3 || e.Dbname != "appdb" || e.User != "appuser" || e.ErrorSeverity != "ERROR" || e.Timestamp.Nanosecond() != 123000000 {
					t.Fatalf("%+v", e)
				}
			},
		},
		{
			name: "Azure Flexible Server",
			line: "2026-07-18 03:10:56.456 -03-6b297c67.16f19-alice-mydb-900-7-LOG:  ready\n",
			check: func(t *testing.T, e Entry) {
				if e.SessionID != "6b297c67.16f19" || e.User != "alice" || e.Dbname != "mydb" || e.Pid != 900 || e.LineNum != 7 || e.Timestamp.Hour() != 6 || e.Message != "ready" {
					t.Fatalf("%+v", e)
				}
			},
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			entries, err := collect(NewTextScanner(strings.NewReader(tc.line)))
			if err != nil || len(entries) != 1 {
				t.Fatalf("entries=%+v err=%v", entries, err)
			}
			tc.check(t, entries[0])
		})
	}
}

func TestCustomPrefixEscapesAndErrors(t *testing.T) {
	const prefix = "%n [%-5p] P=%P b=%b Q=%Q L=%L s=%-4s %% %q%u@%d i=%i "
	const log = "1784344256.789 [123  ] P=100 b=parallel worker Q=-42 L=127.0.0.1 s=     % alice@shop i=SELECT LOG:  parallel scan\n" +
		"1784344257.000 [1    ] P= b=postmaster Q=0 L= s=     % LOG:  checkpoint complete\n"
	s, err := NewTextScannerWithPrefix(strings.NewReader(log), prefix)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := collect(s)
	if err != nil || len(entries) != 2 {
		t.Fatalf("entries=%+v err=%v", entries, err)
	}
	e0 := entries[0]
	if !e0.Timestamp.Equal(time.Unix(1784344256, 789*int64(time.Millisecond)).UTC()) ||
		e0.Pid != 123 || e0.LeaderPid != 100 || e0.BackendType != "parallel worker" ||
		e0.QueryID != -42 || e0.LocalHost != "127.0.0.1" || e0.User != "alice" || e0.Dbname != "shop" || e0.PS != "SELECT" || e0.Message != "parallel scan" {
		t.Fatalf("e0: %+v", e0)
	}
	e1 := entries[1]
	if e1.Pid != 1 || e1.LeaderPid != 0 || e1.BackendType != "postmaster" || e1.LocalHost != "" || e1.User != "" || e1.Message != "checkpoint complete" {
		t.Fatalf("e1: %+v", e1)
	}

	for _, bad := range []string{"", "%m %", "%m %10", "%m %Z"} {
		if _, err := NewTextScannerWithPrefix(strings.NewReader(""), bad); err == nil {
			t.Errorf("accepted invalid prefix %q", bad)
		}
	}
}

func TestCustomPrefixPaddedBeforeSpace(t *testing.T) {
	testCases := []struct {
		name   string
		prefix string
		line   string
		check  func(t *testing.T, e Entry)
	}{
		{
			name:   "right padded pid before space",
			prefix: "%m %-6p %u@%d ",
			line:   "2026-07-18 03:10:56.123 UTC 123    postgres@mydb LOG:  hello\n",
			check: func(t *testing.T, e Entry) {
				if e.Pid != 123 || e.User != "postgres" || e.Dbname != "mydb" || e.Message != "hello" {
					t.Fatalf("%+v", e)
				}
			},
		},
		{
			name:   "left padded pid before space",
			prefix: "%m %6p %u@%d ",
			line:   "2026-07-18 03:10:56.123 UTC    123 postgres@mydb LOG:  hello\n",
			check: func(t *testing.T, e Entry) {
				if e.Pid != 123 || e.User != "postgres" || e.Dbname != "mydb" || e.Message != "hello" {
					t.Fatalf("%+v", e)
				}
			},
		},
		{
			name:   "empty padded optional leader pid before space",
			prefix: "%m [%p] %-6P %b ",
			line:   "2026-07-18 03:10:56.123 UTC [123]        client backend LOG:  hello\n",
			check: func(t *testing.T, e Entry) {
				if e.Pid != 123 || e.LeaderPid != 0 || e.BackendType != "client backend" || e.Message != "hello" {
					t.Fatalf("%+v", e)
				}
			},
		},
		{
			name:   "padded sqlstate and optional structured fields before space",
			prefix: "%m [%p] %5e %-4l %-6v %-4x %-4Q %-10c ",
			line: "2026-07-18 03:10:56.123 UTC [123] 00000 7    3/12   0    -99  6b297c67.1 LOG:  one\n" +
				"2026-07-18 03:10:56.456 UTC [123]                                           LOG:  two\n",
			check: func(t *testing.T, e Entry) {
				if e.StateCode != "00000" || e.LineNum != 7 || e.VXID != "3/12" || e.QueryID != -99 || e.SessionID != "6b297c67.1" || e.Message != "one" {
					t.Fatalf("%+v", e)
				}
			},
		},
		{
			name:   "padded session start before user@db",
			prefix: "%m [%p] %25s %u@%d ",
			line:   "2026-07-18 03:10:56.123 UTC [42]   2026-07-18 03:00:00 UTC alice@db LOG:  hello\n",
			check: func(t *testing.T, e Entry) {
				if e.SessionStart.IsZero() || e.SessionStart.Minute() != 0 || e.User != "alice" || e.Dbname != "db" {
					t.Fatalf("%+v", e)
				}
			},
		},
		{
			name:   "remote host without following literal",
			prefix: "%m [%p] %r%e ",
			line:   "2026-07-18 03:10:56.123 UTC [42] 127.0.0.1(54321)00000 LOG:  hello\n",
			check: func(t *testing.T, e Entry) {
				if e.RemoteHost != "127.0.0.1" || e.RemotePort != 54321 || e.StateCode != "00000" || e.Message != "hello" {
					t.Fatalf("%+v", e)
				}
			},
		},
		{
			name:   "padded IPv6 remote host before colon",
			prefix: "%m %-25r:%u@%d ",
			line:   "2026-07-18 03:10:56.123 UTC ::1(60939)               :alice@db LOG:  hello\n",
			check: func(t *testing.T, e Entry) {
				if e.RemoteHost != "::1" || e.RemotePort != 60939 || e.User != "alice" || e.Dbname != "db" || e.Message != "hello" {
					t.Fatalf("%+v", e)
				}
			},
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			s, err := NewTextScannerWithPrefix(strings.NewReader(tc.line), tc.prefix)
			if err != nil {
				t.Fatal(err)
			}
			entries, err := collect(s)
			if err != nil || s.Skipped() != 0 || len(entries) == 0 {
				t.Fatalf("entries=%+v skipped=%d err=%v", entries, s.Skipped(), err)
			}
			tc.check(t, entries[0])
		})
	}
}
