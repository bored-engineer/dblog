package postgres

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var textSeeds = []string{
	"2026-07-18 03:10:56 UTC::@:[1333]:LOG:  starting PostgreSQL 18.3\n",
	"2026-07-18 03:10:57 UTC:::1(54321):alice@mydb:[1334]:ERROR:  boom\n2026-07-18 03:10:57 UTC:::1(54321):alice@mydb:[1334]:DETAIL:  more\n\tlines\n",
	"2026-07-18 03:10:56.123 UTC:127.0.0.1(54321):alice@mydb:[1333]:5:00000:2026-07-18 03:00:00 UTC:3/47:1001:5f2b1a3c.1335:myapp:LOG:  duration: 1.234 ms\n",
	"2026-07-18 03:10:56.456 UTC::@:[1339]:2:00000::0/0:0:5f2b1a3c.1339:LOG:  checkpoint starting: time\n",
	"2026-07-18 03:10:56.123 -03 [1333] LOG:  ready\n\tcontinued\nTRAP: junk\n",
	"2026-07-18 03:10:56.123 PST [1333] LOG:  ready\n",
}

func checkEntry(t *testing.T, e Entry) {
	t.Helper()
	if e.Timestamp.IsZero() || e.Timestamp.Location() != time.UTC {
		t.Fatalf("bad timestamp %v", e.Timestamp)
	}
	if !e.SessionStart.IsZero() && e.SessionStart.Location() != time.UTC {
		t.Fatalf("bad session start %v", e.SessionStart)
	}
	if e.Source != nil && e.Source.Attributes != "" && !json.Valid([]byte(e.Source.Attributes)) {
		t.Fatalf("bad attributes %q", e.Source.Attributes)
	}
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	var back Entry
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatalf("%s: %v", b, err)
	}
	if !back.Timestamp.Equal(e.Timestamp.Truncate(time.Millisecond)) {
		t.Fatalf("timestamp %v became %v", e.Timestamp, back.Timestamp)
	}
}

func FuzzTextScanner(f *testing.F) {
	for _, s := range textSeeds {
		f.Add(s)
	}
	// Seed with every real capture, one entry group at a time.
	logs, _ := filepath.Glob(filepath.Join("testdata", "pg18", "*", "postgresql.log"))
	logs = append(logs, filepath.Join("testdata", "rds-iam", "postgresql.log"))
	for _, path := range logs {
		b, err := os.ReadFile(path)
		if err != nil {
			f.Fatal(err)
		}
		lines := strings.SplitAfter(string(b), "\n")
		for i := 0; i < len(lines); i += 8 {
			f.Add(strings.Join(lines[i:min(i+8, len(lines))], ""))
		}
	}
	f.Fuzz(func(t *testing.T, input string) {
		s := NewTextScanner(strings.NewReader(input))
		for s.Scan() {
			e := s.Entry()
			checkEntry(t, e)
			if e.Pid < 0 {
				t.Fatalf("negative pid %d", e.Pid)
			}
		}
		if s.Skipped() > int64(strings.Count(input, "\n")+1) {
			t.Fatalf("skipped %d lines of %q", s.Skipped(), input)
		}
	})
}

func FuzzCSVScanner(f *testing.F) {
	f.Add("2026-07-18 03:10:56.123 UTC,alice,db,123,10.0.0.1(5432),5f2b.7b,1,SELECT,2026-07-18 03:00:00 UTC,3/4,0,LOG,00000,hello,,,,,,,,\"exec_simple_query, postgres.c:1\",psql,client backend,,0\n")
	f.Add("2026-07-18 03:10:56 UTC,alice,db,123,,,,,,,,LOG,00000,\"multi\nline\"\n")
	f.Fuzz(func(t *testing.T, input string) {
		for _, skip := range []bool{false, true} {
			s := NewCSVScanner(strings.NewReader(input))
			s.SkipInvalid = skip
			var last int64
			for s.Scan() {
				if s.Line() < 1 || s.Line() < last {
					t.Fatalf("line %d after %d", s.Line(), last)
				}
				last = s.Line()
				checkEntry(t, s.Entry())
			}
		}
	})
}

func FuzzJSONScanner(f *testing.F) {
	f.Add(`{"timestamp":"2026-07-18 03:10:56.123 UTC","user":"alice","pid":1333,"remote_port":5432,"session_start":"2026-07-18 03:00:00 UTC","message":"hello"}`)
	f.Add(`{"timestamp":"2026-07-18 03:10:56.123 +0530","pid":1}{"timestamp":"x"}`)
	f.Fuzz(func(t *testing.T, input string) {
		for _, skip := range []bool{false, true} {
			s := NewJSONScanner(strings.NewReader(input))
			s.SkipInvalid = skip
			var last int64
			for s.Scan() {
				if s.Line() < 1 || s.Line() < last {
					t.Fatalf("line %d after %d", s.Line(), last)
				}
				last = s.Line()
				checkEntry(t, s.Entry())
			}
		}
	})
}

func FuzzCustomPrefix(f *testing.F) {
	f.Add("%m [%p] %q%u@%d ", "2026-07-18 03:10:56.123 UTC [7] a@b LOG:  hi\n")
	f.Add("%n %-6P%5e%a%u%r %L", "1784344256.789 12    00000psqlbob1.2.3.4(5) [none]ERROR:  x\n")
	f.Add("%t %s %c %v %x %Q %b %i %l %h:", "2026-07-18 03:10:56 UTC  6b.1 3/4 0 -9 client backend SELECT 1 h:LOG:  x\n")
	f.Fuzz(func(t *testing.T, prefix, input string) {
		if len(prefix) > 100 {
			return
		}
		s, err := NewTextScannerWithPrefix(strings.NewReader(input), prefix)
		if err != nil {
			return
		}
		for s.Scan() {
			e := s.Entry()
			// Only a prefix without a timestamp may leave it out.
			if e.Timestamp.IsZero() {
				if strings.Contains(prefix, "%m ") && !strings.Contains(prefix, "%q") {
					t.Fatalf("no timestamp with %q: %+v", prefix, e)
				}
				continue
			}
			checkEntry(t, e)
		}
	})
}

func FuzzSyslogScanner(f *testing.F) {
	const head = "Jul 18 03:10:56 db1 postgres[8]: "
	f.Add(head + "[1-1] 2026-07-18 03:10:56.123 UTC [8] ERROR:  a\n" + head + "[1-2] #011b\n" + head + "[2] 2026-07-18 03:10:56.123 UTC [8] LOG:  c\n")
	f.Fuzz(func(t *testing.T, input string) {
		for _, skip := range []bool{false, true} {
			s := NewSyslogScanner(strings.NewReader(input))
			s.SkipInvalid = skip
			for s.Scan() {
				checkEntry(t, s.Entry())
				if s.Line() < 1 || s.Line() > int64(strings.Count(input, "\n")+1) {
					t.Fatalf("line %d of %q", s.Line(), input)
				}
			}
			if skip && s.Err() != nil {
				t.Fatal(s.Err())
			}
		}
	})
}

func FuzzCloudScanner(f *testing.F) {
	events := envelope(`{"events":[`, `{"message":%s}`, `],"nextToken":"x"}`, "\n", rdsEvents)
	for _, seed := range []string{
		cnpgRecord, cnpgAudit, gcpEntry, azureEntry, "[" + cnpgOther + ",\n" + gcpEntry + "]", events, "[" + events + "]",
		"2026-07-18T03:10:56.000Z " + strings.Join(rdsEvents, "\n2026-07-18T03:10:56.000Z "),
		`{"records":[` + azureEntry + `]}`, `{"textPayload":"x","split":{"uid":"u","index":1,"totalSplits":2}}`,
		`{"timestamp":"2026-07-18T03:10:58Z","protoPayload":{"request":{"@type":".PgAuditEntry","auditType":"SESSION","statementId":1,"substatementId":1,"auditClass":"READ","command":"SELECT","chunkIndex":1,"chunkCount":2}}}`,
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, input string) {
		for name, open := range cloudScanners {
			for _, skip := range []bool{false, true} {
				s := open(strings.NewReader(input))
				s.SkipInvalid = skip
				for s.Scan() {
					checkEntry(t, s.Entry())
					if s.Line() < 1 || s.Line() > int64(strings.Count(input, "\n")+1) {
						t.Fatalf("%s: line %d of %q", name, s.Line(), input)
					}
				}
				if skip && s.Err() != nil {
					t.Fatal(name, s.Err())
				}
			}
		}
	})
}
