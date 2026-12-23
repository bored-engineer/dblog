package sqlserver

import (
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
)

func FuzzScanner(f *testing.F) {
	f.Add([]byte("2026-07-18 14:23:05.12 Logon       Error: 18456, Severity: 14, State: 8.\n2026-07-18 14:23:05.12 Logon       Login failed for user 'sa'. [CLIENT: 10.0.0.5]\n"))
	f.Add([]byte("2026-07-18 14:23:01.45 Server      Microsoft SQL Server 2022\n\tCopyright (c) Microsoft\n"))
	f.Add([]byte("2026-07-18 14:23:11 - ! [298] SQLServer Error: 15404, Denied. [SQLSTATE 42000]\n"))
	f.Add(encodeUTF16("2026-07-18 14:23:01.45 spid52      Starting up database 'shop'.\r\n", binary.LittleEndian, true))
	f.Add(encodeUTF16("2026-07-18 14:23:10 - + [396] Idle CPU\r\n", binary.BigEndian, true))
	f.Fuzz(func(t *testing.T, in []byte) {
		for _, stream := range []string{ErrorLog, AgentLog} {
			s := NewScanner(strings.NewReader(string(in)), stream)
			prev := int64(0)
			for s.Scan() {
				if s.Line() <= prev {
					t.Fatalf("%s: non-increasing line %d after %d", stream, s.Line(), prev)
				}
				prev = s.Line()
			}
		}
	})
}

func FuzzAuditScanner(f *testing.F) {
	f.Add("event_time,action_id,succeeded,session_id,server_principal_name,statement\n2026-07-18 14:23:07.45,SL  ,1,52,app,\"SELECT 1,\n2\"\n")
	f.Add(`{"event_time":"2026-07-18T14:23:07Z","action_id":"SL  ","succeeded":true,"session_id":52,"statement":"SELECT 1"}` + "\n")
	f.Add("[\n{\"event_time\":\"2026-07-18 14:23:05 +00:00\",\"action_id\":\"LGIF\",\"succeeded\":0},\n{\"broken\":\n]\n")
	f.Fuzz(func(t *testing.T, in string) {
		strict := 0
		for _, skip := range []bool{false, true} {
			n := 0
			s := NewAuditScanner(strings.NewReader(in))
			s.SkipInvalid = skip
			for s.Scan() {
				n++
				if s.Line() < 1 || s.Entry().Timestamp.IsZero() {
					t.Fatalf("bad audit entry at line %d: %+v", s.Line(), s.Entry())
				}
			}
			if !skip {
				strict = n
			} else if n < strict {
				t.Fatalf("SkipInvalid returned %d records, strict returned %d", n, strict)
			}
		}
	})
}

func FuzzCloudScanner(f *testing.F) {
	const errLines = "2026-07-18 14:23:05.12 Logon       Error: 18456, Severity: 14, State: 8.\n2026-07-18 14:23:05.12 Logon       Login failed for user 'sa'. [CLIENT: 10.0.0.5]"
	f.Add(cloudJoin(`{"events":[`, `{"message":%s}`, `]}`, ",\n", strings.Split(errLines, "\n")))
	f.Add(exportTime + "2026-07-18 14:23:10 - ! [298] SQLServer Error: 15404 [SQLSTATE 42000]\n")
	f.Add(`{"records":[{"time":"2026-07-18T14:23:07Z","category":"Errors","properties":{"error_number":1205,"severity":13,"state":51,"message":"deadlock"}}]}`)
	f.Add(`{"records":[{"time":"2026-07-18T14:23:07Z","category":"SQLSecurityAuditEvents","properties":{"action_id":"SL","succeeded":"true","statement":"SELECT 1"}}]}`)
	f.Fuzz(func(t *testing.T, input string) {
		limit := int64(strings.Count(input, "\n") + 1)
		for _, skip := range []bool{false, true} {
			var scanners []*CloudScanner
			for _, stream := range []string{ErrorLog, AgentLog} {
				scanners = append(scanners,
					NewCloudWatchScanner(strings.NewReader(input), stream),
					NewCloudLoggingScanner(strings.NewReader(input), stream),
				)
			}
			scanners = append(scanners, NewAzureMonitorScanner(strings.NewReader(input)))
			for _, s := range scanners {
				s.SkipInvalid = skip
				for s.Scan() {
					if s.Line() < 1 || s.Line() > limit {
						t.Fatalf("line %d of %d", s.Line(), limit)
					}
					if a := s.Entry().Source.Attributes; a != "" && !json.Valid([]byte(a)) {
						t.Fatalf("invalid Source.Attributes JSON %q", a)
					}
				}
				if skip && s.Err() != nil {
					t.Fatal(s.Err())
				}
			}
			as := NewAzureMonitorAuditScanner(strings.NewReader(input))
			as.SkipInvalid = skip
			for as.Scan() {
				if as.Line() < 1 || as.Line() > limit {
					t.Fatalf("audit line %d of %d", as.Line(), limit)
				}
				if a := as.Entry().Source.Attributes; a != "" && !json.Valid([]byte(a)) {
					t.Fatalf("invalid audit Source.Attributes JSON %q", a)
				}
			}
			if skip && as.Err() != nil {
				t.Fatal(as.Err())
			}
		}
	})
}
