package mysqllog

import (
	"strings"
	"testing"
)

func FuzzParseAudit(f *testing.F) {
	for _, seed := range []string{
		"20260101 00:00:00,server,alice,localhost,123,0,CONNECT,,,0",
		"1767225600123456,db,bob,remote,321,456,QUERY,test,'SELECT 1,2, \\'ok\\'',1064",
		"20261221 08:55:31,ip-10,user,host,27,51,QUERY,,'SELECT \\'a,b\\'',0,,",
		"20261221 08:55:31,ip-10,user,host,27,0,CONNECT,,,0,SSL",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, line string) {
		e, ok := parseAudit(line, nil)
		if ok && (e.Operation == "" || !strings.Contains(line, e.Object)) {
			t.Fatalf("%q: %+v", line, e)
		}
	})
}

func FuzzAuditScanner(f *testing.F) {
	f.Add("20260101 00:00:00,server,alice,localhost,123,0,CONNECT,,,0\n")
	f.Add("[\n{\"timestamp\":\"2026-01-01 03:04:05\",\"id\":0,\"class\":\"connection\",\"event\":\"connect\",\"connection_id\":1}\n]\n")
	f.Add("{\"audit_record\":{\"name\":\"Query\",\"record\":\"1_2026\",\"timestamp\":\"2026-01-01T00:00:00 UTC\",\"connection_id\":\"1\",\"status\":0,\"sqltext\":\"SELECT 1\"}}\n")
	f.Add("<AUDIT><AUDIT_RECORD NAME=\"Query\" TIMESTAMP=\"2026-01-01T00:00:00Z\" SQLTEXT=\"SELECT 1\"/></AUDIT>\n")
	f.Add("[\n{\"timestamp\":\"2026-01-01 03:04:05\",\n\"class\":\"a\",\n\"event\":\"b\"},{\"timestamp\":\n]\n[]")
	f.Add("<AUDIT>\n<AUDIT_RECORD><NAME>Q</NAME><TIMESTAMP>2026-01-01T00:00:00Z</TIMESTAMP></AUDIT_RECORD>\n<AUDIT_RECORD NAME=\"")
	f.Add("\"Query\",\"1_2026-01-01T00:00:00\",\"2026-01-01T00:00:00Z\",\"select\",\"1\",0,\"SELECT \"\"a\nb\"\"\",\"u\",\"h\",\"\",\"\",\"\"\n\"Quit\",\"2_2026-")
	f.Add("Jan  1 00:00:00 h mysql-server_auditing: s,u,h,1,2,QUERY,db,'q',0\n<13>1 2026-01-01T00:00:00Z h percona-audit: {}\n")
	f.Add("\x00\x00cut\"}\n{\"timestamp\":\"2026-01-01 00:00:00\",\"class\":\"a\",\"event\":\"b\"}\n")
	f.Fuzz(func(t *testing.T, in string) {
		strict := 0
		for _, skip := range []bool{false, true} {
			n := 0
			s := NewAuditScanner(strings.NewReader(in))
			s.SkipInvalid = skip
			for s.Scan() {
				n++
				if s.Line() < 1 || s.Entry().Operation == "" {
					t.Fatalf("bad entry line=%d %+v", s.Line(), s.Entry())
				}
			}
			// Skipping must not lose records that strict mode returns.
			if !skip {
				strict = n
			} else if n < strict || s.Err() != nil {
				t.Fatalf("%d records with SkipInvalid, %d without, err=%v", n, strict, s.Err())
			}
		}
	})
}

func FuzzScanner(f *testing.F) {
	f.Add("2026-01-01T03:04:05.123456Z 0 [Warning] [MY-010068] [Server] test\nmore\n")
	f.Add("Header\n2026-01-01T03:04:05Z\t42 Query\tSELECT\n 1\n")
	f.Add("# Time: 2026-01-01T00:00:00Z\n# Query_time: 1 Lock_time: 0 Rows_sent: 1 Rows_examined: 1\nuse db;\nSET timestamp=1;\nSELECT 1;\n")
	f.Add("{\"time\":\"2026-01-01T00:00:00Z\",\"msg\":\"x\"}\n\n{\"err_code\":1}\n")
	f.Add("2016-01-01 12:00:00 1234 [Note] a\n160101  2:03:04 [ERROR] b\n2016-01-01 12:00:01 7f8b5c3fe700 InnoDB: c\n")
	f.Add("# Time: 160101 12:00:00\n# User@Host: a[a] @ h []\n# Thread_id: 9  Schema:  QC_hit: No\nSET timestamp=1;\nSELECT 1;\n# User@Host: b[b] @ h []\nSELECT 2;\n")
	f.Fuzz(func(t *testing.T, in string) {
		in = strings.TrimLeft(in, "\x00") // Scanners drop a leading hole.
		for _, stream := range []string{ErrorLog, GeneralLog, SlowLog, JSONLog} {
			s := NewScanner(strings.NewReader(in), stream)
			s.SkipInvalid = true
			prev := int64(0)
			for s.Scan() {
				// Records start on increasing lines and Raw comes from the input.
				if s.Line() <= prev || (stream != JSONLog && !strings.Contains(strings.ReplaceAll(in, "\r\n", "\n"), s.Entry().Raw)) {
					t.Fatalf("%s: line %d after %d, raw %q", stream, s.Line(), prev, s.Entry().Raw)
				}
				prev = s.Line()
			}
		}
	})
}
