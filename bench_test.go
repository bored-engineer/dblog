package mysqllog

import (
	"strings"
	"testing"
)

func BenchmarkScanner(b *testing.B) {
	for name, c := range map[string]struct{ stream, record string }{
		"error":   {ErrorLog, "2026-01-01T03:04:05.123456Z 0 [Warning] [MY-010068] [Server] CA certificate is self signed.\n"},
		"general": {GeneralLog, "2026-01-01T03:04:05.123456Z\t   42 Query\tSELECT * FROM t WHERE id = 1\n"},
		"slow": {SlowLog, "# Time: 2026-01-01T00:00:00Z\n# User@Host: a[a] @ h []  Id: 1\n" +
			"# Query_time: 0.000182  Lock_time: 0.000000 Rows_sent: 1  Rows_examined: 0\nSET timestamp=1;\nSELECT 1;\n"},
		"json": {JSONLog, `{"prio":3,"err_code":12398,"msg":"x","time":"2026-01-01T00:00:00Z","label":"Note"}` + "\n"},
	} {
		b.Run(name, func(b *testing.B) {
			in := strings.Repeat(c.record, 10000)
			b.SetBytes(int64(len(in)))
			b.ReportAllocs()
			for b.Loop() {
				s := NewScanner(strings.NewReader(in), c.stream)
				for s.Scan() {
				}
				if s.Err() != nil {
					b.Fatal(s.Err())
				}
			}
		})
	}
}

func BenchmarkAuditScanner(b *testing.B) {
	for name, record := range map[string]string{
		"mariadb":     "20260101 00:00:00,server,alice,localhost,123,4,QUERY,db,'SELECT 1',0\n",
		"json":        `{"timestamp":"2026-01-01 00:00:00","class":"general","event":"status","general_data":{"query":"SELECT 1"}}` + "\n",
		"xml":         `<AUDIT_RECORD NAME="Query" TIMESTAMP="2026-01-01T00:00:00Z" SQLTEXT="SELECT 1"/>` + "\n",
		"percona-csv": `"Query","1_2026-01-01T00:00:00","2026-01-01T00:00:00Z","select","1",0,"SELECT 1","u","localhost","","",""` + "\n",
	} {
		b.Run(name, func(b *testing.B) {
			in := strings.Repeat(record, 10000)
			b.SetBytes(int64(len(in)))
			b.ReportAllocs()
			for b.Loop() {
				s := NewAuditScanner(strings.NewReader(in))
				for s.Scan() {
				}
				if s.Err() != nil {
					b.Fatal(s.Err())
				}
			}
		})
	}
}
