package pgaudit

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"

	"github.com/bored-engineer/dblog/postgres"
)

func TestPostgresEnvelopes(t *testing.T) {
	const ts = "2026-07-18 03:10:56 UTC"
	const sql = "SELECT \"column\", $1\n\tFROM public.accounts"
	const params = `"a,b","one ""two"""`
	encode := func(fields ...string) string {
		var b bytes.Buffer
		w := csv.NewWriter(&b)
		if err := w.Write(fields); err != nil {
			t.Fatal(err)
		}
		w.Flush()
		return strings.TrimSuffix(b.String(), "\n")
	}
	msg := "AUDIT: " + encode("SESSION", "4294967297", "2", "READ", "SELECT", "TABLE", "public.accounts", sql, params, "0")
	raw, err := json.Marshal(map[string]any{"timestamp": ts, "user": "alice", "dbname": "db", "pid": 123, "message": msg})
	if err != nil {
		t.Fatal(err)
	}
	text := ts + ":127.0.0.1(12345):alice@db:[123]:LOG:  " + strings.ReplaceAll(msg, "\n", "\n\t") + "\n"
	csvlog := encode(ts, "alice", "db", "123", "", "", "", "", "", "", "", "LOG", "00000", msg)
	for format, scanner := range map[string]postgres.Scanner{
		"text": postgres.NewTextScanner(strings.NewReader(text)),
		"csv":  postgres.NewCSVScanner(strings.NewReader(csvlog + "\n")),
		"json": postgres.NewJSONScanner(bytes.NewReader(raw)),
	} {
		t.Run(format, func(t *testing.T) {
			if !scanner.Scan() {
				t.Fatal(scanner.Err())
			}
			e, ok := Parse(scanner.Entry())
			if !ok || e.Timestamp.IsZero() || e.User != "alice" || e.Dbname != "db" || e.Pid != 123 || e.StatementID != 4294967297 || e.SubstatementID != 2 || e.Statement != sql || e.Parameter != params || e.Rows == nil || *e.Rows != 0 {
				t.Fatalf("%+v", e)
			}
		})
	}
}

func TestObjectAndFallback(t *testing.T) {
	msg := "AUDIT: OBJECT,1,2,READ,SELECT,TABLE,public.accounts,<previously logged>,<previously logged>"
	e, ok := Parse(postgres.Entry{Message: msg, QueryID: -99})
	if !ok || e.Rows != nil || e.AuditType != "OBJECT" || e.Statement != "<previously logged>" || e.ObjectName != "public.accounts" || e.QueryID != -99 {
		t.Fatal(e)
	}
	for _, bad := range []string{"statement: " + msg, "AUDIT: extension loaded", "AUDIT: SESSION,1,1,DDL", msg + ",not-a-number", msg + "\nsecond line", strings.Replace(msg, ",1,", ",bad,", 1), msg + ",0,1"} {
		if _, ok := Parse(postgres.Entry{Message: bad}); ok {
			t.Error("accepted", bad)
		}
	}
	for _, sev := range []string{"ERROR", "FATAL", "PANIC", "STATEMENT", "DETAIL", "HINT", "CONTEXT", "QUERY", "LOCATION", "BACKTRACE"} {
		if _, ok := Parse(postgres.Entry{ErrorSeverity: sev, Message: msg}); ok {
			t.Errorf("accepted severity %q", sev)
		}
	}
	for _, sev := range []string{"", "LOG", "INFO", "NOTICE", "WARNING", "DEBUG", "DEBUG1"} {
		if _, ok := Parse(postgres.Entry{ErrorSeverity: sev, Message: msg}); !ok {
			t.Errorf("rejected severity %q", sev)
		}
	}
}
