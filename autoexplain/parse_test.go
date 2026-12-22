package autoexplain

import (
	"testing"
	"time"

	"github.com/bored-engineer/pglog"
)

func TestParseFormats(t *testing.T) {
	ts := time.Date(2026, 7, 18, 3, 10, 56, 0, time.UTC)

	t.Run("json", func(t *testing.T) {
		const plan = "{\n  \"Query Text\": \"SELECT * FROM orders WHERE id = $1\",\n  \"Query Parameters\": \"$1 = '42'\",\n  \"Plan\": {\n    \"Node Type\": \"Index Scan\"\n  }\n}"
		e, ok := Parse(pglog.Entry{
			Timestamp: ts, User: "alice", Dbname: "shop", Pid: 123, ErrorSeverity: "LOG",
			Message: "duration: 12.345 ms  plan:\n" + plan,
		})
		if !ok || e.Format != "json" || e.Duration != 12345*time.Microsecond || e.QueryText != "SELECT * FROM orders WHERE id = $1" || e.QueryParameters != "$1 = '42'" || e.Plan != plan {
			t.Fatalf("%+v", e)
		}
	})

	t.Run("text with parameters", func(t *testing.T) {
		const plan = "Query Text: SELECT *\nFROM orders\nWHERE id = $1\nQuery Parameters: $1 = '42'\nIndex Scan using orders_pkey on orders  (cost=0.15..8.17 rows=1 width=32)"
		e, ok := Parse(pglog.Entry{ErrorSeverity: "LOG", Message: "duration: 5.500 ms  plan:\n" + plan})
		if !ok || e.Format != "text" || e.Duration != 5500*time.Microsecond || e.QueryText != "SELECT *\nFROM orders\nWHERE id = $1" || e.QueryParameters != "$1 = '42'" {
			t.Fatalf("%+v", e)
		}
	})

	t.Run("text without parameters", func(t *testing.T) {
		const plan = "Query Text: SELECT 1\nResult  (cost=0.00..0.01 rows=1 width=4)"
		e, ok := Parse(pglog.Entry{ErrorSeverity: "LOG", Message: "duration: 0.012 ms  plan:\n" + plan})
		if !ok || e.Format != "text" || e.Duration != 12*time.Microsecond || e.QueryText != "SELECT 1" || e.QueryParameters != "" {
			t.Fatalf("%+v", e)
		}
	})

	t.Run("yaml", func(t *testing.T) {
		const plan = "Query Text: \"SELECT 1\"\nQuery Parameters: \"$1 = 'x'\"\nPlan:\n  Node Type: \"Result\""
		e, ok := Parse(pglog.Entry{ErrorSeverity: "LOG", Message: "duration: 1.000 ms  plan:\n" + plan})
		if !ok || e.Format != "yaml" || e.QueryText != "SELECT 1" || e.QueryParameters != "$1 = 'x'" {
			t.Fatalf("%+v", e)
		}
	})

	t.Run("xml", func(t *testing.T) {
		const plan = `<explain xmlns="http://www.postgresql.org/2009/explain"><Query><Query-Text>SELECT 1 &lt; 2</Query-Text><Query-Parameters>$1 = 'a'</Query-Parameters><Plan><Node-Type>Result</Node-Type></Plan></Query></explain>`
		e, ok := Parse(pglog.Entry{ErrorSeverity: "LOG", Message: "duration: 2.250 ms  plan:\n" + plan})
		if !ok || e.Format != "xml" || e.QueryText != "SELECT 1 < 2" || e.QueryParameters != "$1 = 'a'" {
			t.Fatalf("%+v", e)
		}
	})

	t.Run("non-matching and rejected", func(t *testing.T) {
		for _, pg := range []pglog.Entry{
			{ErrorSeverity: "LOG", Message: "duration: 1.000 ms  statement: SELECT 1"},
			{ErrorSeverity: "LOG", Message: "duration: 1.000 ms"},
			{ErrorSeverity: "ERROR", Message: "duration: 1.000 ms  plan:\nResult  (cost=0.00..0.01 rows=1 width=4)"},
			{ErrorSeverity: "LOG", Message: "duration: -1.000 ms  plan:\nResult"},
			{ErrorSeverity: "LOG", Message: "duration: 1.000 ms  plan:\n"},
		} {
			if e, ok := Parse(pg); ok {
				t.Errorf("accepted %+v -> %+v", pg, e)
			}
		}
	})
}

func FuzzParse(f *testing.F) {
	f.Add("duration: 1.234 ms  plan:\n{\"Query Text\":\"SELECT 1\",\"Plan\":{}}")
	f.Add("duration: 1.234 ms  plan:\nQuery Text: SELECT 1\nResult  (cost=0.00..0.01 rows=1 width=4)")
	f.Add("duration: 1.234 ms  plan:\n<explain><Query><Query-Text>SELECT 1</Query-Text></Query></explain>")
	f.Fuzz(func(t *testing.T, msg string) {
		e, ok := Parse(pglog.Entry{ErrorSeverity: "LOG", Message: msg})
		if ok && (e.Format == "" || e.Plan == "" || e.Duration < 0) {
			t.Fatalf("invalid entry: %+v", e)
		}
	})
}
