package autoexplain

import (
	"testing"
	"time"

	"github.com/bored-engineer/dblog/postgres"
)

func TestParseFormats(t *testing.T) {
	ts := time.Date(2026, 7, 18, 3, 10, 56, 0, time.UTC)

	t.Run("json", func(t *testing.T) {
		const plan = "{\n  \"Query Text\": \"SELECT * FROM orders WHERE id = $1\",\n  \"Query Parameters\": \"$1 = '42'\",\n  \"Plan\": {\n    \"Node Type\": \"Index Scan\"\n  }\n}"
		e, ok := Parse(postgres.Entry{
			Timestamp: ts, User: "alice", Dbname: "shop", Pid: 123, ErrorSeverity: "LOG",
			Message: "duration: 12.345 ms  plan:\n" + plan,
		})
		if !ok || e.Format != "json" || e.Duration != 12345*time.Microsecond || e.QueryText != "SELECT * FROM orders WHERE id = $1" || e.QueryParameters != "$1 = '42'" || e.Plan != plan {
			t.Fatalf("%+v", e)
		}
	})

	t.Run("text with parameters", func(t *testing.T) {
		const plan = "Query Text: SELECT *\nFROM orders\nWHERE id = $1\nQuery Parameters: $1 = '42'\nIndex Scan using orders_pkey on orders  (cost=0.15..8.17 rows=1 width=32)"
		e, ok := Parse(postgres.Entry{ErrorSeverity: "LOG", Message: "duration: 5.500 ms  plan:\n" + plan})
		if !ok || e.Format != "text" || e.Duration != 5500*time.Microsecond || e.QueryText != "SELECT *\nFROM orders\nWHERE id = $1" || e.QueryParameters != "$1 = '42'" {
			t.Fatalf("%+v", e)
		}
	})

	t.Run("text without parameters", func(t *testing.T) {
		const plan = "Query Text: SELECT 1\nResult  (cost=0.00..0.01 rows=1 width=4)"
		e, ok := Parse(postgres.Entry{ErrorSeverity: "LOG", Message: "duration: 0.012 ms  plan:\n" + plan})
		if !ok || e.Format != "text" || e.Duration != 12*time.Microsecond || e.QueryText != "SELECT 1" || e.QueryParameters != "" {
			t.Fatalf("%+v", e)
		}
	})

	t.Run("yaml", func(t *testing.T) {
		const plan = "Query Text: \"SELECT 1\"\nQuery Parameters: \"$1 = 'x'\"\nPlan:\n  Node Type: \"Result\""
		e, ok := Parse(postgres.Entry{ErrorSeverity: "LOG", Message: "duration: 1.000 ms  plan:\n" + plan})
		if !ok || e.Format != "yaml" || e.QueryText != "SELECT 1" || e.QueryParameters != "$1 = 'x'" {
			t.Fatalf("%+v", e)
		}
	})

	t.Run("xml", func(t *testing.T) {
		const plan = `<explain xmlns="http://www.postgresql.org/2009/explain"><Query><Query-Text>SELECT 1 &lt; 2` + "\x01" + `</Query-Text><Query-Parameters>$1 = 'a'</Query-Parameters><Plan><Node-Type>Result</Node-Type></Plan></Query></explain>`
		e, ok := Parse(postgres.Entry{ErrorSeverity: "LOG", Message: "duration: 2.250 ms  plan:\n" + plan})
		if !ok || e.Format != "xml" || e.QueryText != "SELECT 1 < 2\uFFFD" || e.QueryParameters != "$1 = 'a'" {
			t.Fatalf("%+v", e)
		}
	})

	t.Run("edge cases", func(t *testing.T) {
		// Ambiguous localized severity (Georgian NOTICE/WARNING) is accepted.
		const simplePlan = "Query Text: SELECT 1\nResult  (cost=0.00..0.01 rows=1 width=4)"
		if e, ok := Parse(postgres.Entry{ErrorSeverity: "გაფრთხილება", Message: "duration: 1.000 ms  plan:\n" + simplePlan}); !ok || e.QueryText != "SELECT 1" {
			t.Fatalf("localized severity: %+v %v", e, ok)
		}
		// Indented SQL comments containing (cost= do not truncate QueryText.
		const commentPlan = "Query Text: SELECT 1\n  -- (cost=999)\nFROM t\nSeq Scan on t  (cost=0.00..1.00 rows=1 width=4)"
		if e, ok := Parse(postgres.Entry{ErrorSeverity: "LOG", Message: "duration: 1.000 ms  plan:\n" + commentPlan}); !ok || e.QueryText != "SELECT 1\n  -- (cost=999)\nFROM t" {
			t.Fatalf("comment cost: %+v %v", e, ok)
		}
		// SQL literal containing \nQuery Parameters: does not split early when real parameters follow.
		const litPlan = "Query Text: SELECT '\nQuery Parameters: fake'\nQuery Parameters: $1 = 'real'\nResult  (cost=0.00..0.01 rows=1 width=4)"
		if e, ok := Parse(postgres.Entry{ErrorSeverity: "LOG", Message: "duration: 1.000 ms  plan:\n" + litPlan}); !ok || e.QueryText != "SELECT '\nQuery Parameters: fake'" || e.QueryParameters != "$1 = 'real'" {
			t.Fatalf("literal params: %+v %v", e, ok)
		}
		// Text plan whose SQL contains a bare "Plan:" line must not be misclassified as YAML.
		const planWordSQL = "Query Text: SELECT '\nPlan:\n'\nResult  (cost=0.00..0.01 rows=1 width=32)"
		if e, ok := Parse(postgres.Entry{ErrorSeverity: "LOG", Message: "duration: 1.000 ms  plan:\n" + planWordSQL}); !ok || e.Format != FormatText || e.QueryText != "SELECT '\nPlan:\n'" {
			t.Fatalf("plan word in text sql: %+v %v", e, ok)
		}
		// EXPLAIN (ANALYZE, COSTS OFF) root node that was never executed.
		const neverExec = "Query Text: SELECT *\nFROM t\nWHERE false\nResult  (never executed)"
		if e, ok := Parse(postgres.Entry{ErrorSeverity: "LOG", Message: "duration: 1.000 ms  plan:\n" + neverExec}); !ok || e.Format != FormatText || e.QueryText != "SELECT *\nFROM t\nWHERE false" {
			t.Fatalf("never executed: %+v %v", e, ok)
		}
	})

	t.Run("non-matching and rejected", func(t *testing.T) {
		for _, pg := range []postgres.Entry{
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
		e, ok := Parse(postgres.Entry{ErrorSeverity: "LOG", Message: msg})
		if ok && (e.Format == "" || e.Plan == "" || e.Duration < 0) {
			t.Fatalf("invalid entry: %+v", e)
		}
	})
}

func TestLiteralParameterLabel(t *testing.T) {
	const sql = "SELECT 'one\nQuery Parameters: two'"
	q, p := parseTextMeta("Query Text: " + sql + "\nResult  (cost=0.00..0.01 rows=1 width=4)")
	if q != sql || p != "" {
		t.Fatalf("%q %q", q, p)
	}
}

func TestQuotedParameterLabels(t *testing.T) {
	const sql = "SELECT 'one\nQuery Parameters: fake = two'"
	const params = "$1 = 'one\nQuery Parameters: fake = three'"
	q, p := parseTextMeta("Query Text: " + sql + "\nQuery Parameters: " + params + "\nResult  (cost=0.00..0.01 rows=1 width=4)")
	if q != sql || p != params {
		t.Fatalf("%q %q", q, p)
	}
}

func TestYAMLInsideSQL(t *testing.T) {
	const sql = "SELECT 'a\nPlan:\n  Node Type: result\nb'"
	e, ok := Parse(postgres.Entry{Message: "duration: 1.000 ms  plan:\nQuery Text: " + sql + "\nResult  (cost=0.00..0.01 rows=1 width=4)"})
	if !ok || e.Format != FormatText || e.QueryText != sql {
		t.Fatalf("format=%s query=%q", e.Format, e.QueryText)
	}
}
