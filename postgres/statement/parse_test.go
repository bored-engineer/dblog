package statement

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/bored-engineer/dblog/postgres"
)

func TestParse(t *testing.T) {
	t.Run("simple statement", func(t *testing.T) {
		e, ok := Parse(postgres.Entry{ErrorSeverity: "LOG", Message: "statement: SELECT 1"})
		if !ok || e.Kind != "statement" || e.Duration != nil || e.SQL != "SELECT 1" {
			t.Fatalf("%+v", e)
		}
	})

	t.Run("duration statement", func(t *testing.T) {
		e, ok := Parse(postgres.Entry{ErrorSeverity: "LOG", Message: "duration: 12.345 ms  statement: SELECT * FROM t"})
		if !ok || e.Kind != "statement" || e.Duration == nil || *e.Duration != 12345*time.Microsecond || e.SQL != "SELECT * FROM t" {
			t.Fatalf("%+v", e)
		}
		// SQL ending with " ms" must not be misclassified as a malformed standalone duration.
		e, ok = Parse(postgres.Entry{ErrorSeverity: "LOG", Message: "duration: 12.345 ms  statement: SELECT 1 -- timeout 500 ms"})
		if !ok || e.Kind != "statement" || e.Duration == nil || *e.Duration != 12345*time.Microsecond || e.SQL != "SELECT 1 -- timeout 500 ms" {
			t.Fatalf("%+v", e)
		}
	})

	t.Run("standalone duration", func(t *testing.T) {
		e, ok := Parse(postgres.Entry{ErrorSeverity: "LOG", Message: "duration: 0.456 ms"})
		if !ok || e.Kind != "duration" || e.Duration == nil || *e.Duration != 456*time.Microsecond || e.SQL != "" {
			t.Fatalf("%+v", e)
		}
	})

	t.Run("extended protocol with parameters", func(t *testing.T) {
		e, ok := Parse(postgres.Entry{
			ErrorSeverity: "LOG",
			Message:       "duration: 3.500 ms  bind s1/p1: SELECT * FROM t WHERE a = $1 AND b = $2 AND c = $3",
			Detail:        "parameters: $1 = 'it''s, a test', $2 = NULL, $3 = 'ok'",
		})
		wantParams := []Parameter{
			{Name: "$1", Value: "it's, a test"},
			{Name: "$2", Null: true},
			{Name: "$3", Value: "ok"},
		}
		if !ok || e.Kind != "bind" || e.StatementName != "s1" || e.PortalName != "p1" ||
			e.Duration == nil || *e.Duration != 3500*time.Microsecond ||
			!reflect.DeepEqual(e.Parameters, wantParams) {
			t.Fatalf("%+v", e)
		}
	})

	t.Run("parse execute and fetch", func(t *testing.T) {
		e, ok := Parse(postgres.Entry{ErrorSeverity: "LOG", Message: "parse <unnamed>: SELECT $1"})
		if !ok || e.Kind != "parse" || e.StatementName != "<unnamed>" || e.SQL != "SELECT $1" {
			t.Fatalf("%+v", e)
		}
		e, ok = Parse(postgres.Entry{ErrorSeverity: "LOG", Message: "execute <unnamed>: SELECT $1"})
		if !ok || e.Kind != "execute" || e.StatementName != "<unnamed>" || e.PortalName != "" {
			t.Fatalf("%+v", e)
		}
		e, ok = Parse(postgres.Entry{ErrorSeverity: "LOG", Message: "duration: 1.000 ms  execute fetch from s2/cur1: SELECT * FROM big"})
		if !ok || e.Kind != "execute fetch" || e.StatementName != "s2" || e.PortalName != "cur1" || e.SQL != "SELECT * FROM big" {
			t.Fatalf("%+v", e)
		}
	})

	t.Run("rejects auto_explain and errors", func(t *testing.T) {
		for _, pg := range []postgres.Entry{
			{ErrorSeverity: "LOG", Message: "duration: 1.000 ms  plan:\nResult"},
			{ErrorSeverity: "ERROR", Message: "statement: SELECT 1"},
			{ErrorSeverity: "LOG", Message: "checkpoint complete"},
		} {
			if e, ok := Parse(pg); ok {
				t.Errorf("accepted %+v -> %+v", pg, e)
			}
		}
	})

	t.Run("real PostgreSQL 18 fixture", func(t *testing.T) {
		f, err := os.Open(filepath.Join("..", "testdata", "pg18", "verbose", "postgresql.csv"))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		s := postgres.NewCSVScanner(f)
		n := 0
		for s.Scan() {
			if _, ok := Parse(s.Entry()); ok {
				n++
			}
		}
		if s.Err() != nil || n < 10 {
			t.Fatalf("parsed %d statements, err=%v", n, s.Err())
		}
	})
}

func TestParametersAndFastpath(t *testing.T) {
	// PostgreSQL 17 capitalized the label.
	for _, label := range []string{"parameters: ", "Parameters: "} {
		e, ok := Parse(postgres.Entry{Message: "execute <unnamed>: SELECT $1", Detail: label + "$1 = 'x'"})
		if !ok || e.ParametersRaw != "$1 = 'x'" || len(e.Parameters) != 1 || e.Parameters[0].Value != "x" {
			t.Errorf("%q: %+v", label, e)
		}
	}
	// Truncated parameters (log_parameter_max_length) append "..." outside the quotes.
	e, ok := Parse(postgres.Entry{
		Message: "execute <unnamed>: SELECT $1, $2, $3",
		Detail:  "Parameters: $1 = 'longval'..., $2 = 'ok', $3 = 'tail'...",
	})
	wantTrunc := []Parameter{
		{Name: "$1", Value: "longval", Truncated: true},
		{Name: "$2", Value: "ok"},
		{Name: "$3", Value: "tail", Truncated: true},
	}
	if !ok || !reflect.DeepEqual(e.Parameters, wantTrunc) {
		t.Fatalf("truncated params: %+v %v", e.Parameters, ok)
	}
	e, ok = Parse(postgres.Entry{Message: `duration: 1.500 ms  fastpath function call: "odd"" (OID 1" (OID 952)`})
	if !ok || e.Kind != KindFastpath || e.FunctionName != `odd"" (OID 1` || e.FunctionOID != 952 || e.Duration == nil {
		t.Errorf("%+v %v", e, ok)
	}
	for _, m := range []string{`fastpath function call: "f"`, `fastpath function call: "f" (OID x)`, `fastpath function call: "f" (OID 1`} {
		if e, ok := Parse(postgres.Entry{Message: m}); ok {
			t.Errorf("accepted %q: %+v", m, e)
		}
	}
}

func TestTruncatedParameters(t *testing.T) {
	e, ok := Parse(postgres.Entry{
		Message: "execute <unnamed>: SELECT $1, $2, $3",
		Detail:  "Parameters: $1 = 'it''s...', $2 = 'a, b', $3 = NULL",
	})
	want := []Parameter{{Name: "$1", Value: "it's", Truncated: true}, {Name: "$2", Value: "a, b"}, {Name: "$3", Null: true}}
	if !ok || !reflect.DeepEqual(e.Parameters, want) {
		t.Fatalf("%+v %v", e.Parameters, ok)
	}
}

// The captures set log_parameter_max_length = 5 and run an EXECUTE.
func TestServerVersions(t *testing.T) {
	for major := 13; major <= 18; major++ {
		f, err := os.Open(filepath.Join("..", "testdata", "versions", fmt.Sprintf("pg%d", major), "postgresql.csv"))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		truncated, prepared := 0, 0
		for s := postgres.NewCSVScanner(f); s.Scan(); {
			e, ok := Parse(s.Entry())
			if !ok {
				continue
			}
			if len(e.Parameters) > 0 {
				truncated++
				if want := []Parameter{{Name: "$1", Value: "abc"}, {Name: "$2", Value: "longe", Truncated: true}}; !reflect.DeepEqual(e.Parameters, want) {
					t.Errorf("%d: %+v", major, e.Parameters)
				}
			}
			if e.PreparedSQL != "" {
				prepared++
				if e.SQL != "EXECUTE p(1);" || e.PreparedSQL != "PREPARE p (int) AS SELECT n FROM t WHERE id = $1;" {
					t.Errorf("%d: %+v", major, e)
				}
			}
		}
		if truncated == 0 || prepared != 1 {
			t.Errorf("%d: truncated=%d prepared=%d", major, truncated, prepared)
		}
	}
}

func TestParseInvalid(t *testing.T) {
	for _, msg := range []string{
		"duration: 1.0", "duration: x ms  statement: SELECT 1", "duration: 1.0.0 ms", "duration: 99999999999999999999 ms",
		"duration: 1.0 ms  plan:\nx", "parse x", "bind x", "execute x", "execute fetch from x", "other",
	} {
		if e, ok := Parse(postgres.Entry{Message: msg}); ok {
			t.Errorf("accepted %q: %+v", msg, e)
		}
	}
}

func TestDetailParsed(t *testing.T) {
	for _, tc := range []struct {
		name   string
		detail string
		want   bool
	}{
		{"parameters quoted and null", "Parameters: $1 = 'it''s, a test', $2 = NULL, $3 = ''", true},
		{"parameters lowercase", "parameters: $1 = 'ok'", true},
		{"parameters truncated inside quotes", "Parameters: $1 = 'abc...'", true},
		{"parameters truncated outside quotes", "Parameters: $1 = 'abc'...", true},
		{"prepare detail", "prepare: PREPARE p AS SELECT 1", true},
		{"empty detail", "", false},
		{"empty parameters", "Parameters: ", false},
		{"unclosed quote", "Parameters: $1 = 'unclosed", false},
		{"trailing junk", "Parameters: $1 = 'ok' extra", false},
		{"trailing comma", "Parameters: $1 = 'ok', ", false},
		{"missing value", "Parameters: $1 = 'ok', $2 = ", false},
		{"unquoted non-null", "Parameters: $1 = 42", false},
		{"unrelated detail", "something else", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, ok := Parse(postgres.Entry{ErrorSeverity: "LOG", Message: "execute s1: SELECT $1", Detail: tc.detail})
			if !ok {
				t.Fatalf("Parse returned false")
			}
			if e.DetailParsed != tc.want {
				t.Errorf("DetailParsed=%v, want %v (params=%+v)", e.DetailParsed, tc.want, e.Parameters)
			}
		})
	}
}

func FuzzParse(f *testing.F) {
	f.Add("duration: 1.234 ms  execute s1/p1: SELECT $1", "parameters: $1 = 'a''b, c', $2 = NULL")
	f.Add("statement: SELECT 1", "")
	f.Fuzz(func(t *testing.T, msg, detail string) {
		e, ok := Parse(postgres.Entry{ErrorSeverity: "LOG", Message: msg, Detail: detail})
		if ok && e.Kind == "" {
			t.Fatalf("empty kind: %+v", e)
		}
	})
}

func TestParameterEllipsis(t *testing.T) {
	for _, tc := range []struct {
		raw      string
		complete bool
	}{
		{"$1 = 'abc...'...", true},
		{"$1 = 'abc...", false},
	} {
		p, ok := parseParameters(tc.raw)
		if ok != tc.complete || len(p) != 1 || p[0].Value != "abc..." || p[0].Truncated != tc.complete {
			t.Errorf("%q: %+v %v", tc.raw, p, ok)
		}
	}
}

func TestRejectsProseAndNonSuccessSQLState(t *testing.T) {
	for _, pg := range []postgres.Entry{
		{ErrorSeverity: "LOG", Message: "parse error in config: line 5"},
		{ErrorSeverity: "LOG", Message: "bind failed for address 0.0.0.0: Address already in use"},
		{ErrorSeverity: "LOG", Message: "execute command failed: exit status 1"},
		{ErrorSeverity: "LOG", Message: "execute fetch from disk failed: io error"},
		{ErrorSeverity: "LOG", StateCode: "42601", Message: "statement: SELECT 1"},
	} {
		if e, ok := Parse(pg); ok {
			t.Errorf("accepted non-statement %+v -> %+v", pg, e)
		}
	}
	// With an explicit duration prefix, statement/portal names with spaces still parse.
	e, ok := Parse(postgres.Entry{
		ErrorSeverity: "LOG",
		StateCode:     "00000",
		Message:       "duration: 1.250 ms  execute my stmt/my portal: SELECT 1",
	})
	if !ok || e.Kind != KindExecute || e.StatementName != "my stmt" || e.PortalName != "my portal" || e.SQL != "SELECT 1" {
		t.Fatalf("duration execute: ok=%v got %+v", ok, e)
	}
}
