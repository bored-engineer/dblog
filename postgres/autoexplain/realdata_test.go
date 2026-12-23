package autoexplain

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bored-engineer/dblog/postgres"
)

func TestRealLogs(t *testing.T) {
	f, err := os.Open(filepath.Join("..", "testdata", "pg18", "structured", "postgresql.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	s := postgres.NewTextScanner(f)
	params := map[string]string{}
	multiline := false
	for s.Scan() {
		e, ok := Parse(s.Entry())
		if !ok {
			if strings.Contains(s.Entry().Message, " ms  plan:") {
				t.Errorf("not parsed: %q", s.Entry().Message)
			}
			continue
		}
		if e.QueryText == "" {
			t.Errorf("no query text: %+v", e)
		}
		if e.QueryParameters != "" {
			params[e.Format] = e.QueryParameters
		}
		if e.QueryParameters == "$1 = '1', $2 = '2', $3 = 'it''s, a \"test\"', $4 = 'two\nlines'" {
			multiline = e.QueryText == "SELECT $1::int + $2::int, $3::text,\n\t$4::text "
		}
	}
	if s.Err() != nil {
		t.Fatal(s.Err())
	}
	for _, format := range []string{FormatJSON, FormatYAML, FormatXML} {
		if want := "$1 = '" + format + "'"; params[format] != want {
			t.Errorf("%s parameters: %q, want %q", format, params[format], want)
		}
	}
	if !multiline {
		t.Error("multi-line parameter or query text was cut")
	}
}

func TestTextParameters(t *testing.T) {
	for list, want := range map[string]string{
		"$1 = 'a'\nResult":         "$1 = 'a'",
		"$1 = 'a\n''b', $2 = NULL": "$1 = 'a\n''b', $2 = NULL",
		"$1 = 'open\nResult":       "$1 = 'open",
		"$1 = 'open":               "$1 = 'open",
	} {
		e, ok := Parse(postgres.Entry{Message: "duration: 1.0 ms  plan:\nQuery Text: SELECT 1\nQuery Parameters: " + list})
		if !ok || e.QueryParameters != want {
			t.Errorf("%q: got %q, want %q", list, e.QueryParameters, want)
		}
	}
}
