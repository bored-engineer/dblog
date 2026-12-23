package pgaudit

import (
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/bored-engineer/dblog/postgres"
)

// TestRealLogs parses the pgAudit output captured from a real PostgreSQL 18
// server in ../testdata/pg18 (see generate.sh there). Every AUDIT message
// must parse, and each format must yield the same audit records.
func TestRealLogs(t *testing.T) {
	for _, capture := range []string{"pgaudit-rds", "pgaudit-verbose"} {
		t.Run(capture, func(t *testing.T) {
			base := filepath.Join("..", "testdata", "pg18", capture, "postgresql")
			var formats [][]Entry
			for _, f := range []struct {
				ext string
				new func(io.Reader) postgres.Scanner
			}{
				{".csv", func(r io.Reader) postgres.Scanner { return postgres.NewCSVScanner(r) }},
				{".json", func(r io.Reader) postgres.Scanner { return postgres.NewJSONScanner(r) }},
				{".log", func(r io.Reader) postgres.Scanner { return postgres.NewTextScanner(r) }},
			} {
				file, err := os.Open(base + f.ext)
				if err != nil {
					t.Fatal(err)
				}
				defer file.Close()
				s := f.new(file)
				var audits []Entry
				for s.Scan() {
					e := s.Entry()
					a, ok := Parse(e)
					if strings.HasPrefix(e.Message, "AUDIT: ") && !ok {
						t.Errorf("%s: rejected %q", f.ext, e.Message)
					}
					if ok {
						audits = append(audits, a)
					}
				}
				if err := s.Err(); err != nil {
					t.Fatal(err)
				}
				formats = append(formats, audits)
			}
			csvs := formats[0]
			if len(csvs) < 30 {
				t.Fatalf("only %d audit records", len(csvs))
			}
			for i, a := range csvs {
				for j, name := range []string{"json", "text"} {
					other := formats[j+1]
					if len(other) != len(csvs) {
						t.Fatalf("%s: %d audit records, csv has %d", name, len(other), len(csvs))
					}
					b := other[i]
					// Text prefixes carry less session context.
					if name == "text" {
						b.Timestamp, b.ApplicationName, b.SessionID, b.QueryID = a.Timestamp, a.ApplicationName, a.SessionID, a.QueryID
					}
					if !reflect.DeepEqual(a, b) {
						t.Errorf("%s record %d:\ncsv %+v\ngot %+v", name, i, a, b)
					}
				}
			}

			has := map[string]bool{}
			for _, a := range csvs {
				has["OBJECT"] = has["OBJECT"] || a.AuditType == "OBJECT"
				has["substatement"] = has["substatement"] || a.SubstatementID > 1
				has["rows"] = has["rows"] || a.Rows != nil && *a.Rows > 0
				has["parameters"] = has["parameters"] || strings.Contains(a.Parameter, `"comma, ""quote"""`)
				has["multi-line"] = has["multi-line"] || strings.Contains(a.Statement, "\n\tname")
				has["quoted"] = has["quoted"] || strings.Contains(a.Statement, `"quoted"`)
				for _, class := range []string{"READ", "WRITE", "DDL", "ROLE", "FUNCTION", "MISC"} {
					has[class] = has[class] || a.Class == class
				}
			}
			for name, ok := range has {
				if !ok {
					t.Errorf("fixtures no longer exercise %s", name)
				}
			}
		})
	}
}
