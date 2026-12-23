package pgaudit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bored-engineer/dblog/postgres"
)

func FuzzParse(f *testing.F) {
	f.Add("AUDIT: SESSION,1,1,READ,SELECT,TABLE,public.t,\"SELECT 1,2\",<none>,0")
	f.Add("AUDIT: OBJECT,1,2,READ,SELECT,TABLE,public.accounts,<previously logged>,<previously logged>")
	f.Add("  AUDIT: SESSION,1,1,DDL,CREATE TABLE,,,\"CREATE TABLE t (\nid int)\",<not logged>")
	// Seed with every real audit message.
	for _, capture := range []string{"pgaudit-rds", "pgaudit-verbose"} {
		file, err := os.Open(filepath.Join("..", "testdata", "pg18", capture, "postgresql.csv"))
		if err != nil {
			f.Fatal(err)
		}
		s := postgres.NewCSVScanner(file)
		for s.Scan() {
			if m := s.Entry().Message; strings.HasPrefix(m, "AUDIT: ") {
				f.Add(m)
			}
		}
		file.Close()
	}
	f.Fuzz(func(t *testing.T, msg string) {
		e, ok := Parse(postgres.Entry{Message: msg})
		if !ok {
			return
		}
		if e.AuditType != "SESSION" && e.AuditType != "OBJECT" || e.StatementID < 0 || e.SubstatementID < 0 || e.Class == "" || e.Command == "" || (e.Rows != nil && *e.Rows < 0) {
			t.Fatalf("accepted %+v", e)
		}
	})
}
