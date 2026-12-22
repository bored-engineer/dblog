package mysqllog

import (
	"os"
	"strings"
	"testing"
)

const multilineQuery = "SELECT 'first\nsecond, \"quoted\"' AS multiline"

func readAudit(t *testing.T, path string) []AuditEntry {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	s := NewAuditScanner(f)
	var entries []AuditEntry
	for s.Scan() {
		entries = append(entries, s.Entry())
	}
	if s.Err() != nil || s.Skipped() != 0 {
		t.Fatalf("err=%v skipped=%d", s.Err(), s.Skipped())
	}
	return entries
}

// Captured from Percona Server 8.0 (audit_log) and 8.4 (audit_log_filter).
func TestPerconaAuditCaptures(t *testing.T) {
	for _, name := range []string{"audit.csv", "audit_old.xml", "audit_new.xml", "audit.jsonl", "audit_filter.json", "audit_filter.xml"} {
		t.Run(name, func(t *testing.T) {
			var query, failed, connect bool
			for _, e := range readAudit(t, "testdata/percona/"+name) {
				if e.Timestamp.IsZero() || e.Operation == "" {
					t.Errorf("incomplete: %+v", e)
				}
				if e.Object == multilineQuery {
					query = e.ConnectionID > 0 && strings.HasPrefix(e.Username, "root")
				}
				failed = failed || e.ReturnCode == 1049
				connect = connect || strings.EqualFold(e.Operation, "connect") && e.Username == "root" && e.Host == "localhost"
			}
			if !query || !failed || !connect {
				t.Errorf("query=%v failed=%v connect=%v", query, failed, connect)
			}
		})
	}
}

// The four audit_log formats record the same session.
func TestPerconaAuditFormatsAgree(t *testing.T) {
	summary := func(name string) []string {
		var out []string
		for _, e := range readAudit(t, "testdata/percona/"+name) {
			// Startup options name the format.
			if e.ServerVersion == "" {
				out = append(out, strings.Join([]string{e.Operation, e.Username, e.PrivUser, e.Host, e.Database, e.SQLCommand, e.Object}, "|"))
			}
		}
		return out
	}
	want := strings.Join(summary("audit.jsonl"), "\n")
	for _, name := range []string{"audit_old.xml", "audit_new.xml"} {
		if got := strings.Join(summary(name), "\n"); got != want {
			t.Errorf("%s:\n%s\nwant:\n%s", name, got, want)
		}
	}
}

func TestOtherServerCaptures(t *testing.T) {
	scan := func(path, stream string) []Entry {
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		s := NewScanner(f, stream)
		var entries []Entry
		for s.Scan() {
			entries = append(entries, s.Entry())
		}
		if s.Err() != nil || s.Skipped() != 0 || len(entries) == 0 {
			t.Fatalf("%s: err=%v skipped=%d records=%d", path, s.Err(), s.Skipped(), len(entries))
		}
		return entries
	}
	find := func(entries []Entry, message string) *Entry {
		for i := range entries {
			if strings.TrimSuffix(entries[i].Message, ";") == message {
				return &entries[i]
			}
		}
		t.Fatalf("no record %q", message)
		return nil
	}
	for path, stream := range map[string]string{"testdata/mysql57/general.log": GeneralLog, "testdata/mysql57/slow.log": SlowLog} {
		if e := find(scan(path, stream), "SELECT 'first\nsecond' AS multiline"); e.ThreadID == "" || e.Timestamp.IsZero() {
			t.Errorf("%s: %+v", path, e)
		}
	}
	scan("testdata/mysql57/error.log", ErrorLog)
	slow := find(scan("testdata/percona/slow.log", SlowLog), "SELECT 'first\nsecond, \"quoted\"' AS multiline")
	if slow.Database != "mysql" || slow.QueryTimeUS == nil || !strings.Contains(slow.Extra, `"Tmp_table_sizes":"0"`) {
		t.Errorf("percona slow: %+v", slow)
	}
	for _, e := range scan("testdata/mysql/error.json", JSONLog) {
		if e.Timestamp.IsZero() || e.Severity == "" || e.Message == "" {
			t.Errorf("json: %+v", e)
		}
	}
	crash := scan("testdata/mysql/crash.log", ErrorLog)
	last := crash[len(crash)-1]
	if last.Severity != SeverityError || !strings.Contains(last.Message, "got signal 11") ||
		!strings.Contains(last.Message, "Thread pointer") || last.Timestamp.IsZero() {
		t.Errorf("crash: %+v", last)
	}
}
