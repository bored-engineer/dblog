package mariadb

import (
	"compress/gzip"
	"io"
	"os"
	"strings"
	"testing"
)

// The files in testdata/aws were captured from RDS for MySQL 8.4, RDS for
// MariaDB 11.8 and Aurora MySQL 3.10, with client addresses, account and host
// names and passwords replaced.

func openCapture(t *testing.T, name string) io.Reader {
	t.Helper()
	f, err := os.Open("testdata/aws/" + name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	if !strings.HasSuffix(name, ".gz") {
		return f
	}
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	return z
}

type captureScanner[E any] interface {
	Scan() bool
	Entry() E
	Err() error
	Skipped() int64
}

func collect[E any](t *testing.T, s captureScanner[E]) []E {
	t.Helper()
	var entries []E
	for s.Scan() {
		entries = append(entries, s.Entry())
	}
	if s.Err() != nil {
		t.Fatal(s.Err())
	}
	return entries
}

func TestAWSFiles(t *testing.T) {
	for _, server := range []string{"mysql", "mariadb", "aurora"} {
		for stream, kind := range map[string]string{ErrorLog: "error", GeneralLog: "general", SlowLog: "slow"} {
			t.Run(server+"-"+kind, func(t *testing.T) {
				s := NewScanner(openCapture(t, server+"-"+kind+".log"), stream)
				entries := collect[Entry](t, s)
				if len(entries) == 0 || s.Skipped() != 0 {
					t.Fatalf("%d entries, %d skipped", len(entries), s.Skipped())
				}
				for i, e := range entries {
					if stream == SlowLog && (e.QueryTimeUS == nil || strings.Contains(e.Message, "# explain:") || strings.HasPrefix(e.Message, "#")) {
						t.Errorf("entry %d: %q", i, e.Message)
					}
				}
			})
		}
	}
}

func TestAWSExports(t *testing.T) {
	for name, c := range map[string]struct {
		stream string
		want   int
	}{
		"mysql-error.export.gz": {ErrorLog, 60},
		"aurora-slow.export.gz": {SlowLog, 40},
		"mysql-iam.filter.json": {ErrorLog, 5},
		// The iam-db-auth-error log has a format of its own.
		"mariadb-iam.filter.json": {ErrorLog, 4},
		"aurora-iam.filter.json":  {ErrorLog, 5},
	} {
		t.Run(name, func(t *testing.T) {
			s := NewCloudWatchScanner(openCapture(t, name), c.stream)
			entries := collect[Entry](t, s)
			if len(entries) != c.want || s.Skipped() != 0 {
				t.Fatalf("%d entries, %d skipped", len(entries), s.Skipped())
			}
			for _, e := range entries {
				if e.Timestamp.IsZero() || e.Source == nil {
					t.Fatalf("%+v", e)
				}
				if strings.Contains(name, "iam") && (e.Severity != "ERROR" || !strings.HasPrefix(e.Message, "Failed to authenticate")) {
					t.Fatalf("%+v", e)
				}
			}
		})
	}
	s := NewCloudWatchAuditScanner(openCapture(t, "mariadb-audit.export.gz"))
	if entries := collect[AuditEntry](t, s); len(entries) != 60 || s.Skipped() != 0 {
		t.Fatalf("audit: %d entries, %d skipped", len(entries), s.Skipped())
	}
}

// One Firehose stream delivers every log group of a server.
func TestAWSFirehose(t *testing.T) {
	for _, name := range []string{"mysql.firehose.gz", "aurora.firehose.gz"} {
		for _, stream := range []string{ErrorLog, GeneralLog, SlowLog} {
			s := NewCloudWatchScanner(openCapture(t, name), stream)
			if entries := collect[Entry](t, s); len(entries) == 0 || s.OtherLogs() == 0 || s.OtherLogs() != s.Skipped() {
				t.Errorf("%s %s: %d entries, %d skipped, %d of other logs", name, stream, len(entries), s.Skipped(), s.OtherLogs())
			}
		}
		s := NewCloudWatchAuditScanner(openCapture(t, name))
		if entries := collect[AuditEntry](t, s); len(entries) != 12 || s.OtherLogs() != s.Skipped() {
			t.Errorf("%s audit: %d entries, %d skipped", name, len(entries), s.Skipped())
		}
	}
}

// CloudWatch splits an entry over 256 KiB into events, cut inside its SQL.
func TestAWSSplitEvent(t *testing.T) {
	s := NewCloudWatchScanner(openCapture(t, "mysql-split-general.filter.json.gz"), GeneralLog)
	longest := ""
	for _, e := range collect[Entry](t, s) {
		if len(e.Message) > len(longest) {
			longest = e.Message
		}
	}
	// The statement is one literal without newlines.
	if len(longest) <= 262144 || strings.Contains(longest, "\n") || s.Skipped() != 0 {
		t.Fatalf("length %d, newline at %d, %d skipped", len(longest), strings.Index(longest, "\n"), s.Skipped())
	}
}

func TestAWSAudit(t *testing.T) {
	read := func(name string) []AuditEntry {
		s := NewAuditScanner(openCapture(t, name))
		entries := collect[AuditEntry](t, s)
		if s.Skipped() != 0 {
			t.Fatalf("%s: skipped %d", name, s.Skipped())
		}
		for _, e := range entries {
			if e.Host == "" && e.Operation == "FAILED_CONNECT" || strings.Contains(e.Host, " ") {
				t.Errorf("%s: host %q of %q", name, e.Host, e.Username)
			}
		}
		return entries
	}
	users := func(entries []AuditEntry) map[string]bool {
		m := map[string]bool{}
		for _, e := range entries {
			m[e.Username] = true
		}
		return m
	}
	// Usernames are written unquoted, commas and all.
	mysql := users(read("mysql-audit.log"))
	for _, name := range []string{"o'brien, j", "üser ?,x'y"} {
		if !mysql[name] {
			t.Errorf("mysql: no user %q in %v", name, mysql)
		}
	}
	// A failed login chose a username that imitates the fields after it.
	const forged = "admin,10.0.0.1,1,1,CONNECT,,,0"
	aurora := read("aurora-audit.log")
	found := false
	for _, e := range aurora {
		if e.Username == "admin" && e.Host == "10.0.0.1" {
			t.Errorf("forged record: %+v", e)
		}
		found = found || e.Username == forged && e.Host == "203.0.113.10" && e.Operation == "FAILED_CONNECT" && e.ReturnCode == 1045
	}
	if !found || !users(aurora)["we'ird,us er"] {
		t.Errorf("aurora users: %v", users(aurora))
	}
	objects := map[string]bool{}
	for _, e := range read("mariadb-audit.log") {
		if isTableEvent(e.Operation) {
			if e.ReturnCode != 0 {
				t.Errorf("%+v", e)
			}
			objects[e.Object] = true
		}
	}
	for _, name := range []string{"comma,42", "weird table,1"} {
		if !objects[name] {
			t.Errorf("mariadb: no table %q in %v", name, objects)
		}
	}
}

// FLUSH LOGS writes the banner again while times stay omitted.
func TestAWSGeneralBannerTimes(t *testing.T) {
	entries := collect[Entry](t, NewScanner(openCapture(t, "mariadb-general.log"), GeneralLog))
	for i, e := range entries {
		if e.Timestamp.IsZero() {
			t.Errorf("entry %d has no time: %q", i, e.Raw)
		}
	}
}

// Pages and objects can start with lines MariaDB wrote without a time.
func TestAWSUntimedGeneral(t *testing.T) {
	// Some events of the Firehose object continue a statement.
	for name, want := range map[string]int{"mariadb-untimed.filter.json": 20, "mariadb-untimed.export.gz": 20, "mariadb-untimed.firehose.gz": 18} {
		s := NewCloudWatchScanner(openCapture(t, name), GeneralLog)
		entries := collect[Entry](t, s)
		if len(entries) != want || s.Skipped() != 0 {
			t.Fatalf("%s: %d entries, %d skipped", name, len(entries), s.Skipped())
		}
		if !strings.HasPrefix(entries[0].Raw, "\t\t") {
			t.Fatalf("%s: starts with a time: %q", name, entries[0].Raw)
		}
		for _, e := range entries {
			// Lines with a time of their own agree with their event.
			if e.Timestamp.IsZero() || !e.Timestamp.Equal(e.Source.Timestamp) {
				t.Errorf("%s: %v, event %v: %q", name, e.Timestamp, e.Source.Timestamp, e.Raw)
			}
		}
	}
}
