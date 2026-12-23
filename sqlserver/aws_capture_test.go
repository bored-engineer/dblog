package sqlserver_test

import (
	"compress/gzip"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/bored-engineer/dblog/sqlserver"
	"github.com/bored-engineer/dblog/sqlserver/event"
	"github.com/bored-engineer/dblog/sqlserver/logon"
)

// The files in testdata/aws were captured from RDS for SQL Server 2022 Express,
// set to Central time, with client addresses, account and host names replaced.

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

func central(t *testing.T) *time.Location {
	t.Helper()
	loc, err := time.LoadLocation("America/Chicago")
	if err != nil {
		t.Skip(err)
	}
	return loc
}

func TestAWSErrorLog(t *testing.T) {
	s := sqlserver.NewScanner(openCapture(t, "ERROR"), sqlserver.ErrorLog)
	var graphs, locked, numbered int
	for s.Scan() {
		e := s.Entry()
		if ev, ok := event.Parse(e); ok && ev.Kind == event.KindDeadlockGraph {
			graphs++
			if ev.VictimProcess == "" || ev.VictimSPID == nil || !strings.Contains(e.Message, "resource-list") {
				t.Errorf("incomplete graph: %+v\n%s", ev, e.Message)
			}
		}
		if auth, ok := logon.Parse(e); ok && strings.HasPrefix(auth.Reason, "The account is currently locked out") {
			locked++
			if auth.User != "lockme" || auth.Client == "" {
				t.Errorf("%+v", auth)
			}
		}
		if e.ErrorNumber != nil {
			numbered++
		}
	}
	if s.Err() != nil || s.Skipped() != 0 || graphs != 1 || locked == 0 || numbered == 0 {
		t.Fatalf("graphs=%d locked=%d numbered=%d skipped=%d err=%v", graphs, locked, numbered, s.Skipped(), s.Err())
	}
}

// download-db-log-file-portion mangles the byte order mark and adds blank lines.
func TestAWSPortionDownload(t *testing.T) {
	s := sqlserver.NewScanner(openCapture(t, "portion.ERROR"), sqlserver.ErrorLog)
	folded := false
	for s.Scan() {
		e := s.Entry()
		if strings.HasPrefix(e.Message, "Error: 18456") {
			t.Errorf("header not folded: %q", e.Raw)
		}
		folded = folded || e.ErrorNumber != nil && *e.ErrorNumber == 18456 && strings.HasPrefix(e.Message, "Login failed")
	}
	if s.Err() != nil || s.Skipped() != 0 || !folded {
		t.Fatalf("folded=%v skipped=%d err=%v", folded, s.Skipped(), s.Err())
	}
}

func TestAWSExports(t *testing.T) {
	s := sqlserver.NewCloudWatchScanner(openCapture(t, "error.export.gz"), sqlserver.ErrorLog)
	n := 0
	for s.Scan() {
		n++
	}
	if s.Err() != nil || n != 57 || s.Skipped() != 0 {
		t.Fatalf("%d entries, %d skipped, %v", n, s.Skipped(), s.Err())
	}
	for name, want := range map[string]int{"sqlaudit.export.gz": 20, "sqlaudit.filter.json": 20, "sqlserver.firehose.gz": 12} {
		a := sqlserver.NewCloudWatchAuditScanner(openCapture(t, name))
		a.Location = central(t)
		n := 0
		for a.Scan() {
			n++
			// event_time is UTC although the server is set to Central time.
			if e := a.Entry(); e.ActionID == "" || e.Timestamp.Hour() != 22 || e.Source == nil {
				t.Errorf("%s: %+v", name, e)
			}
		}
		if a.Err() != nil || n != want || a.Skipped() != a.OtherLogs() {
			t.Errorf("%s: %d entries, %d skipped, %v", name, n, a.Skipped(), a.Err())
		}
	}
}

func TestAWSAuditFiles(t *testing.T) {
	for _, name := range []string{"audit.csv", "audit.json"} {
		s := sqlserver.NewAuditScanner(openCapture(t, name))
		s.Location = central(t)
		n := 0
		for s.Scan() {
			n++
			if h := s.Entry().Timestamp.Hour(); h != 22 {
				t.Errorf("%s: %v", name, s.Entry().Timestamp)
				break
			}
		}
		if s.Err() != nil || n != 20 || s.Skipped() != 0 {
			t.Errorf("%s: %d entries, %d skipped, %v", name, n, s.Skipped(), s.Err())
		}
	}
}
