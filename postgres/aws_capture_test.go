package postgres_test

import (
	"compress/gzip"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/bored-engineer/dblog/postgres"
	"github.com/bored-engineer/dblog/postgres/connection"
	"github.com/bored-engineer/dblog/postgres/event"
)

// The files in testdata/aws were captured from RDS for PostgreSQL 18 and Aurora
// PostgreSQL 17, with client addresses, account and host names and passwords
// replaced.

func TestAWSCaptures(t *testing.T) {
	for name, c := range map[string]struct {
		open          func(io.Reader) postgres.Scanner
		want, skipped int
	}{
		"aurora-stderr.log":   {func(r io.Reader) postgres.Scanner { return postgres.NewTextScanner(r) }, 86, 4},
		"aurora-csvlog.csv":   {func(r io.Reader) postgres.Scanner { return postgres.NewCSVScanner(r) }, 60, 0},
		"rds-jsonlog.json":    {func(r io.Reader) postgres.Scanner { return postgres.NewJSONScanner(r) }, 60, 0},
		"rds-lockwait.log":    {func(r io.Reader) postgres.Scanner { return postgres.NewTextScanner(r) }, 8, 0},
		"rds.export.gz":       {cloudWatch, 58, 0},
		"rds.firehose.gz":     {cloudWatch, 12, 0},
		"rds-iam.filter.json": {cloudWatch, 5, 0},
		// iam-db-auth-error and instance logs have a format of their own.
		"aurora-iam.filter.json":           {cloudWatch, 5, 0},
		"aurora-instance.filter.json":      {cloudWatch, 1, 0},
		"rds-proxy-trace.filter.json":      {cloudWatch, 16, 30},
		"aurora-verbose-trace.filter.json": {cloudWatch, 6, 17},
	} {
		t.Run(name, func(t *testing.T) {
			f, err := os.Open("testdata/aws/" + name)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			var r io.Reader = f
			if strings.HasSuffix(name, ".gz") {
				if r, err = gzip.NewReader(f); err != nil {
					t.Fatal(err)
				}
			}
			s := c.open(r)
			var n, connections, lockWaits int
			for s.Scan() {
				n++
				e := s.Entry()
				if e.Timestamp.IsZero() || e.ErrorSeverity == "" {
					t.Errorf("incomplete: %+v", e)
				}
				// The IAM authentication proxy's trace shares events.
				if strings.Contains(e.Message, "rdsauthproxy") {
					t.Errorf("trace in message: %q", e.Message)
				}
				if strings.HasPrefix(e.Message, "connection received: ") {
					if _, ok := connection.Parse(e); !ok {
						t.Errorf("unparsed connection: %q", e.Message)
					}
					connections++
				}
				if strings.Contains(e.Message, "still waiting for ") {
					if _, ok := event.Parse(e); ok {
						lockWaits++
					}
				}
			}
			if s.Err() != nil || n != c.want || s.Skipped() != int64(c.skipped) {
				t.Fatalf("%d entries, %d skipped, %v", n, s.Skipped(), s.Err())
			}
			if strings.Contains(name, "trace") && connections == 0 {
				t.Error("no connections")
			}
			if name == "rds-lockwait.log" && lockWaits != n {
				t.Errorf("%d of %d lock waits parsed", lockWaits, n)
			}
		})
	}
}

func cloudWatch(r io.Reader) postgres.Scanner { return postgres.NewCloudWatchScanner(r) }
