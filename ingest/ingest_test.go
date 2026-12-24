package ingest_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bored-engineer/dblog/ingest"
	"github.com/parquet-go/parquet-go"
)

func TestNormalizeEngine(t *testing.T) {
	tests := []struct {
		engine string
		want   ingest.EngineFamily
		ok     bool
	}{
		{"postgres", ingest.EnginePostgres, true},
		{"aurora-postgresql", ingest.EnginePostgres, true},
		{"mysql", ingest.EngineMariaDB, true},
		{"mariadb", ingest.EngineMariaDB, true},
		{"aurora-mysql", ingest.EngineMariaDB, true},
		{"sqlserver-ee", ingest.EngineSQLServer, true},
		{"sqlserver-se", ingest.EngineSQLServer, true},
		{"sqlserver-ex", ingest.EngineSQLServer, true},
		{"sqlserver-web", ingest.EngineSQLServer, true},
		{"oracle-ee", "", false},
		{"db2-se", "", false},
	}
	for _, tc := range tests {
		got, ok := ingest.NormalizeEngine(tc.engine)
		if ok != tc.ok || got != tc.want {
			t.Errorf("NormalizeEngine(%q) = (%q, %v), want (%q, %v)", tc.engine, got, ok, tc.want, tc.ok)
		}
	}
}

func TestOutputKey(t *testing.T) {
	got := ingest.OutputKey("", "123456789012", "us-west-2", "my-db", "error/postgresql.log.2026-12-23-22", ingest.RotationTimestamped, 1798064608814)
	want := "123456789012/us-west-2/my-db/error/postgresql.log.2026-12-23-22.parquet"
	if got != want {
		t.Fatalf("OutputKey timestamped = %q, want %q", got, want)
	}

	got = ingest.OutputKey("rds-logs/", "123456789012", "us-east-1", "sql-1", "log/ERROR.1", ingest.RotationRolling, 1798064238888)
	want = "rds-logs/123456789012/us-east-1/sql-1/log/ERROR.1.1798064238888.parquet"
	if got != want {
		t.Fatalf("OutputKey rolling = %q, want %q", got, want)
	}
}

type rdsFilesFixture struct {
	DescribeDBLogFiles []struct {
		LogFileName string `json:"LogFileName"`
		LastWritten int64  `json:"LastWritten"`
		Size        int64  `json:"Size"`
	} `json:"DescribeDBLogFiles"`
}

func loadRDSFixture(t *testing.T, rel string) []ingest.LogFile {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", rel))
	if err != nil {
		if os.IsNotExist(err) {
			t.Skipf("fixture %s not present", rel)
		}
		t.Fatal(err)
	}
	var fx rdsFilesFixture
	if err := json.Unmarshal(b, &fx); err != nil {
		t.Fatal(err)
	}
	out := make([]ingest.LogFile, 0, len(fx.DescribeDBLogFiles))
	for _, f := range fx.DescribeDBLogFiles {
		out = append(out, ingest.LogFile{
			Path:        f.LogFileName,
			Size:        f.Size,
			LastWritten: f.LastWritten,
		})
	}
	return out
}

func TestPlanPollAgainstE2ECaptures(t *testing.T) {
	now := time.Date(2026, 12, 23, 23, 0, 0, 0, time.UTC)
	cfg := ingest.DefaultRotationConfig()

	t.Run("postgres", func(t *testing.T) {
		files := loadRDSFixture(t, "e2e-aws/postgres/rds-download/_files.json")
		inst := ingest.Instance{
			Provider:     "rds",
			Account:      "111111111111",
			Region:       "us-west-2",
			ID:           "pg-1",
			Engine:       "postgres",
			EngineFamily: ingest.EnginePostgres,
		}
		plan := ingest.PlanPoll(inst, files, nil, now, cfg)
		// 2026-12-23-21 is superseded by 2026-12-23-22 -> PENDING.
		// 2026-12-23-22 (text), .csv, .json are the newest in each stream -> TRACKING.
		// error/postgres.log is ignored.
		if len(plan.Pending) != 1 || plan.Pending[0].LogFileName != "error/postgresql.log.2026-12-23-21" {
			t.Fatalf("unexpected pending: %+v", plan.Pending)
		}
		if len(plan.Tracking) != 3 {
			t.Fatalf("expected 3 tracking files (text, csv, json), got %d: %+v", len(plan.Tracking), plan.Tracking)
		}

		// After QuietPeriod with no changes, the 3 active files should become PENDING.
		later := now.Add(70 * time.Minute)
		plan2 := ingest.PlanPoll(inst, files, append(plan.Tracking, plan.Pending...), later, cfg)
		if len(plan2.Pending) != 3 {
			t.Fatalf("expected 3 quiet-period pending files, got %d", len(plan2.Pending))
		}
	})

	t.Run("aurora-postgres", func(t *testing.T) {
		files := loadRDSFixture(t, "e2e-aws/aurora-postgres/rds-download/_files.json")
		inst := ingest.Instance{
			Provider:     "rds",
			Account:      "111111111111",
			Region:       "us-west-2",
			ID:           "apg-1",
			Engine:       "aurora-postgresql",
			EngineFamily: ingest.EnginePostgres,
		}
		plan := ingest.PlanPoll(inst, files, nil, now, cfg)
		// 5 text files (4 rotated, 1 active) + 4 csv files (3 rotated, 1 active) = 7 pending, 2 tracking.
		if len(plan.Pending) != 7 {
			t.Fatalf("expected 7 pending, got %d", len(plan.Pending))
		}
		if len(plan.Tracking) != 2 {
			t.Fatalf("expected 2 tracking, got %d", len(plan.Tracking))
		}
	})

	t.Run("mariadb", func(t *testing.T) {
		files := loadRDSFixture(t, "e2e-aws/mariadb/rds-download/_files.json")
		inst := ingest.Instance{
			Provider:     "rds",
			Account:      "111111111111",
			Region:       "us-west-2",
			ID:           "maria-1",
			Engine:       "mariadb",
			EngineFamily: ingest.EngineMariaDB,
		}
		plan := ingest.PlanPoll(inst, files, nil, now, cfg)
		// Rotated: audit/server_audit.log.01 (rolling), error-running.22, general.22, slowquery.22.
		// Ignored: RocksDB/*, mysqlUpgrade, active un-suffixed files.
		if len(plan.Pending) != 4 {
			t.Fatalf("expected 4 pending, got %d: %+v", len(plan.Pending), plan.Pending)
		}
		if len(plan.Tracking) != 0 {
			t.Fatalf("expected 0 tracking, got %d", len(plan.Tracking))
		}
	})

	t.Run("aurora-mysql", func(t *testing.T) {
		files := loadRDSFixture(t, "e2e-aws/aurora-mysql/rds-download/_files.json")
		inst := ingest.Instance{
			Provider:     "rds",
			Account:      "111111111111",
			Region:       "us-west-2",
			ID:           "amysql-1",
			Engine:       "aurora-mysql",
			EngineFamily: ingest.EngineMariaDB,
		}
		plan := ingest.PlanPoll(inst, files, nil, now, cfg)
		// 4 shards of audit logs (each has 4 non-empty files -> 3 rotated + 1 active per shard = 12 pending, 4 tracking)
		// + 3 hourly rotated (error, general, slowquery) = 15 pending, 4 tracking.
		if len(plan.Pending) != 15 {
			t.Fatalf("expected 15 pending, got %d", len(plan.Pending))
		}
		if len(plan.Tracking) != 4 {
			t.Fatalf("expected 4 tracking, got %d", len(plan.Tracking))
		}
	})

	t.Run("sqlserver-rolling-dedup", func(t *testing.T) {
		files := loadRDSFixture(t, "e2e-aws/sqlserver/rds-download/_files.json")
		inst := ingest.Instance{
			Provider:     "rds",
			Account:      "111111111111",
			Region:       "us-west-2",
			ID:           "mssql-1",
			Engine:       "sqlserver-se",
			EngineFamily: ingest.EngineSQLServer,
		}
		plan := ingest.PlanPoll(inst, files, nil, now, cfg)
		// ERROR.1..4 are non-empty rolling files; ERROR.5 is size 0; ERROR is active; *.xel and *.trc ignored.
		if len(plan.Pending) != 4 {
			t.Fatalf("expected 4 pending, got %d: %+v", len(plan.Pending), plan.Pending)
		}

		// Simulate rotation where ERROR.1 shifts to ERROR.2 (same Size and LastWritten)
		// and a brand new ERROR.1 appears.
		ingested := make([]ingest.TrackedFile, len(plan.Pending))
		for i, r := range plan.Pending {
			r.Status = ingest.StatusIngested
			ingested[i] = r
		}
		shifted := []ingest.LogFile{
			{Path: "log/ERROR", Size: 100, LastWritten: 1798069000000},
			{Path: "log/ERROR.1", Size: 447632, LastWritten: 1798065301094}, // newly rotated!
			{Path: "log/ERROR.2", Size: 264900, LastWritten: 1798064238888}, // formerly ERROR.1
			{Path: "log/ERROR.3", Size: 55646, LastWritten: 1798063668427},  // formerly ERROR.2
		}
		plan2 := ingest.PlanPoll(inst, shifted, ingested, now.Add(5*time.Minute), cfg)
		if len(plan2.Pending) != 1 || plan2.Pending[0].LogFileName != "log/ERROR.1" {
			t.Fatalf("expected only newly rotated ERROR.1 to be pending, got %+v", plan2.Pending)
		}
	})
}

func TestConvertStreaming(t *testing.T) {
	cases := []struct {
		name    string
		fixture string
		family  ingest.EngineFamily
		format  string
		logFile string
	}{
		{
			name:    "postgres-csv",
			fixture: "e2e-aws/postgres/rds-download/error__postgresql.log.2026-12-23-22.csv",
			family:  ingest.EnginePostgres,
			format:  "csv",
			logFile: "error/postgresql.log.2026-12-23-22.csv",
		},
		{
			name:    "postgres-json",
			fixture: "e2e-aws/postgres/rds-download/error__postgresql.log.2026-12-23-22.json",
			family:  ingest.EnginePostgres,
			format:  "json",
			logFile: "error/postgresql.log.2026-12-23-22.json",
		},
		{
			name:    "mysql-slow",
			fixture: "e2e-aws/mysql/rds-download/slowquery__mysql-slowquery.log.2026-12-23.22",
			family:  ingest.EngineMariaDB,
			format:  "slow",
			logFile: "slowquery/mysql-slowquery.log.2026-12-23.22",
		},
		{
			name:    "mariadb-audit",
			fixture: "e2e-aws/mariadb/rds-download/audit__server_audit.log.01",
			family:  ingest.EngineMariaDB,
			format:  "audit",
			logFile: "audit/server_audit.log.01",
		},
		{
			name:    "sqlserver-error",
			fixture: "e2e-aws/sqlserver/rds-download/log__ERROR.1",
			family:  ingest.EngineSQLServer,
			format:  "error",
			logFile: "log/ERROR.1",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, err := os.Open(filepath.Join("..", tc.fixture))
			if err != nil {
				if os.IsNotExist(err) {
					t.Skipf("fixture %s not present", tc.fixture)
				}
				t.Fatal(err)
			}
			defer f.Close()

			var out bytes.Buffer
			opened := false
			res, err := ingest.Convert(context.Background(), f, ingest.ConvertOptions{
				EngineFamily: tc.family,
				Format:       tc.format,
				LogFile:      tc.logFile,
				SkipInvalid:  true,
				Source: ingest.SourceMeta{
					Service: "rds",
					Server:  "arn:aws:rds:us-west-2:123456789012:db:test",
					Attributes: map[string]string{
						"account":  "123456789012",
						"region":   "us-west-2",
						"instance": "test",
					},
				},
			}, func() (io.Writer, error) {
				opened = true
				return &out, nil
			})
			if err != nil {
				t.Fatalf("Convert failed: %v", err)
			}
			if !opened || res.Rows == 0 || res.Empty {
				t.Fatalf("expected non-empty parquet output, got opened=%v res=%+v", opened, res)
			}
			if res.SHA256 == "" || res.BytesRead == 0 {
				t.Fatalf("expected digest and bytes read, got %+v", res)
			}

			// Verify output is a valid Parquet file with matching row count and footer metadata.
			pf, err := parquet.OpenFile(bytes.NewReader(out.Bytes()), int64(out.Len()))
			if err != nil {
				t.Fatalf("parquet.OpenFile failed: %v", err)
			}
			if pf.NumRows() != res.Rows {
				t.Fatalf("parquet rows = %d, ConvertResult.Rows = %d", pf.NumRows(), res.Rows)
			}
			meta := make(map[string]string)
			for _, kv := range pf.Metadata().KeyValueMetadata {
				meta[kv.Key] = kv.Value
			}
			if meta["source.path"] != tc.logFile {
				t.Errorf("footer source.path = %q, want %q", meta["source.path"], tc.logFile)
			}
			if meta["source.sha256"] != res.SHA256 {
				t.Errorf("footer source.sha256 = %q, want %q", meta["source.sha256"], res.SHA256)
			}
		})
	}
}

func TestConvertEmptyDoesNotOpenWriter(t *testing.T) {
	opened := false
	res, err := ingest.Convert(context.Background(), bytes.NewReader(nil), ingest.ConvertOptions{
		EngineFamily: ingest.EnginePostgres,
		Format:       "csv",
		LogFile:      "error/postgresql.log.2026-12-23-22.csv",
	}, func() (io.Writer, error) {
		opened = true
		return io.Discard, nil
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if opened {
		t.Fatal("openWriter should not be called for empty input")
	}
	if !res.Empty || res.Rows != 0 {
		t.Fatalf("expected Empty=true Rows=0, got %+v", res)
	}
}
