package ingest_test

import (
	"testing"
	"time"

	"github.com/bored-engineer/dblog/ingest"
)

func TestPartitionTemplatePresetsAndCustom(t *testing.T) {
	ts := time.Date(2026, 12, 23, 22, 30, 0, 0, time.UTC)
	kc := ingest.KeyContext{
		Prefix:   "db-logs",
		Cloud:    "aws",
		Org:      "acme",
		Account:  "123456789012",
		Region:   "us-west-2",
		Instance: "pg-prod",
		Engine:   ingest.EnginePostgres,
		Stream:   "postgresql",
		Time:     ts,
		File:     "error/postgresql.log.2026-12-23-22.parquet",
	}

	cases := []struct {
		spec    string
		wantKey string
		wantDir string
	}{
		{
			spec:    "",
			wantKey: "db-logs/123456789012/us-west-2/pg-prod/error/postgresql.log.2026-12-23-22.parquet",
			wantDir: "db-logs/123456789012/us-west-2/pg-prod",
		},
		{
			spec:    "day",
			wantKey: "db-logs/dt=2026-12-23/123456789012/us-west-2/pg-prod/error/postgresql.log.2026-12-23-22.parquet",
			wantDir: "db-logs/dt=2026-12-23/123456789012/us-west-2/pg-prod",
		},
		{
			spec:    "hour",
			wantKey: "db-logs/dt=2026-12-23/hr=22/123456789012/us-west-2/pg-prod/error/postgresql.log.2026-12-23-22.parquet",
			wantDir: "db-logs/dt=2026-12-23/hr=22/123456789012/us-west-2/pg-prod",
		},
		{
			spec:    "org-hour",
			wantKey: "db-logs/org=acme/dt=2026-12-23/hr=22/postgresql/error/postgresql.log.2026-12-23-22.parquet",
			wantDir: "db-logs/org=acme/dt=2026-12-23/hr=22/postgresql",
		},
		{
			spec:    "hive",
			wantKey: "db-logs/cloud=aws/account=123456789012/region=us-west-2/instance=pg-prod/dt=2026-12-23/error/postgresql.log.2026-12-23-22.parquet",
			wantDir: "db-logs/cloud=aws/account=123456789012/region=us-west-2/instance=pg-prod/dt=2026-12-23",
		},
		{
			// Shorthand directory template (auto-appends /{file})
			spec:    "y={year}/m={month}/d={day}/eng={engine}",
			wantKey: "db-logs/y=2026/m=12/d=23/eng=postgres/error/postgresql.log.2026-12-23-22.parquet",
			wantDir: "db-logs/y=2026/m=12/d=23/eng=postgres",
		},
		{
			// Custom template using {filename} (basename only)
			spec:    "org={org}/{date}/{filename}",
			wantKey: "db-logs/org=acme/2026-12-23/postgresql.log.2026-12-23-22.parquet",
			wantDir: "db-logs/org=acme/2026-12-23",
		},
	}

	for _, tc := range cases {
		tmpl, err := ingest.ParsePartitionTemplate(tc.spec)
		if err != nil {
			t.Fatalf("ParsePartitionTemplate(%q) failed: %v", tc.spec, err)
		}
		if got := tmpl.RenderKey(kc); got != tc.wantKey {
			t.Errorf("spec=%q RenderKey = %q, want %q", tc.spec, got, tc.wantKey)
		}
		if got := tmpl.RenderDir(kc); got != tc.wantDir {
			t.Errorf("spec=%q RenderDir = %q, want %q", tc.spec, got, tc.wantDir)
		}
	}

	if _, err := ingest.ParsePartitionTemplate("{bogus}/{file}"); err == nil {
		t.Fatal("expected error for unknown placeholder")
	}
}
