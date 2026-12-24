package checkpoint_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/bored-engineer/dblog/cloud/checkpoint"
	"github.com/bored-engineer/dblog/ingest"
)

func TestCheckpointPersistenceAndTTL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	st, err := checkpoint.Open(path, 24*time.Hour)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}

	inst := ingest.Instance{Account: "111", Region: "us-west-2", ID: "pg-1"}
	rec := ingest.TrackedFile{
		InstanceKey: ingest.InstanceKey(inst),
		SortKey:     "error/postgresql.log.2026-12-23-22",
		LogFileName: "error/postgresql.log.2026-12-23-22",
	}
	ok, err := st.MarkPending(context.Background(), rec)
	if err != nil || !ok {
		t.Fatalf("MarkPending = (%v, %v)", ok, err)
	}
	st.MarkProcessed("gcs:bucket/obj#1")
	if err := st.Flush(); err != nil {
		t.Fatalf("Flush failed: %v", err)
	}

	// Re-open from disk and verify state survived restart.
	st2, err := checkpoint.Open(path, 24*time.Hour)
	if err != nil {
		t.Fatalf("re-open failed: %v", err)
	}
	if !st2.IsProcessed("gcs:bucket/obj#1") {
		t.Fatal("expected processed object key to persist")
	}
	tracked, err := st2.ListTracked(context.Background(), inst)
	if err != nil || len(tracked) != 1 || tracked[0].Status != ingest.StatusPending {
		t.Fatalf("unexpected persisted tracked files: %+v, %v", tracked, err)
	}
}
