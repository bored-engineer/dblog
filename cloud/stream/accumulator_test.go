package stream_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bored-engineer/dblog/cloud/stream"
	"github.com/bored-engineer/dblog/ingest"
	"github.com/parquet-go/parquet-go"
)

type memWriteCloser struct {
	bytes.Buffer
}

func (m *memWriteCloser) Close() error { return nil }

type memSink struct {
	mu      sync.Mutex
	objects map[string]*memWriteCloser
	failErr error
}

func newMemSink() *memSink {
	return &memSink{objects: make(map[string]*memWriteCloser)}
}

func (m *memSink) Exists(_ context.Context, key string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.objects[key]
	return ok, nil
}

func (m *memSink) Write(_ context.Context, key string, writeFn func(w io.Writer) error) error {
	if m.failErr != nil {
		return m.failErr
	}
	w := &memWriteCloser{}
	if err := writeFn(w); err != nil {
		return err
	}
	m.mu.Lock()
	m.objects[key] = w
	m.mu.Unlock()
	return nil
}

func (m *memSink) OpenWriter(_ context.Context, key string) (io.WriteCloser, error) {
	if m.failErr != nil {
		return nil, m.failErr
	}
	w := &memWriteCloser{}
	m.mu.Lock()
	m.objects[key] = w
	m.mu.Unlock()
	return w, nil
}

func (m *memSink) Close() error { return nil }

func TestAccumulatorSizeFlushAndCommitAcks(t *testing.T) {
	dst := newMemSink()
	var flushes atomic.Int32
	acc := stream.NewAccumulator(stream.AccumulatorConfig{
		OutputPrefix: "streaming",
		MaxRecords:   2,
		MaxAge:       time.Hour,
		SkipInvalid:  true,
	}, dst, nil, func(ev stream.FlushEvent) {
		if ev.Err == nil && !ev.Empty {
			flushes.Add(1)
		}
	})

	key := stream.ChunkKey{
		Cloud:        stream.CloudLogging,
		Account:      "proj-1",
		Region:       "us-central1",
		Instance:     "pg-1",
		Stream:       "postgres.log",
		EngineFamily: ingest.EnginePostgres,
		Format:       "text",
	}

	line1 := []byte(`{"logName":"projects/proj-1/logs/cloudsql.googleapis.com%2Fpostgres.log","timestamp":"2026-12-23T22:00:01Z","resource":{"type":"cloudsql_database","labels":{"project_id":"proj-1","region":"us-central1","database_id":"proj-1:pg-1"}},"textPayload":"2026-12-23 22:00:01.000 UTC [101]: [1-1] db=app,user=alice LOG:  statement: SELECT 1"}`)
	line2 := []byte(`{"logName":"projects/proj-1/logs/cloudsql.googleapis.com%2Fpostgres.log","timestamp":"2026-12-23T22:00:02Z","resource":{"type":"cloudsql_database","labels":{"project_id":"proj-1","region":"us-central1","database_id":"proj-1:pg-1"}},"textPayload":"2026-12-23 22:00:02.000 UTC [101]: [2-1] db=app,user=alice LOG:  statement: SELECT 2"}`)

	var acked atomic.Int32
	if err := acc.Add(context.Background(), key, line1, stream.CommitCallbacks{OnCommit: func() { acked.Add(1) }}); err != nil {
		t.Fatal(err)
	}
	if acked.Load() != 0 {
		t.Fatal("message 1 must not be acked before flush")
	}
	if err := acc.Add(context.Background(), key, line2, stream.CommitCallbacks{OnCommit: func() { acked.Add(1) }}); err != nil {
		t.Fatal(err)
	}
	if acked.Load() != 2 || flushes.Load() != 1 {
		t.Fatalf("expected 2 acks and 1 flush, got acks=%d flushes=%d", acked.Load(), flushes.Load())
	}
}

func TestAccumulatorDoesNotAckOnSinkFailure(t *testing.T) {
	dst := newMemSink()
	dst.failErr = errors.New("s3 unavailable")
	acc := stream.NewAccumulator(stream.AccumulatorConfig{MaxRecords: 1, SkipInvalid: true}, dst, nil, nil)

	key := stream.ChunkKey{
		Cloud:        stream.AzureMonitor,
		Account:      "sub-1",
		Region:       "rg-1",
		Instance:     "pg-1",
		Stream:       "insights-logs-postgresqllogs",
		EngineFamily: ingest.EnginePostgres,
		Format:       "text",
	}
	rec := []byte(`{"time":"2026-12-23T22:05:00Z","resourceId":"/subscriptions/sub-1/resourceGroups/rg-1/providers/Microsoft.DBforPostgreSQL/flexibleServers/pg-1","category":"PostgreSQLLogs","properties":{"timestamp":"2026-12-23 22:05:00.000 UTC","processId":42,"sqlerrcode":"00000","message":"2026-12-23 22:05:00.000 UTC [42]: [1-1] db=app,user=alice LOG:  statement: SELECT 1"}}`)

	var acked, nacked atomic.Int32
	err := acc.Add(context.Background(), key, rec, stream.CommitCallbacks{
		OnCommit: func() { acked.Add(1) },
		OnFail:   func(error) { nacked.Add(1) },
	})
	if err == nil || acked.Load() != 0 || nacked.Load() != 1 {
		t.Fatalf("expected err with acked=0 nacked=1, got err=%v acked=%d nacked=%d", err, acked.Load(), nacked.Load())
	}
}

func TestAccumulatorAggregatesAcrossAccountsWithOrgHourPreset(t *testing.T) {
	dst := newMemSink()
	tmpl, err := ingest.ParsePartitionTemplate("org-hour")
	if err != nil {
		t.Fatal(err)
	}
	acc := stream.NewAccumulator(stream.AccumulatorConfig{
		OutputPrefix: "lake",
		Partition:    tmpl,
		Org:          "acme",
		MaxRecords:   2,
		MaxAge:       time.Hour,
		SkipInvalid:  true,
	}, dst, nil, nil)

	k1 := stream.ChunkKey{Cloud: stream.CloudLogging, Account: "proj-alpha", Region: "us-central1", Instance: "pg-1", Stream: "postgres.log", EngineFamily: ingest.EnginePostgres, Format: "text"}
	k2 := stream.ChunkKey{Cloud: stream.CloudLogging, Account: "proj-beta", Region: "europe-west1", Instance: "pg-2", Stream: "postgres.log", EngineFamily: ingest.EnginePostgres, Format: "text"}
	line1 := []byte(`{"logName":"projects/proj-alpha/logs/cloudsql.googleapis.com%2Fpostgres.log","timestamp":"2026-12-23T22:00:01Z","resource":{"type":"cloudsql_database","labels":{"project_id":"proj-alpha","region":"us-central1","database_id":"proj-alpha:pg-1"}},"textPayload":"2026-12-23 22:00:01.000 UTC [101]: [1-1] db=app,user=alice LOG:  statement: SELECT 1"}`)
	line2 := []byte(`{"logName":"projects/proj-beta/logs/cloudsql.googleapis.com%2Fpostgres.log","timestamp":"2026-12-23T22:00:02Z","resource":{"type":"cloudsql_database","labels":{"project_id":"proj-beta","region":"europe-west1","database_id":"proj-beta:pg-2"}},"textPayload":"2026-12-23 22:00:02.000 UTC [202]: [1-1] db=billing,user=bob LOG:  statement: SELECT 2"}`)

	if err := acc.Add(context.Background(), k1, line1, stream.CommitCallbacks{}); err != nil {
		t.Fatal(err)
	}
	if err := acc.Add(context.Background(), k2, line2, stream.CommitCallbacks{}); err != nil {
		t.Fatal(err)
	}

	if len(dst.objects) != 1 {
		t.Fatalf("expected 1 aggregated parquet chunk, got %d", len(dst.objects))
	}
	for k, buf := range dst.objects {
		pf, err := parquet.OpenFile(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
		if err != nil {
			t.Fatalf("invalid parquet %q: %v", k, err)
		}
		if pf.NumRows() != 2 {
			t.Fatalf("aggregated parquet rows = %d, want 2", pf.NumRows())
		}
	}
}
