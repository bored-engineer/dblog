package sweeper_test

import (
	"bytes"
	"context"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bored-engineer/dblog/ingest"
	"github.com/bored-engineer/dblog/cloud/azure/blob"
	"github.com/bored-engineer/dblog/cloud/azure/sweeper"
	"github.com/parquet-go/parquet-go"
)

type memBlobStore struct {
	mu         sync.Mutex
	containers []string
	source     map[string]map[string]string
	output     map[string][]byte
	deleted    []string
}

func (m *memBlobStore) ListContainers(_ context.Context) ([]string, error) {
	return m.containers, nil
}

func (m *memBlobStore) ListBlobs(_ context.Context, container string) ([]blob.Item, error) {
	var out []blob.Item
	for name, body := range m.source[container] {
		out = append(out, blob.Item{Name: name, Size: int64(len(body))})
	}
	return out, nil
}

func (m *memBlobStore) Open(_ context.Context, container, name string) (io.ReadCloser, error) {
	body, ok := m.source[container][name]
	if !ok {
		return nil, ingest.ErrLogNotFound
	}
	return io.NopCloser(strings.NewReader(body)), nil
}

func (m *memBlobStore) Exists(_ context.Context, container, name string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.output[container+"/"+name]
	return ok, nil
}

func (m *memBlobStore) Write(_ context.Context, container, name string, writeFn func(w io.Writer) error) error {
	var buf bytes.Buffer
	if err := writeFn(&buf); err != nil {
		return err
	}
	m.mu.Lock()
	m.output[container+"/"+name] = buf.Bytes()
	m.mu.Unlock()
	return nil
}

func (m *memBlobStore) Delete(_ context.Context, container, name string) error {
	m.mu.Lock()
	m.deleted = append(m.deleted, container+"/"+name)
	m.mu.Unlock()
	return nil
}

func TestSweeperRespectsGracePeriodAndIdempotency(t *testing.T) {
	completeBlob := "resourceId=/SUBSCRIPTIONS/1111/RESOURCEGROUPS/RG1/PROVIDERS/MICROSOFT.DBFORPOSTGRESQL/FLEXIBLESERVERS/PG1/y=2026/m=12/d=23/h=21/m=00/PT1H.json"
	activeBlob := "resourceId=/SUBSCRIPTIONS/1111/RESOURCEGROUPS/RG1/PROVIDERS/MICROSOFT.DBFORPOSTGRESQL/FLEXIBLESERVERS/PG1/y=2026/m=12/d=23/h=22/m=00/PT1H.json"
	pgLine := `{"time":"2026-12-23T21:05:00Z","resourceId":"/subscriptions/1111/resourceGroups/rg1/providers/Microsoft.DBforPostgreSQL/flexibleServers/pg1","category":"PostgreSQLLogs","properties":{"timestamp":"2026-12-23 21:05:00.000 UTC","processId":42,"sqlerrcode":"00000","message":"2026-12-23 21:05:00.000 UTC [42]: [1-1] db=app,user=alice LOG:  statement: SELECT 1"}}` + "\n"

	store := &memBlobStore{
		containers: []string{"insights-logs-postgresqllogs", "unrelated-container"},
		source: map[string]map[string]string{
			"insights-logs-postgresqllogs": {
				completeBlob: pgLine,
				activeBlob:   pgLine,
			},
		},
		output: make(map[string][]byte),
	}

	// Current time is 22:15 UTC:
	// - h=21 ended at 22:00 UTC (+ 10m grace = 22:10 UTC) -> COMPLETE
	// - h=22 ends at 23:00 UTC -> INCOMPLETE (skipped!)
	sw := &sweeper.Sweeper{
		Config: sweeper.Config{
			OutputContainer: "dblog-parquet",
			GracePeriod:     10 * time.Minute,
			Concurrency:     2,
			SkipInvalid:     true,
		},
		Store: store,
		Now:   func() time.Time { return time.Date(2026, 12, 23, 22, 15, 0, 0, time.UTC) },
	}

	res, err := sw.Run(context.Background())
	if err != nil {
		t.Fatalf("first sweep failed: %v", err)
	}
	if res.Ingested != 1 || res.Incomplete != 1 || res.AlreadyDone != 0 {
		t.Fatalf("unexpected first sweep result: %+v", res)
	}

	wantOut := "dblog-parquet/1111/rg1/pg1/insights-logs-postgresqllogs/" + completeBlob + ".parquet"
	data, ok := store.output[wantOut]
	if !ok {
		t.Fatalf("missing expected output blob %q", wantOut)
	}
	pf, err := parquet.OpenFile(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatalf("invalid parquet: %v", err)
	}
	if pf.NumRows() != 1 {
		t.Fatalf("parquet rows = %d, want 1", pf.NumRows())
	}

	// Second sweep at same timestamp should be a complete no-op (idempotent).
	res2, err := sw.Run(context.Background())
	if err != nil {
		t.Fatalf("second sweep failed: %v", err)
	}
	if res2.Ingested != 0 || res2.AlreadyDone != 1 || res2.Incomplete != 1 {
		t.Fatalf("unexpected second sweep result: %+v", res2)
	}
}
