package cloudrun_test

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/bored-engineer/dblog/ingest"
	"github.com/bored-engineer/dblog/cloud/gcp/cloudrun"
	"github.com/parquet-go/parquet-go"
)

type memWriteCloser struct {
	bytes.Buffer
}

func (m *memWriteCloser) Close() error { return nil }

type memObjectStore struct {
	mu      sync.Mutex
	inputs  map[string]string
	outputs map[string]*memWriteCloser
	deleted []string
}

func (m *memObjectStore) Open(_ context.Context, bucket, object string) (io.ReadCloser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	body, ok := m.inputs[bucket+"/"+object]
	if !ok {
		return nil, ingest.ErrLogNotFound
	}
	return io.NopCloser(strings.NewReader(body)), nil
}

func (m *memObjectStore) OpenWriter(_ context.Context, bucket, object string) (io.WriteCloser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	w := &memWriteCloser{}
	m.outputs[bucket+"/"+object] = w
	return w, nil
}

func (m *memObjectStore) Delete(_ context.Context, bucket, object string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.deleted = append(m.deleted, bucket+"/"+object)
	return nil
}

func TestCloudEventBinaryAndStructured(t *testing.T) {
	objName := "cloudsql.googleapis.com/postgres.log/2026/12/23/22:00:00_22:59:59_S0.json"
	ndjson := strings.Join([]string{
		`{"logName":"projects/proj-a/logs/cloudsql.googleapis.com%2Fpostgres.log","timestamp":"2026-12-23T22:00:01Z","resource":{"type":"cloudsql_database","labels":{"project_id":"proj-a","region":"us-central1","database_id":"proj-a:pg-1"}},"textPayload":"2026-12-23 22:00:01.000 UTC [101]: [1-1] db=app,user=alice LOG:  statement: SELECT 1"}`,
		`{"logName":"projects/proj-b/logs/cloudsql.googleapis.com%2Fpostgres.log","timestamp":"2026-12-23T22:00:02Z","resource":{"type":"cloudsql_database","labels":{"project_id":"proj-b","region":"us-east1","database_id":"proj-b:pg-2"}},"textPayload":"2026-12-23 22:00:02.000 UTC [202]: [1-1] db=app,user=bob LOG:  statement: SELECT 2"}`,
	}, "\n") + "\n"

	store := &memObjectStore{
		inputs:  map[string]string{"raw-bucket/" + objName: ndjson},
		outputs: make(map[string]*memWriteCloser),
	}
	h := &cloudrun.Handler{
		Config: cloudrun.Config{
			OutputBucket: "parquet-bucket",
			OutputPrefix: "db-logs",
			SkipInvalid:  true,
			DeleteSource: true,
		},
		Store: store,
	}
	routes := h.Routes()

	// Binary CloudEvent (default Eventarc -> Cloud Run v2 format).
	payload := `{"bucket":"raw-bucket","name":"` + objName + `","size":"512","generation":"1"}`
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Ce-Type", "google.cloud.storage.object.v1.finalized")
	req.Header.Set("Ce-Id", "evt-123")

	rec := httptest.NewRecorder()
	routes.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}

	wantA := "parquet-bucket/db-logs/proj-a/us-central1/pg-1/" + objName + ".parquet"
	wantB := "parquet-bucket/db-logs/proj-b/us-east1/pg-2/" + objName + ".parquet"
	for _, k := range []string{wantA, wantB} {
		buf, ok := store.outputs[k]
		if !ok {
			t.Fatalf("missing output %q", k)
		}
		pf, err := parquet.OpenFile(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
		if err != nil {
			t.Fatalf("invalid parquet %q: %v", k, err)
		}
		if pf.NumRows() != 1 {
			t.Errorf("%q rows = %d, want 1", k, pf.NumRows())
		}
	}
	if len(store.deleted) != 1 || store.deleted[0] != "raw-bucket/"+objName {
		t.Fatalf("expected source deleted, got %v", store.deleted)
	}

	// Health check.
	hreq := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	hrec := httptest.NewRecorder()
	routes.ServeHTTP(hrec, hreq)
	if hrec.Code != http.StatusOK {
		t.Fatalf("healthz status = %d", hrec.Code)
	}

	// Unsupported path returns 204 No Content without error.
	skipReq := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"type":"google.cloud.storage.object.v1.finalized","id":"evt-2","data":{"bucket":"raw-bucket","name":"cloudaudit.googleapis.com/activity/2026/12/23/00.json","size":"100"}}`))
	skipReq.Header.Set("Content-Type", "application/cloudevents+json")
	skipRec := httptest.NewRecorder()
	routes.ServeHTTP(skipRec, skipReq)
	if skipRec.Code != http.StatusNoContent {
		t.Fatalf("unsupported path status = %d, want 204", skipRec.Code)
	}
}
