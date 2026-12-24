package runner_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/bored-engineer/dblog/cloud/aws/runner"
	"github.com/bored-engineer/dblog/cloud/stream"
	"github.com/parquet-go/parquet-go"
)

type memWriteCloser struct{ bytes.Buffer }

func (m *memWriteCloser) Close() error { return nil }

type memSink struct {
	mu      sync.Mutex
	objects map[string]*memWriteCloser
}

func (m *memSink) Exists(_ context.Context, key string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.objects[key]
	return ok, nil
}

func (m *memSink) Write(_ context.Context, key string, writeFn func(w io.Writer) error) error {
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
	w := &memWriteCloser{}
	m.mu.Lock()
	m.objects[key] = w
	m.mu.Unlock()
	return w, nil
}

func (m *memSink) Close() error { return nil }

func TestFirehoseHTTPEndpoint(t *testing.T) {
	dst := &memSink{objects: make(map[string]*memWriteCloser)}
	fh := runner.NewFirehoseHTTPRunner(runner.FirehoseHTTPConfig{
		Name:      "cw-firehose",
		Path:      "/firehose/cw",
		AccessKey: "top-secret",
		Region:    "us-west-2",
		Accumulator: stream.AccumulatorConfig{
			OutputPrefix: "aws-cw",
			SkipInvalid:  true,
		},
	}, dst, nil, nil)

	mux := http.NewServeMux()
	fh.RegisterHTTP(mux)

	cwMsg := `{"messageType":"DATA_MESSAGE","owner":"123456789012","logGroup":"/aws/rds/instance/pg-prod/postgresql","logStream":"pg-prod.0","subscriptionFilters":["rds"],"logEvents":[{"id":"1","timestamp":1798063201000,"message":"2026-12-23 22:00:01 UTC:10.0.0.1(12345):alice@app:[42]:LOG:  statement: SELECT 1"}]}`
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write([]byte(cwMsg))
	_ = gw.Close()

	payload, _ := json.Marshal(map[string]any{
		"requestId": "req-abc",
		"timestamp": time.Now().UnixMilli(),
		"records":   []map[string]string{{"data": base64.StdEncoding.EncodeToString(gzBuf.Bytes())}},
	})

	reqBad := httptest.NewRequest(http.MethodPost, "/firehose/cw", bytes.NewReader(payload))
	recBad := httptest.NewRecorder()
	mux.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without access key, got %d", recBad.Code)
	}

	req := httptest.NewRequest(http.MethodPost, "/firehose/cw", bytes.NewReader(payload))
	req.Header.Set("X-Amz-Firehose-Access-Key", "top-secret")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if len(dst.objects) != 1 {
		t.Fatalf("expected 1 parquet object, got %d", len(dst.objects))
	}
	for k, buf := range dst.objects {
		pf, err := parquet.OpenFile(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
		if err != nil {
			t.Fatalf("invalid parquet %q: %v", k, err)
		}
		if pf.NumRows() != 1 {
			t.Fatalf("parquet rows = %d, want 1", pf.NumRows())
		}
	}
}
