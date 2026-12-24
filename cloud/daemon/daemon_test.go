package daemon_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bored-engineer/dblog/cloud/daemon"
	"github.com/bored-engineer/dblog/cloud/stream"
)

func TestLoadExampleConfig(t *testing.T) {
	cfg, err := daemon.Load(filepath.Join("..", "deploy", "k8s", "config.example.yaml"))
	if err != nil {
		t.Fatalf("Load config.example.yaml failed: %v", err)
	}
	if cfg.Sink != "s3://my-central-parquet-lake/db-logs" {
		t.Errorf("unexpected sink: %q", cfg.Sink)
	}
	if len(cfg.Sources) != 3 {
		t.Fatalf("expected 3 sources, got %d", len(cfg.Sources))
	}
}

type fakePollRunner struct {
	name  string
	typ   string
	stats stream.PollStats
}

func (f *fakePollRunner) Name() string                                      { return f.name }
func (f *fakePollRunner) Type() string                                      { return f.typ }
func (f *fakePollRunner) PollInterval() time.Duration                       { return time.Hour }
func (f *fakePollRunner) Close() error                                      { return nil }
func (f *fakePollRunner) PollOnce(_ context.Context) (stream.PollStats, error) { return f.stats, nil }

func TestDaemonRunOnceAndMetrics(t *testing.T) {
	r1 := &fakePollRunner{name: "aws-main", typ: "aws-rds", stats: stream.PollStats{FilesIngested: 3, RowsIngested: 150}}
	r2 := &fakePollRunner{name: "gcp-org", typ: "gcp-gcs", stats: stream.PollStats{FilesIngested: 2, RowsIngested: 80}}

	d := daemon.New("", []stream.PollRunner{r1, r2}, nil, nil)
	if err := d.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce failed: %v", err)
	}

	routes := d.Routes()
	mrec := httptest.NewRecorder()
	routes.ServeHTTP(mrec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if mrec.Code != http.StatusOK {
		t.Fatalf("metrics = %d", mrec.Code)
	}
	body := mrec.Body.String()
	if !strings.Contains(body, `dblog_ingested_files_total{source="aws-main",type="aws-rds"} 3`) {
		t.Errorf("missing aws-main metric in:\n%s", body)
	}
	if !strings.Contains(body, `dblog_ingested_rows_total{source="gcp-org",type="gcp-gcs"} 80`) {
		t.Errorf("missing gcp-org metric in:\n%s", body)
	}
}
