// Package runtime runs the long-lived multi-cloud polling loops, checkpoint
// persistence, and Kubernetes health/metrics HTTP endpoints.
package daemon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bored-engineer/dblog/cloud/checkpoint"
	"github.com/bored-engineer/dblog/cloud/stream"
)

// Daemon coordinates one or more cloud poll and streaming source runners,
// periodic checkpoint flushes, and an HTTP server for Kubernetes probes,
// Prometheus metrics, and push-based streaming endpoints (e.g. Firehose HTTP).
type Daemon struct {
	ListenAddr string
	Runners    []stream.PollRunner
	Streams    []stream.Runner
	Checkpoint *checkpoint.Store
	Logger     *slog.Logger

	ready   atomic.Bool
	metrics *metricsRegistry
}

// RecordStreamFlush updates Prometheus metrics when a streaming source flushes
// a Parquet chunk.
func (d *Daemon) RecordStreamFlush(sourceName, sourceType string, ev stream.FlushEvent) {
	st := stream.PollStats{}
	if ev.Err != nil {
		st.FilesFailed = 1
	} else if ev.Empty {
		st.FilesSkipped = 1
	} else {
		st.FilesIngested = 1
		st.RowsIngested = ev.Rows
	}
	d.metrics.record(sourceName, sourceType, st, ev.Err != nil)
}

// New creates a Daemon.
func New(listenAddr string, runners []stream.PollRunner, cp *checkpoint.Store, logger *slog.Logger) *Daemon {
	if logger == nil {
		logger = slog.Default()
	}
	return &Daemon{
		ListenAddr: listenAddr,
		Runners:    runners,
		Checkpoint: cp,
		Logger:     logger,
		metrics:    newMetricsRegistry(),
	}
}

// RunOnce executes a single poll cycle across all configured sources, flushes
// the checkpoint, and returns (useful for CronJobs or smoke tests).
func (d *Daemon) RunOnce(ctx context.Context) error {
	var (
		wg       sync.WaitGroup
		errMu    sync.Mutex
		firstErr error
	)
	for _, r := range d.Runners {
		wg.Add(1)
		go func(r stream.PollRunner) {
			defer wg.Done()
			if err := d.pollRunner(ctx, r); err != nil {
				errMu.Lock()
				if firstErr == nil {
					firstErr = err
				}
				errMu.Unlock()
			}
		}(r)
	}
	wg.Wait()
	if d.Checkpoint != nil {
		if err := d.Checkpoint.Flush(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// Run starts the HTTP probe/metrics server and runs all source polling loops
// until ctx is cancelled, then shuts down gracefully and flushes checkpoints.
func (d *Daemon) Run(ctx context.Context) error {
	srv := &http.Server{
		Addr:              d.ListenAddr,
		Handler:           d.Routes(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	httpErrCh := make(chan error, 1)
	if d.ListenAddr != "" {
		go func() {
			d.Logger.Info("starting health/metrics server", "addr", d.ListenAddr)
			if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				httpErrCh <- err
			}
			close(httpErrCh)
		}()
	}

	d.ready.Store(true)

	var wg sync.WaitGroup
	for _, r := range d.Runners {
		wg.Add(1)
		go func(r stream.PollRunner) {
			defer wg.Done()
			d.loop(ctx, r)
		}(r)
	}
	for _, sr := range d.Streams {
		wg.Add(1)
		go func(sr stream.Runner) {
			defer wg.Done()
			if err := sr.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
				d.Logger.Error("streaming source exited with error",
					"source", sr.Name(),
					"type", sr.Type(),
					"err", err,
				)
			}
		}(sr)
	}

	var runErr error
	select {
	case err := <-httpErrCh:
		runErr = err
	case <-ctx.Done():
	}

	d.ready.Store(false)
	d.Logger.Info("shutting down daemon; waiting for in-flight polls")
	wg.Wait()

	if d.Checkpoint != nil {
		if err := d.Checkpoint.Flush(); err != nil {
			d.Logger.Error("final checkpoint flush failed", "err", err)
		}
	}

	if d.ListenAddr != "" {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}
	return runErr
}

func (d *Daemon) loop(ctx context.Context, r stream.PollRunner) {
	_ = d.pollRunner(ctx, r)
	ticker := time.NewTicker(r.PollInterval())
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_ = d.pollRunner(ctx, r)
		}
	}
}

func (d *Daemon) pollRunner(ctx context.Context, r stream.PollRunner) error {
	start := time.Now()
	st, err := r.PollOnce(ctx)
	dur := time.Since(start)

	d.metrics.record(r.Name(), r.Type(), st, err != nil)
	if d.Checkpoint != nil {
		if ferr := d.Checkpoint.Flush(); ferr != nil {
			d.Logger.Error("checkpoint flush failed", "source", r.Name(), "err", ferr)
		}
	}

	if err != nil && !errors.Is(err, context.Canceled) {
		d.Logger.Error("poll cycle failed",
			"source", r.Name(),
			"type", r.Type(),
			"duration", dur.String(),
			"files_ingested", st.FilesIngested,
			"files_failed", st.FilesFailed,
			"err", err,
		)
		return err
	}

	d.Logger.Info("poll cycle complete",
		"source", r.Name(),
		"type", r.Type(),
		"duration", dur.String(),
		"files_ingested", st.FilesIngested,
		"rows_ingested", st.RowsIngested,
		"files_skipped", st.FilesSkipped,
		"files_failed", st.FilesFailed,
	)
	return nil
}

// Routes returns the HTTP handler for /healthz, /readyz, and /metrics.
func (d *Daemon) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok\n")
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if !d.ready.Load() {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ready\n")
	})
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		d.metrics.writePrometheus(w)
	})
	for _, sr := range d.Streams {
		if reg, ok := sr.(stream.HTTPRegistrar); ok {
			reg.RegisterHTTP(mux)
		}
	}
	return mux
}

type sourceMetrics struct {
	sourceType    string
	pollsTotal    int64
	pollErrors    int64
	filesIngested int64
	rowsIngested  int64
	filesSkipped  int64
	filesFailed   int64
	lastPollUnix  int64
}

type metricsRegistry struct {
	mu   sync.RWMutex
	byID map[string]*sourceMetrics
}

func newMetricsRegistry() *metricsRegistry {
	return &metricsRegistry{byID: make(map[string]*sourceMetrics)}
}

func (m *metricsRegistry) record(name, typ string, st stream.PollStats, failed bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	sm, ok := m.byID[name]
	if !ok {
		sm = &sourceMetrics{sourceType: typ}
		m.byID[name] = sm
	}
	sm.pollsTotal++
	if failed {
		sm.pollErrors++
	}
	sm.filesIngested += st.FilesIngested
	sm.rowsIngested += st.RowsIngested
	sm.filesSkipped += st.FilesSkipped
	sm.filesFailed += st.FilesFailed
	sm.lastPollUnix = time.Now().UTC().Unix()
}

func (m *metricsRegistry) writePrometheus(w io.Writer) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	fmt.Fprintln(w, "# TYPE dblog_poll_cycles_total counter")
	fmt.Fprintln(w, "# TYPE dblog_poll_errors_total counter")
	fmt.Fprintln(w, "# TYPE dblog_ingested_files_total counter")
	fmt.Fprintln(w, "# TYPE dblog_ingested_rows_total counter")
	fmt.Fprintln(w, "# TYPE dblog_skipped_files_total counter")
	fmt.Fprintln(w, "# TYPE dblog_failed_files_total counter")
	fmt.Fprintln(w, "# TYPE dblog_last_poll_timestamp_seconds gauge")
	for name, sm := range m.byID {
		labels := fmt.Sprintf(`source=%q,type=%q`, name, sm.sourceType)
		fmt.Fprintf(w, "dblog_poll_cycles_total{%s} %d\n", labels, sm.pollsTotal)
		fmt.Fprintf(w, "dblog_poll_errors_total{%s} %d\n", labels, sm.pollErrors)
		fmt.Fprintf(w, "dblog_ingested_files_total{%s} %d\n", labels, sm.filesIngested)
		fmt.Fprintf(w, "dblog_ingested_rows_total{%s} %d\n", labels, sm.rowsIngested)
		fmt.Fprintf(w, "dblog_skipped_files_total{%s} %d\n", labels, sm.filesSkipped)
		fmt.Fprintf(w, "dblog_failed_files_total{%s} %d\n", labels, sm.filesFailed)
		fmt.Fprintf(w, "dblog_last_poll_timestamp_seconds{%s} %d\n", labels, sm.lastPollUnix)
	}
}
