// Package runner provides long-lived daemon runners for GCP (GCS Cloud Logging
// polling and Pub/Sub real-time streaming), reusing cloud/gcp/gcs.
package runner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"

	"cloud.google.com/go/storage"
	"github.com/bored-engineer/dblog/cloud/checkpoint"
	"github.com/bored-engineer/dblog/cloud/gcp/gcs"
	"github.com/bored-engineer/dblog/cloud/sink"
	"github.com/bored-engineer/dblog/cloud/stream"
	"github.com/bored-engineer/dblog/ingest"
	"google.golang.org/api/iterator"
)

// GCSConfig configures polling a Google Cloud Logging GCS sink bucket.
type GCSConfig struct {
	Name         string
	PollInterval time.Duration
	Concurrency  int
	Bucket       string
	Prefix       string
	OutputPrefix string
	Partition    ingest.PartitionTemplate
	Org          string
	SkipInvalid  bool
	KeepRaw      bool
	DeleteSource bool
}

// GCSRunner polls a GCS Cloud Logging sink bucket and streams Parquet files to
// any sink.Sink.
type GCSRunner struct {
	cfg    GCSConfig
	store  *gcs.Store
	dst    sink.Sink
	cp     *checkpoint.Store
	logger *slog.Logger
}

// NewGCSRunner creates a GCSRunner using Application Default Credentials.
func NewGCSRunner(
	ctx context.Context,
	cfg GCSConfig,
	dst sink.Sink,
	cp *checkpoint.Store,
	logger *slog.Logger,
) (*GCSRunner, error) {
	if logger == nil {
		logger = slog.Default()
	}
	client, err := storage.NewClient(ctx)
	if err != nil {
		return nil, fmt.Errorf("create gcs client for %q: %w", cfg.Name, err)
	}
	return &GCSRunner{
		cfg:    cfg,
		store:  gcs.NewStore(client),
		dst:    dst,
		cp:     cp,
		logger: logger.With("source", cfg.Name, "type", "gcp-gcs"),
	}, nil
}

func (r *GCSRunner) Name() string                { return r.cfg.Name }
func (r *GCSRunner) Type() string                { return "gcp-gcs" }
func (r *GCSRunner) PollInterval() time.Duration { return r.cfg.PollInterval }
func (r *GCSRunner) Close() error                { return r.store.Client.Close() }

type gcsItem struct {
	name       string
	generation int64
	kind       ingest.CloudLoggingKind
}

func (r *GCSRunner) PollOnce(ctx context.Context) (stream.PollStats, error) {
	it := r.store.Client.Bucket(r.cfg.Bucket).Objects(ctx, &storage.Query{Prefix: r.cfg.Prefix})
	var (
		items []gcsItem
		st    stream.PollStats
	)
	for {
		attrs, err := it.Next()
		if errors.Is(err, iterator.Done) {
			break
		}
		if err != nil {
			return st, fmt.Errorf("list gcs bucket %s: %w", r.cfg.Bucket, err)
		}
		if attrs.Size == 0 {
			st.FilesSkipped++
			continue
		}
		kind := ingest.ClassifyCloudLoggingPath(attrs.Name)
		if !kind.Supported {
			continue
		}
		cpKey := fmt.Sprintf("gcs:%s/%s#%d", r.cfg.Bucket, attrs.Name, attrs.Generation)
		if r.cp != nil && r.cp.IsProcessed(cpKey) {
			st.FilesSkipped++
			continue
		}
		items = append(items, gcsItem{name: attrs.Name, generation: attrs.Generation, kind: kind})
	}

	concurrency := r.cfg.Concurrency
	if concurrency <= 0 {
		concurrency = 4
	}
	sem := make(chan struct{}, concurrency)
	var (
		wg sync.WaitGroup
		mu sync.Mutex
	)
	for _, item := range items {
		select {
		case <-ctx.Done():
			break
		case sem <- struct{}{}:
		}
		wg.Add(1)
		go func(it gcsItem) {
			defer wg.Done()
			defer func() { <-sem }()
			rows, parts, err := r.processOne(ctx, it)
			mu.Lock()
			if err != nil {
				r.logger.Error("ingest gcs object failed", "bucket", r.cfg.Bucket, "object", it.name, "err", err)
				st.FilesFailed++
			} else {
				if r.cp != nil {
					r.cp.MarkProcessed(fmt.Sprintf("gcs:%s/%s#%d", r.cfg.Bucket, it.name, it.generation))
				}
				st.FilesIngested += parts
				st.RowsIngested += rows
			}
			mu.Unlock()
		}(item)
	}
	wg.Wait()
	return st, ctx.Err()
}

func (r *GCSRunner) processOne(ctx context.Context, it gcsItem) (rows int64, partitions int64, err error) {
	rc, err := r.store.Open(ctx, r.cfg.Bucket, it.name)
	if err != nil {
		return 0, 0, err
	}
	defer rc.Close()

	writeCtx, cancelW := context.WithCancel(ctx)
	defer cancelW()

	res, err := ingest.ConvertCloudLogging(writeCtx, rc, ingest.CloudLoggingOptions{
		ObjectPath:   it.name,
		OutputPrefix: r.cfg.OutputPrefix,
		Partition:    r.cfg.Partition,
		Org:          r.cfg.Org,
		Kind:         it.kind,
		SkipInvalid:  r.cfg.SkipInvalid,
		KeepRaw:      r.cfg.KeepRaw,
	}, func(pCtx context.Context, key string) (io.WriteCloser, error) {
		return r.dst.OpenWriter(pCtx, key)
	})
	if err != nil {
		cancelW()
		return 0, 0, err
	}

	for _, o := range res.Outputs {
		rows += o.Rows
		partitions++
	}
	if r.cfg.DeleteSource {
		_ = r.store.Delete(ctx, r.cfg.Bucket, it.name)
	}
	return rows, partitions, nil
}
