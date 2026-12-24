// Package runner provides long-lived daemon runners for Azure (Azure Monitor
// Blob polling and Event Hubs real-time streaming), reusing cloud/azure/blob.
package runner

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob"
	"github.com/bored-engineer/dblog/cloud/azure/blob"
	"github.com/bored-engineer/dblog/cloud/checkpoint"
	"github.com/bored-engineer/dblog/cloud/sink"
	"github.com/bored-engineer/dblog/cloud/stream"
	"github.com/bored-engineer/dblog/ingest"
)

// BlobConfig configures polling an Azure Monitor diagnostic Storage Account.
type BlobConfig struct {
	Name         string
	PollInterval time.Duration
	Concurrency  int
	AccountURL   string
	Containers   []string
	OutputPrefix string
	Partition    ingest.PartitionTemplate
	Org          string
	GracePeriod  time.Duration
	Lookback     time.Duration
	SkipInvalid  bool
	KeepRaw      bool
	DeleteSource bool
}

// BlobRunner polls completed Azure Monitor PT1H.json blobs and streams Parquet
// output to any sink.Sink.
type BlobRunner struct {
	cfg    BlobConfig
	store  *blob.AzureStore
	dst    sink.Sink
	cp     *checkpoint.Store
	logger *slog.Logger
}

// NewBlobRunner creates a BlobRunner using DefaultAzureCredential.
func NewBlobRunner(
	_ context.Context,
	cfg BlobConfig,
	dst sink.Sink,
	cp *checkpoint.Store,
	logger *slog.Logger,
) (*BlobRunner, error) {
	if logger == nil {
		logger = slog.Default()
	}
	cred, err := azidentity.NewDefaultAzureCredential(nil)
	if err != nil {
		return nil, fmt.Errorf("azure default credential for %q: %w", cfg.Name, err)
	}
	client, err := azblob.NewClient(cfg.AccountURL, cred, nil)
	if err != nil {
		return nil, fmt.Errorf("create azblob client for %q: %w", cfg.Name, err)
	}
	return &BlobRunner{
		cfg:    cfg,
		store:  blob.NewAzureStore(client, client),
		dst:    dst,
		cp:     cp,
		logger: logger.With("source", cfg.Name, "type", "azure-blob"),
	}, nil
}

func (r *BlobRunner) Name() string                { return r.cfg.Name }
func (r *BlobRunner) Type() string                { return "azure-blob" }
func (r *BlobRunner) PollInterval() time.Duration { return r.cfg.PollInterval }
func (r *BlobRunner) Close() error                { return nil }

type azureWork struct {
	blob   ingest.AzureMonitorBlob
	outKey string
}

func (r *BlobRunner) PollOnce(ctx context.Context) (stream.PollStats, error) {
	containers, err := r.targetContainers(ctx)
	if err != nil {
		return stream.PollStats{}, err
	}

	now := time.Now().UTC()
	var (
		queue []azureWork
		st    stream.PollStats
	)
	for _, c := range containers {
		items, err := r.store.ListBlobs(ctx, c)
		if err != nil {
			return st, err
		}
		for _, item := range items {
			if item.Size == 0 {
				st.FilesSkipped++
				continue
			}
			b := ingest.ClassifyAzureMonitorBlob(c, item.Name)
			if !b.Supported || !b.IsComplete(now, r.cfg.GracePeriod) {
				continue
			}
			if r.cfg.Lookback > 0 && !b.HourEnd.IsZero() && now.Sub(b.HourEnd) > r.cfg.Lookback {
				continue
			}
			outKey := ingest.AzureMonitorOutputKeyWithTemplate(r.cfg.Partition, r.cfg.OutputPrefix, r.cfg.Org, b)
			cpKey := fmt.Sprintf("azure:%s/%s/%s", r.cfg.AccountURL, c, item.Name)
			if r.cp != nil && r.cp.IsProcessed(cpKey) {
				st.FilesSkipped++
				continue
			}
			if exists, err := r.dst.Exists(ctx, outKey); err == nil && exists {
				if r.cp != nil {
					r.cp.MarkProcessed(cpKey)
				}
				st.FilesSkipped++
				continue
			}
			queue = append(queue, azureWork{blob: b, outKey: outKey})
		}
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
	for _, w := range queue {
		select {
		case <-ctx.Done():
			break
		case sem <- struct{}{}:
		}
		wg.Add(1)
		go func(w azureWork) {
			defer wg.Done()
			defer func() { <-sem }()
			res, err := r.processOne(ctx, w)
			mu.Lock()
			if err != nil {
				r.logger.Error("ingest azure blob failed", "container", w.blob.Container, "blob", w.blob.BlobPath, "err", err)
				st.FilesFailed++
			} else {
				if r.cp != nil {
					r.cp.MarkProcessed(fmt.Sprintf("azure:%s/%s/%s", r.cfg.AccountURL, w.blob.Container, w.blob.BlobPath))
				}
				if res.Empty {
					st.FilesSkipped++
				} else {
					st.FilesIngested++
					st.RowsIngested += res.Rows
				}
			}
			mu.Unlock()
		}(w)
	}
	wg.Wait()
	return st, ctx.Err()
}

func (r *BlobRunner) processOne(ctx context.Context, w azureWork) (ingest.ConvertResult, error) {
	rc, err := r.store.Open(ctx, w.blob.Container, w.blob.BlobPath)
	if err != nil {
		return ingest.ConvertResult{}, err
	}
	defer rc.Close()

	var (
		wc       io.WriteCloser
		writeCtx context.Context
		cancelW  context.CancelFunc
	)
	res, convErr := ingest.ConvertAzureMonitor(ctx, rc, ingest.AzureMonitorOptions{
		Blob:        w.blob,
		SkipInvalid: r.cfg.SkipInvalid,
		KeepRaw:     r.cfg.KeepRaw,
	}, func() (io.Writer, error) {
		writeCtx, cancelW = context.WithCancel(ctx)
		var err error
		wc, err = r.dst.OpenWriter(writeCtx, w.outKey)
		return wc, err
	})

	if wc != nil {
		if convErr != nil {
			cancelW()
			_ = wc.Close()
			return res, convErr
		}
		closeErr := wc.Close()
		cancelW()
		if closeErr != nil {
			return res, closeErr
		}
	} else if convErr != nil {
		return res, convErr
	}

	if r.cfg.DeleteSource {
		_ = r.store.Delete(ctx, w.blob.Container, w.blob.BlobPath)
	}
	return res, nil
}

func (r *BlobRunner) targetContainers(ctx context.Context) ([]string, error) {
	if len(r.cfg.Containers) > 0 {
		return r.cfg.Containers, nil
	}
	existing, err := r.store.ListContainers(ctx)
	if err != nil {
		return nil, err
	}
	supported := make(map[string]bool, len(ingest.AzureMonitorContainers))
	for _, c := range ingest.AzureMonitorContainers {
		supported[c] = true
	}
	var out []string
	for _, c := range existing {
		if supported[c] {
			out = append(out, c)
		}
	}
	return out, nil
}
