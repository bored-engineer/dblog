// Package sweeper implements the scheduled Azure Container Apps Job sweep loop
// that converts completed Azure Monitor PT1H.json blobs to Zstd Parquet.
package sweeper

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bored-engineer/dblog/ingest"
	"github.com/bored-engineer/dblog/cloud/azure/blob"
)

// Config configures one sweep pass over Azure Monitor diagnostic containers.
type Config struct {
	// OutputContainer is the destination container for Parquet blobs.
	OutputContainer string
	// OutputPrefix is an optional key prefix prepended before the rendered partition key.
	OutputPrefix string
	// Partition controls destination partitioning (preset or custom template).
	Partition ingest.PartitionTemplate
	// Org is an optional organization/tenant label used when Partition contains {org}.
	Org string
	// Containers optionally restricts which source containers are scanned.
	// When empty, all supported ingest.AzureMonitorContainers present in the
	// source account are scanned.
	Containers []string
	// GracePeriod is how long after a PT1H.json hour closes before it is
	// considered final and eligible for ingestion (default 10m).
	GracePeriod time.Duration
	// Lookback optionally skips blobs whose HourEnd is older than now-Lookback.
	// Zero disables the lookback cutoff (full backfill).
	Lookback time.Duration
	// Concurrency controls how many blobs are converted in parallel (default 4).
	Concurrency int
	// SkipInvalid skips malformed log entries instead of failing the blob.
	SkipInvalid bool
	// KeepRaw retains the raw log text column where supported.
	KeepRaw bool
	// DeleteSource deletes the source PT1H.json blob after durable Parquet write.
	DeleteSource bool
}

// Result summarizes a completed sweep pass.
type Result struct {
	Scanned      int64
	Ingested     int64
	SkippedEmpty int64
	AlreadyDone  int64
	Incomplete   int64
	Failed       int64
}

// Sweeper scans completed Azure Monitor diagnostic blobs and converts them to Parquet.
type Sweeper struct {
	Config Config
	Store  blob.Store
	Now    func() time.Time
	Logger *slog.Logger
}

// Run executes one full sweep pass and returns a non-nil error if any blob
// failed to convert or upload.
func (s *Sweeper) Run(ctx context.Context) (Result, error) {
	logger := s.logger()
	grace := s.Config.GracePeriod
	if grace <= 0 {
		grace = 10 * time.Minute
	}
	concurrency := s.Config.Concurrency
	if concurrency <= 0 {
		concurrency = 4
	}
	now := time.Now().UTC()
	if s.Now != nil {
		now = s.Now().UTC()
	}

	containers, err := s.targetContainers(ctx)
	if err != nil {
		return Result{}, err
	}

	type workItem struct {
		blob   ingest.AzureMonitorBlob
		outKey string
	}

	var (
		res   Result
		queue []workItem
	)

	for _, c := range containers {
		items, err := s.Store.ListBlobs(ctx, c)
		if err != nil {
			return res, err
		}
		for _, it := range items {
			res.Scanned++
			if it.Size == 0 {
				res.SkippedEmpty++
				continue
			}
			b := ingest.ClassifyAzureMonitorBlob(c, it.Name)
			if !b.Supported {
				continue
			}
			if !b.IsComplete(now, grace) {
				res.Incomplete++
				continue
			}
			if s.Config.Lookback > 0 && !b.HourEnd.IsZero() && now.Sub(b.HourEnd) > s.Config.Lookback {
				continue
			}
			outKey := ingest.AzureMonitorOutputKeyWithTemplate(s.Config.Partition, s.Config.OutputPrefix, s.Config.Org, b)
			exists, err := s.Store.Exists(ctx, s.Config.OutputContainer, outKey)
			if err != nil {
				return res, err
			}
			if exists {
				res.AlreadyDone++
				continue
			}
			queue = append(queue, workItem{blob: b, outKey: outKey})
		}
	}

	if len(queue) == 0 {
		logger.Info("azure monitor sweep complete (nothing to ingest)",
			"containers", len(containers),
			"scanned", res.Scanned,
			"already_done", res.AlreadyDone,
			"incomplete", res.Incomplete,
		)
		return res, nil
	}

	jobs := make(chan workItem)
	var (
		wg           sync.WaitGroup
		ingested     atomic.Int64
		skippedEmpty atomic.Int64
		failed       atomic.Int64
		errMu        sync.Mutex
		firstErr     error
	)

	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for w := range jobs {
				empty, err := s.processOne(ctx, w.blob, w.outKey)
				if err != nil {
					failed.Add(1)
					logger.Error("blob ingest failed",
						"container", w.blob.Container,
						"blob", w.blob.BlobPath,
						"err", err,
					)
					errMu.Lock()
					if firstErr == nil {
						firstErr = err
					}
					errMu.Unlock()
					continue
				}
				if empty {
					skippedEmpty.Add(1)
				} else {
					ingested.Add(1)
				}
			}
		}()
	}

	for _, w := range queue {
		select {
		case <-ctx.Done():
			break
		case jobs <- w:
		}
	}
	close(jobs)
	wg.Wait()

	res.Ingested += ingested.Load()
	res.SkippedEmpty += skippedEmpty.Load()
	res.Failed += failed.Load()

	logger.Info("azure monitor sweep complete",
		"containers", len(containers),
		"scanned", res.Scanned,
		"ingested", res.Ingested,
		"already_done", res.AlreadyDone,
		"incomplete", res.Incomplete,
		"skipped_empty", res.SkippedEmpty,
		"failed", res.Failed,
	)

	if firstErr != nil {
		return res, firstErr
	}
	return res, ctx.Err()
}

func (s *Sweeper) processOne(ctx context.Context, b ingest.AzureMonitorBlob, outKey string) (bool, error) {
	rc, err := s.Store.Open(ctx, b.Container, b.BlobPath)
	if err != nil {
		if errors.Is(err, ingest.ErrLogNotFound) {
			return true, nil
		}
		return false, err
	}
	defer rc.Close()

	// Lazily open the streaming Azure Blob upload only on the first valid row.
	var (
		pw       *io.PipeWriter
		sinkDone chan error
		cancel   context.CancelFunc
	)
	openWriter := func() (io.Writer, error) {
		var uploadCtx context.Context
		uploadCtx, cancel = context.WithCancel(ctx)
		var pr *io.PipeReader
		pr, pw = io.Pipe()
		sinkDone = make(chan error, 1)
		go func() {
			err := s.Store.Write(uploadCtx, s.Config.OutputContainer, outKey, func(w io.Writer) error {
				_, cpErr := io.Copy(w, pr)
				return cpErr
			})
			_ = pr.CloseWithError(err)
			sinkDone <- err
		}()
		return pw, nil
	}

	res, convErr := ingest.ConvertAzureMonitor(ctx, rc, ingest.AzureMonitorOptions{
		Blob:        b,
		SkipInvalid: s.Config.SkipInvalid,
		KeepRaw:     s.Config.KeepRaw,
	}, openWriter)

	if pw != nil {
		if convErr != nil {
			cancel()
			_ = pw.CloseWithError(convErr)
			<-sinkDone
			return false, fmt.Errorf("convert %s/%s: %w", b.Container, b.BlobPath, convErr)
		}
		if err := pw.Close(); err != nil {
			cancel()
			<-sinkDone
			return false, fmt.Errorf("close parquet pipe: %w", err)
		}
		sinkErr := <-sinkDone
		cancel()
		if sinkErr != nil {
			return false, fmt.Errorf("upload %s: %w", outKey, sinkErr)
		}
	} else if convErr != nil {
		return false, fmt.Errorf("convert %s/%s: %w", b.Container, b.BlobPath, convErr)
	}

	if s.Config.DeleteSource {
		if err := s.Store.Delete(ctx, b.Container, b.BlobPath); err != nil {
			return res.Empty, err
		}
	}

	s.logger().Info("ingested azure monitor blob",
		"container", b.Container,
		"blob", b.BlobPath,
		"output_key", outKey,
		"rows", res.Rows,
		"skipped", res.Skipped,
		"empty", res.Empty,
	)
	return res.Empty, nil
}

func (s *Sweeper) targetContainers(ctx context.Context) ([]string, error) {
	if len(s.Config.Containers) > 0 {
		return s.Config.Containers, nil
	}
	existing, err := s.Store.ListContainers(ctx)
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

func (s *Sweeper) logger() *slog.Logger {
	if s.Logger != nil {
		return s.Logger
	}
	return slog.Default()
}
