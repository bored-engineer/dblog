// Package stream provides a memory-bounded, size- and time-windowed Parquet
// chunk accumulator for real-time cloud log streams (GCP Pub/Sub, AWS Kinesis /
// Firehose, Azure Event Hubs).
//
// Messages are buffered per (account, region, instance, stream) partition and
// converted to Zstd-compressed Parquet on flush. Commit callbacks (such as
// Pub/Sub msg.Ack or Kinesis/Event Hubs checkpoint advances) are invoked
// strictly after the Parquet file is durably written to the Sink.
package stream

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/bored-engineer/dblog/cloud/sink"
	"github.com/bored-engineer/dblog/ingest"
)

// CloudFormat identifies which dblog cloud scanner decodes the buffered bytes.
type CloudFormat string

const (
	CloudWatch   CloudFormat = "cloudwatch"
	CloudLogging CloudFormat = "cloud-logging"
	AzureMonitor CloudFormat = "azure-monitor"
)

// ChunkKey uniquely identifies a buffered streaming Parquet partition.
type ChunkKey struct {
	Cloud        CloudFormat
	Account      string // AWS account, GCP project, or Azure subscription
	Region       string // AWS region, GCP region, or Azure resource group
	Instance     string
	Stream       string // e.g. "postgresql", "mysql-slow", "pgaudit", "errors"
	EngineFamily ingest.EngineFamily
	Format       string // "text", "error", "general", "slow", "audit", "agent"
}

// CommitCallbacks are invoked when the chunk containing a record finishes
// flushing to the Sink.
type CommitCallbacks struct {
	OnCommit func()
	OnFail   func(error)
}

// AccumulatorConfig controls chunk sizing, flush windows, and memory caps.
type AccumulatorConfig struct {
	OutputPrefix   string
	Partition      ingest.PartitionTemplate // Controls both output key layout AND chunk aggregation scope
	Org            string                   // Optional org/tenant label for {org}
	MaxBytes       int64                    // Per-partition raw bytes threshold (default 64 MiB)
	MaxRecords     int                      // Per-partition message count threshold (default 100k)
	MaxAge         time.Duration            // Max time before flushing an open partition (default 5m)
	GlobalMaxBytes int64                    // Global buffered bytes cap across all partitions (default 512 MiB)
	SkipInvalid    bool
	KeepRaw        bool
}

// FlushEvent reports the outcome of a single Parquet chunk flush for metrics.
type FlushEvent struct {
	Key    ChunkKey
	OutKey string
	Rows   int64
	Empty  bool
	Err    error
}

// bucketKey groups buffered records that share the same Parquet schema and
// rendered destination directory prefix. For example, with Partition="org-hour"
// ("org={org}/dt={date}/hr={hour}/{stream}/{file}"), records from multiple
// accounts/instances aggregate into a single optimal-size Parquet chunk.
type bucketKey struct {
	Cloud        CloudFormat
	EngineFamily ingest.EngineFamily
	Format       string
	Dir          string
}

type partitionBuf struct {
	bucket    bucketKey
	key       ChunkKey // Representative key from the first record in this chunk
	buf       bytes.Buffer
	records   int
	openedAt  time.Time
	callbacks []CommitCallbacks
}

// Accumulator buffers incoming cloud log payloads per rendered partition and
// flushes optimal-size Parquet files to Sink.
type Accumulator struct {
	cfg     AccumulatorConfig
	dst     sink.Sink
	logger  *slog.Logger
	now     func() time.Time
	onFlush func(FlushEvent)

	mu         sync.Mutex
	parts      map[bucketKey]*partitionBuf
	totalBytes int64
}

// NewAccumulator creates an Accumulator with sensible defaults.
func NewAccumulator(cfg AccumulatorConfig, dst sink.Sink, logger *slog.Logger, onFlush func(FlushEvent)) *Accumulator {
	if cfg.MaxBytes <= 0 {
		cfg.MaxBytes = 64 << 20
	}
	if cfg.MaxRecords <= 0 {
		cfg.MaxRecords = 100_000
	}
	if cfg.MaxAge <= 0 {
		cfg.MaxAge = 5 * time.Minute
	}
	if cfg.GlobalMaxBytes <= 0 {
		cfg.GlobalMaxBytes = 512 << 20
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Accumulator{
		cfg:     cfg,
		dst:     dst,
		logger:  logger,
		now:     time.Now,
		onFlush: onFlush,
		parts:   make(map[bucketKey]*partitionBuf),
	}
}

// Add appends one raw log payload to the partition buffer for key and triggers
// a flush if per-partition or global limits are reached.
func (a *Accumulator) Add(ctx context.Context, key ChunkKey, payload []byte, cb CommitCallbacks) error {
	if len(payload) == 0 {
		if cb.OnCommit != nil {
			cb.OnCommit()
		}
		return nil
	}

	now := a.now().UTC()
	dir := a.cfg.Partition.RenderDir(a.keyContext(key, now, ""))
	bk := bucketKey{
		Cloud:        key.Cloud,
		EngineFamily: key.EngineFamily,
		Format:       key.Format,
		Dir:          dir,
	}

	var toFlush []*partitionBuf

	a.mu.Lock()
	p, ok := a.parts[bk]
	if !ok {
		p = &partitionBuf{
			bucket:   bk,
			key:      key,
			openedAt: now,
		}
		a.parts[bk] = p
	}
	before := int64(p.buf.Len())
	p.buf.Write(payload)
	if payload[len(payload)-1] != '\n' {
		p.buf.WriteByte('\n')
	}
	added := int64(p.buf.Len()) - before
	p.records++
	if cb.OnCommit != nil || cb.OnFail != nil {
		p.callbacks = append(p.callbacks, cb)
	}
	a.totalBytes += added

	if int64(p.buf.Len()) >= a.cfg.MaxBytes || p.records >= a.cfg.MaxRecords {
		toFlush = append(toFlush, a.detachLocked(bk))
	}

	// Evict the largest open partition if we exceed the global memory budget.
	for a.totalBytes >= a.cfg.GlobalMaxBytes && len(a.parts) > 0 {
		largest := a.largestKeyLocked()
		toFlush = append(toFlush, a.detachLocked(largest))
	}
	a.mu.Unlock()

	var firstErr error
	for _, pb := range toFlush {
		if err := a.flushBuffer(ctx, pb); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// RunAgeFlusher periodically flushes partitions older than MaxAge until ctx
// is cancelled.
func (a *Accumulator) RunAgeFlusher(ctx context.Context) {
	interval := a.cfg.MaxAge / 4
	if interval > 15*time.Second {
		interval = 15 * time.Second
	}
	if interval < 100*time.Millisecond {
		interval = 100 * time.Millisecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_ = a.FlushExpired(ctx)
		}
	}
}

// FlushExpired flushes all partitions whose age >= MaxAge.
func (a *Accumulator) FlushExpired(ctx context.Context) error {
	now := a.now().UTC()
	var expired []*partitionBuf

	a.mu.Lock()
	for k, p := range a.parts {
		if now.Sub(p.openedAt) >= a.cfg.MaxAge {
			expired = append(expired, a.detachLocked(k))
		}
	}
	a.mu.Unlock()

	var firstErr error
	for _, pb := range expired {
		if err := a.flushBuffer(ctx, pb); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// FlushAll flushes every open partition (used on graceful shutdown and by
// synchronous HTTP endpoints such as Firehose).
func (a *Accumulator) FlushAll(ctx context.Context) error {
	var all []*partitionBuf

	a.mu.Lock()
	for k := range a.parts {
		all = append(all, a.detachLocked(k))
	}
	a.mu.Unlock()

	var firstErr error
	for _, pb := range all {
		if err := a.flushBuffer(ctx, pb); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (a *Accumulator) detachLocked(key bucketKey) *partitionBuf {
	p := a.parts[key]
	delete(a.parts, key)
	a.totalBytes -= int64(p.buf.Len())
	if a.totalBytes < 0 {
		a.totalBytes = 0
	}
	return p
}

func (a *Accumulator) largestKeyLocked() bucketKey {
	var (
		bestKey  bucketKey
		bestSize = -1
	)
	for k, p := range a.parts {
		if p.buf.Len() > bestSize {
			bestSize = p.buf.Len()
			bestKey = k
		}
	}
	return bestKey
}

func (a *Accumulator) flushBuffer(ctx context.Context, pb *partitionBuf) error {
	outKey := a.renderChunkKey(pb.key, pb.openedAt, a.now().UTC())
	rows, empty, err := a.convertAndWrite(ctx, pb, outKey)

	if err != nil {
		for _, cb := range pb.callbacks {
			if cb.OnFail != nil {
				cb.OnFail(err)
			}
		}
		if a.onFlush != nil {
			a.onFlush(FlushEvent{Key: pb.key, OutKey: outKey, Err: err})
		}
		a.logger.Error("stream chunk flush failed",
			"cloud", pb.key.Cloud,
			"account", pb.key.Account,
			"region", pb.key.Region,
			"instance", pb.key.Instance,
			"stream", pb.key.Stream,
			"records", pb.records,
			"err", err,
		)
		return err
	}

	// Commit strictly after durable Parquet write succeeded.
	for _, cb := range pb.callbacks {
		if cb.OnCommit != nil {
			cb.OnCommit()
		}
	}
	if a.onFlush != nil {
		a.onFlush(FlushEvent{Key: pb.key, OutKey: outKey, Rows: rows, Empty: empty})
	}
	if !empty {
		a.logger.Info("flushed streaming parquet chunk",
			"cloud", pb.key.Cloud,
			"account", pb.key.Account,
			"region", pb.key.Region,
			"instance", pb.key.Instance,
			"stream", pb.key.Stream,
			"output_key", outKey,
			"rows", rows,
			"raw_bytes", pb.buf.Len(),
		)
	}
	return nil
}

func (a *Accumulator) convertAndWrite(ctx context.Context, pb *partitionBuf, outKey string) (int64, bool, error) {
	rd := bytes.NewReader(pb.buf.Bytes())

	var (
		wc       io.WriteCloser
		writeCtx context.Context
		cancelW  context.CancelFunc
	)
	openWriter := func() (io.Writer, error) {
		writeCtx, cancelW = context.WithCancel(ctx)
		var err error
		wc, err = a.dst.OpenWriter(writeCtx, outKey)
		return wc, err
	}

	var (
		rows    int64
		empty   bool
		convErr error
	)

	switch pb.key.Cloud {
	case CloudWatch:
		var res ingest.ConvertResult
		res, convErr = ingest.ConvertCloudWatch(ctx, rd, ingest.CloudWatchOptions{
			EngineFamily: pb.key.EngineFamily,
			Format:       pb.key.Format,
			LogFile:      outKey,
			SkipInvalid:  a.cfg.SkipInvalid,
			KeepRaw:      a.cfg.KeepRaw,
		}, openWriter)
		rows, empty = res.Rows, res.Empty

	case AzureMonitor:
		var res ingest.ConvertResult
		res, convErr = ingest.ConvertAzureMonitor(ctx, rd, ingest.AzureMonitorOptions{
			Blob: ingest.AzureMonitorBlob{
				Supported:     true,
				EngineFamily:  pb.key.EngineFamily,
				Format:        pb.key.Format,
				Container:     pb.key.Stream,
				BlobPath:      outKey,
				Subscription:  pb.key.Account,
				ResourceGroup: pb.key.Region,
				Instance:      pb.key.Instance,
			},
			SkipInvalid: a.cfg.SkipInvalid,
			KeepRaw:     a.cfg.KeepRaw,
		}, openWriter)
		rows, empty = res.Rows, res.Empty

	case CloudLogging:
		// Accumulator has already grouped all records in pb into a single
		// destination partition (outKey). Pass a "{file}" template so
		// ConvertCloudLogging writes all rows into a single Parquet file.
		singleFileTmpl, _ := ingest.ParsePartitionTemplate("{file}")
		writeCtx, cancelW = context.WithCancel(ctx)
		kind := ingest.CloudLoggingKind{
			Supported:    true,
			EngineFamily: pb.key.EngineFamily,
			Format:       pb.key.Format,
		}
		if pb.key.Format == "audit" && pb.key.EngineFamily == ingest.EngineMariaDB {
			kind = ingest.CloudLoggingKind{Supported: true, Format: "data_access"}
		}
		var clRes ingest.CloudLoggingResult
		clRes, convErr = ingest.ConvertCloudLogging(writeCtx, rd, ingest.CloudLoggingOptions{
			ObjectPath:  outKey,
			Partition:   singleFileTmpl,
			Kind:        kind,
			SkipInvalid: a.cfg.SkipInvalid,
			KeepRaw:     a.cfg.KeepRaw,
		}, func(pCtx context.Context, _ string) (io.WriteCloser, error) {
			return a.dst.OpenWriter(pCtx, outKey)
		})
		cancelW()
		if convErr != nil {
			return 0, false, convErr
		}
		for _, o := range clRes.Outputs {
			rows += o.Rows
		}
		return rows, rows == 0, nil

	default:
		return 0, false, fmt.Errorf("unsupported cloud format %q", pb.key.Cloud)
	}

	if wc != nil {
		if convErr != nil {
			cancelW()
			_ = wc.Close()
			return 0, false, convErr
		}
		closeErr := wc.Close()
		cancelW()
		if closeErr != nil {
			return 0, false, closeErr
		}
	} else if convErr != nil {
		return 0, false, convErr
	}
	return rows, empty, nil
}

func (a *Accumulator) keyContext(k ChunkKey, ts time.Time, file string) ingest.KeyContext {
	cloud := "unknown"
	switch k.Cloud {
	case CloudWatch:
		cloud = "aws"
	case CloudLogging:
		cloud = "gcp"
	case AzureMonitor:
		cloud = "azure"
	}
	return ingest.KeyContext{
		Prefix:   a.cfg.OutputPrefix,
		Cloud:    cloud,
		Org:      a.cfg.Org,
		Account:  k.Account,
		Region:   k.Region,
		Instance: k.Instance,
		Engine:   k.EngineFamily,
		Stream:   k.Stream,
		Time:     ts,
		File:     file,
	}
}

func (a *Accumulator) renderChunkKey(k ChunkKey, openedAt, flushedAt time.Time) string {
	var rnd [4]byte
	_, _ = rand.Read(rnd[:])
	shortID := hex.EncodeToString(rnd[:])

	t := openedAt.UTC()
	filename := fmt.Sprintf("%s-%s-%s.parquet",
		t.Format("20060102T150405Z"),
		flushedAt.UTC().Format("150405Z"),
		shortID,
	)

	// When using the default instance template, include stream/YYYY/MM/DD in {file}
	// so streaming chunks stay organized by date.
	file := filename
	if a.cfg.Partition.String() == ingest.DefaultPartitionTemplate {
		file = path.Join(cleanSeg(k.Stream), t.Format("2006"), t.Format("01"), t.Format("02"), filename)
	}
	return a.cfg.Partition.RenderKey(a.keyContext(k, t, file))
}

func cleanSeg(s string) string {
	s = strings.TrimPrefix(path.Clean("/"+strings.TrimSpace(s)), "/")
	s = strings.ReplaceAll(s, "/", "_")
	if s == "" || s == "." || s == ".." {
		return "unknown"
	}
	return s
}
