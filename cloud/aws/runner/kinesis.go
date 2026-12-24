package runner

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kinesis"
	ktypes "github.com/aws/aws-sdk-go-v2/service/kinesis/types"
	"github.com/bored-engineer/dblog/cloud/checkpoint"
	"github.com/bored-engineer/dblog/cloud/sink"
	"github.com/bored-engineer/dblog/cloud/stream"
)

// KinesisConfig configures an AWS Kinesis Data Streams consumer.
type KinesisConfig struct {
	Name        string
	StreamName  string
	Region      string
	EngineHint  string
	PollDelay   time.Duration
	Accumulator stream.AccumulatorConfig
}

type kinesisRunner struct {
	cfg    KinesisConfig
	client *kinesis.Client
	acc    *stream.Accumulator
	cp     *checkpoint.Store
	logger *slog.Logger
}

// NewKinesisRunner creates a Kinesis Data Streams streaming source.
func NewKinesisRunner(
	ctx context.Context,
	cfg KinesisConfig,
	dst sink.Sink,
	cp *checkpoint.Store,
	logger *slog.Logger,
	onFlush func(stream.FlushEvent),
) (stream.Runner, error) {
	if logger == nil {
		logger = slog.Default()
	}
	if cfg.PollDelay <= 0 {
		cfg.PollDelay = time.Second
	}
	awsCfg, err := awsconfig.LoadDefaultConfig(ctx)
	if err != nil {
		return nil, fmt.Errorf("load aws config for kinesis %q: %w", cfg.Name, err)
	}
	if cfg.Region != "" {
		awsCfg.Region = cfg.Region
	} else {
		cfg.Region = awsCfg.Region
	}
	log := logger.With("source", cfg.Name, "type", "aws-kinesis")
	return &kinesisRunner{
		cfg:    cfg,
		client: kinesis.NewFromConfig(awsCfg),
		acc:    stream.NewAccumulator(cfg.Accumulator, dst, log, onFlush),
		cp:     cp,
		logger: log,
	}, nil
}

func (r *kinesisRunner) Name() string { return r.cfg.Name }
func (r *kinesisRunner) Type() string { return "aws-kinesis" }
func (r *kinesisRunner) Close() error { return nil }

func (r *kinesisRunner) Run(ctx context.Context) error {
	shardsOut, err := r.client.ListShards(ctx, &kinesis.ListShardsInput{
		StreamName: aws.String(r.cfg.StreamName),
	})
	if err != nil {
		return fmt.Errorf("kinesis ListShards (%s): %w", r.cfg.StreamName, err)
	}

	r.logger.Info("starting kinesis streaming consumer",
		"stream", r.cfg.StreamName,
		"region", r.cfg.Region,
		"shards", len(shardsOut.Shards),
	)

	flusherCtx, stopFlusher := context.WithCancel(ctx)
	flusherDone := make(chan struct{})
	go func() {
		defer close(flusherDone)
		r.acc.RunAgeFlusher(flusherCtx)
	}()

	var wg sync.WaitGroup
	for _, shard := range shardsOut.Shards {
		shardID := aws.ToString(shard.ShardId)
		wg.Add(1)
		go func(shardID string) {
			defer wg.Done()
			r.consumeShard(ctx, shardID)
		}(shardID)
	}
	wg.Wait()

	stopFlusher()
	<-flusherDone

	flushCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_ = r.acc.FlushAll(flushCtx)
	if r.cp != nil {
		_ = r.cp.Flush()
	}
	return ctx.Err()
}

func (r *kinesisRunner) consumeShard(ctx context.Context, shardID string) {
	cursorKey := fmt.Sprintf("kinesis:%s/%s/%s", r.cfg.Region, r.cfg.StreamName, shardID)
	iterIn := &kinesis.GetShardIteratorInput{
		StreamName: aws.String(r.cfg.StreamName),
		ShardId:    aws.String(shardID),
	}
	if r.cp != nil {
		if seq := r.cp.GetCursor(cursorKey); seq != "" {
			iterIn.ShardIteratorType = ktypes.ShardIteratorTypeAfterSequenceNumber
			iterIn.StartingSequenceNumber = aws.String(seq)
		} else {
			iterIn.ShardIteratorType = ktypes.ShardIteratorTypeTrimHorizon
		}
	} else {
		iterIn.ShardIteratorType = ktypes.ShardIteratorTypeLatest
	}

	iterOut, err := r.client.GetShardIterator(ctx, iterIn)
	if err != nil {
		r.logger.Error("kinesis GetShardIterator failed", "shard", shardID, "err", err)
		return
	}
	iter := iterOut.ShardIterator

	for iter != nil {
		if ctx.Err() != nil {
			return
		}
		out, err := r.client.GetRecords(ctx, &kinesis.GetRecordsInput{
			ShardIterator: iter,
			Limit:         aws.Int32(1000),
		})
		if err != nil {
			r.logger.Error("kinesis GetRecords failed", "shard", shardID, "err", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
				continue
			}
		}
		iter = out.NextShardIterator

		for _, rec := range out.Records {
			seq := aws.ToString(rec.SequenceNumber)
			raw, err := stream.MaybeGunzip(rec.Data)
			if err != nil {
				r.logger.Warn("skipping invalid gzip kinesis record", "shard", shardID, "seq", seq, "err", err)
				continue
			}
			key, ok := stream.ClassifyCloudWatchRecord(raw, r.cfg.Region, r.cfg.EngineHint)
			if !ok {
				if r.cp != nil && seq != "" {
					r.cp.SetCursor(cursorKey, seq)
				}
				continue
			}
			_ = r.acc.Add(ctx, key, raw, stream.CommitCallbacks{
				OnCommit: func() {
					if r.cp != nil && seq != "" {
						r.cp.SetCursor(cursorKey, seq)
					}
				},
			})
		}

		if len(out.Records) == 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(r.cfg.PollDelay):
			}
		}
	}
}
