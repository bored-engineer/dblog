// Command dblog-daemon runs the long-lived multi-cloud database log ingestor.
// It wires the shared cloud/aws, cloud/gcp, and cloud/azure adapters with
// cloud/stream's chunked Parquet Accumulator and cloud/sink's multi-cloud URI
// sink registry (s3://, gs://, azblob://, file://).
package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/bored-engineer/dblog/cloud/aws/awsclient"
	awsrunner "github.com/bored-engineer/dblog/cloud/aws/runner"
	_ "github.com/bored-engineer/dblog/cloud/aws/s3sink" // registers s3:// sink
	_ "github.com/bored-engineer/dblog/cloud/azure/blob" // registers azblob:// sink
	azrunner "github.com/bored-engineer/dblog/cloud/azure/runner"
	"github.com/bored-engineer/dblog/cloud/checkpoint"
	"github.com/bored-engineer/dblog/cloud/daemon"
	_ "github.com/bored-engineer/dblog/cloud/gcp/gcs" // registers gs:// and gcs:// sinks
	gcprunner "github.com/bored-engineer/dblog/cloud/gcp/runner"
	"github.com/bored-engineer/dblog/cloud/sink"
	"github.com/bored-engineer/dblog/cloud/stream"
	"github.com/bored-engineer/dblog/ingest"
)

func main() {
	configPath := flag.String("config", os.Getenv("DBLOG_CONFIG"), "path to YAML configuration file")
	once := flag.Bool("once", false, "run a single poll cycle across polling sources and exit")
	flag.Parse()

	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	cfg, err := daemon.Load(*configPath)
	if err != nil {
		logger.Error("invalid configuration", "err", err)
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cp, err := checkpoint.Open(cfg.StateFile, cfg.StateTTL.Duration)
	if err != nil {
		logger.Error("failed to open checkpoint store", "err", err)
		os.Exit(1)
	}

	dst, err := sink.Open(ctx, cfg.Sink)
	if err != nil {
		logger.Error("failed to open output sink", "sink", cfg.Sink, "err", err)
		os.Exit(1)
	}
	defer dst.Close()

	d := daemon.New(cfg.ListenAddr, nil, cp, logger)

	for _, sc := range cfg.Sources {
		partTmpl, err := ingest.ParsePartitionTemplate(sc.Partition)
		if err != nil {
			logger.Error("invalid source partition template", "source", sc.Name, "err", err)
			os.Exit(2)
		}

		if sc.IsStreaming() {
			accCfg := stream.AccumulatorConfig{
				OutputPrefix: sc.OutputPrefix,
				Partition:    partTmpl,
				Org:          sc.Org,
				SkipInvalid:  cfg.SkipInvalidEnabled(),
				KeepRaw:      cfg.KeepRaw,
			}
			if sc.Chunk != nil {
				accCfg.MaxBytes = sc.Chunk.MaxBytes
				accCfg.MaxRecords = sc.Chunk.MaxRecords
				accCfg.MaxAge = sc.Chunk.MaxAge.Duration
				accCfg.GlobalMaxBytes = sc.Chunk.GlobalMaxBytes
			}
			onFlush := func(name, typ string) func(stream.FlushEvent) {
				return func(ev stream.FlushEvent) {
					d.RecordStreamFlush(name, typ, ev)
				}
			}(sc.Name, sc.Type)

			var sr stream.Runner
			switch sc.Type {
			case "gcp-pubsub":
				sr, err = gcprunner.NewPubSubRunner(ctx, gcprunner.PubSubConfig{
					Name:                   sc.Name,
					ProjectID:              sc.PubSub.ProjectID,
					SubscriptionID:         sc.PubSub.SubscriptionID,
					MaxOutstandingMessages: sc.PubSub.MaxOutstandingMessages,
					Accumulator:            accCfg,
				}, dst, logger, onFlush)
			case "aws-firehose-http":
				sr = awsrunner.NewFirehoseHTTPRunner(awsrunner.FirehoseHTTPConfig{
					Name:        sc.Name,
					Path:        sc.Firehose.Path,
					AccessKey:   sc.Firehose.AccessKey,
					Region:      sc.Firehose.Region,
					EngineHint:  sc.Firehose.EngineHint,
					Accumulator: accCfg,
				}, dst, logger, onFlush)
			case "aws-kinesis":
				sr, err = awsrunner.NewKinesisRunner(ctx, awsrunner.KinesisConfig{
					Name:        sc.Name,
					StreamName:  sc.Kinesis.StreamName,
					Region:      sc.Kinesis.Region,
					EngineHint:  sc.Kinesis.EngineHint,
					PollDelay:   sc.Kinesis.PollDelay.Duration,
					Accumulator: accCfg,
				}, dst, cp, logger, onFlush)
			case "azure-eventhubs":
				sr, err = azrunner.NewEventHubsRunner(ctx, azrunner.EventHubsConfig{
					Name:                    sc.Name,
					FullyQualifiedNamespace: sc.EventHubs.FullyQualifiedNamespace,
					EventHubName:            sc.EventHubs.EventHubName,
					ConsumerGroup:           sc.EventHubs.ConsumerGroup,
					Accumulator:             accCfg,
				}, dst, cp, logger, onFlush)
			}
			if err != nil {
				logger.Error("failed to initialize streaming source", "source", sc.Name, "type", sc.Type, "err", err)
				os.Exit(1)
			}
			defer sr.Close()
			d.Streams = append(d.Streams, sr)
			continue
		}

		var pr stream.PollRunner
		switch sc.Type {
		case "aws-rds":
			pr, err = awsrunner.NewRDSRunner(ctx, awsrunner.RDSConfig{
				Name:                 sc.Name,
				PollInterval:         sc.PollInterval.Duration,
				Concurrency:          sc.Concurrency,
				OutputPrefix:         sc.OutputPrefix,
				Partition:            partTmpl,
				Org:                  sc.Org,
				SkipInvalid:          cfg.SkipInvalidEnabled(),
				KeepRaw:              cfg.KeepRaw,
				AccountMode:          awsclient.AccountMode(sc.AWS.AccountMode),
				AccountIDs:           sc.AWS.AccountIDs,
				ExcludeAccountIDs:    sc.AWS.ExcludeAccountIDs,
				CrossAccountRoleName: sc.AWS.CrossAccountRoleName,
				CrossAccountExtID:    sc.AWS.CrossAccountExtID,
				PartitionAWS:         sc.AWS.Partition,
				RegionMode:           awsclient.RegionMode(sc.AWS.RegionMode),
				Regions:              sc.AWS.Regions,
				InstanceTagFilter:    sc.AWS.InstanceTagFilter,
				QuietPeriod:          sc.AWS.QuietPeriod.Duration,
				ThrottleDelay:        sc.AWS.ThrottleDelay.Duration,
			}, dst, cp, logger)
		case "gcp-gcs":
			pr, err = gcprunner.NewGCSRunner(ctx, gcprunner.GCSConfig{
				Name:         sc.Name,
				PollInterval: sc.PollInterval.Duration,
				Concurrency:  sc.Concurrency,
				Bucket:       sc.GCP.Bucket,
				Prefix:       sc.GCP.Prefix,
				OutputPrefix: sc.OutputPrefix,
				Partition:    partTmpl,
				Org:          sc.Org,
				SkipInvalid:  cfg.SkipInvalidEnabled(),
				KeepRaw:      cfg.KeepRaw,
				DeleteSource: sc.GCP.DeleteSource,
			}, dst, cp, logger)
		case "azure-blob":
			pr, err = azrunner.NewBlobRunner(ctx, azrunner.BlobConfig{
				Name:         sc.Name,
				PollInterval: sc.PollInterval.Duration,
				Concurrency:  sc.Concurrency,
				AccountURL:   sc.Azure.AccountURL,
				Containers:   sc.Azure.Containers,
				OutputPrefix: sc.OutputPrefix,
				Partition:    partTmpl,
				Org:          sc.Org,
				GracePeriod:  sc.Azure.GracePeriod.Duration,
				Lookback:     sc.Azure.Lookback.Duration,
				SkipInvalid:  cfg.SkipInvalidEnabled(),
				KeepRaw:      cfg.KeepRaw,
				DeleteSource: sc.Azure.DeleteSource,
			}, dst, cp, logger)
		}
		if err != nil {
			logger.Error("failed to initialize polling source", "source", sc.Name, "type", sc.Type, "err", err)
			os.Exit(1)
		}
		defer pr.Close()
		d.Runners = append(d.Runners, pr)
	}

	if *once {
		if err := d.RunOnce(ctx); err != nil {
			logger.Error("one-shot run failed", "err", err)
			os.Exit(1)
		}
		return
	}

	if err := d.Run(ctx); err != nil {
		logger.Error("daemon exited with error", "err", err)
		os.Exit(1)
	}
}
