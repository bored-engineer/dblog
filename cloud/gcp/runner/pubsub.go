package runner

import (
	"context"
	"fmt"
	"log/slog"

	"cloud.google.com/go/pubsub"
	"github.com/bored-engineer/dblog/cloud/sink"
	"github.com/bored-engineer/dblog/cloud/stream"
)

// PubSubConfig configures a GCP Pub/Sub pull subscription streaming source.
type PubSubConfig struct {
	Name                   string
	ProjectID              string
	SubscriptionID         string
	MaxOutstandingMessages int
	Accumulator            stream.AccumulatorConfig
}

type pubSubRunner struct {
	cfg    PubSubConfig
	client *pubsub.Client
	sub    *pubsub.Subscription
	acc    *stream.Accumulator
	logger *slog.Logger
}

// NewPubSubRunner creates a stream.Runner pulling Cloud Logging entries from a
// GCP Pub/Sub subscription and chunking them into optimal-size Parquet files.
func NewPubSubRunner(
	ctx context.Context,
	cfg PubSubConfig,
	dst sink.Sink,
	logger *slog.Logger,
	onFlush func(stream.FlushEvent),
) (stream.Runner, error) {
	if logger == nil {
		logger = slog.Default()
	}
	client, err := pubsub.NewClient(ctx, cfg.ProjectID)
	if err != nil {
		return nil, fmt.Errorf("create pubsub client (%s): %w", cfg.ProjectID, err)
	}
	sub := client.Subscription(cfg.SubscriptionID)
	if cfg.MaxOutstandingMessages > 0 {
		sub.ReceiveSettings.MaxOutstandingMessages = cfg.MaxOutstandingMessages
	} else {
		sub.ReceiveSettings.MaxOutstandingMessages = 5000
	}
	log := logger.With("source", cfg.Name, "type", "gcp-pubsub")
	return &pubSubRunner{
		cfg:    cfg,
		client: client,
		sub:    sub,
		acc:    stream.NewAccumulator(cfg.Accumulator, dst, log, onFlush),
		logger: log,
	}, nil
}

func (r *pubSubRunner) Name() string { return r.cfg.Name }
func (r *pubSubRunner) Type() string { return "gcp-pubsub" }
func (r *pubSubRunner) Close() error { return r.client.Close() }

func (r *pubSubRunner) Run(ctx context.Context) error {
	r.logger.Info("starting gcp pubsub streaming consumer",
		"project", r.cfg.ProjectID,
		"subscription", r.cfg.SubscriptionID,
	)

	flusherCtx, stopFlusher := context.WithCancel(ctx)
	flusherDone := make(chan struct{})
	go func() {
		defer close(flusherDone)
		r.acc.RunAgeFlusher(flusherCtx)
	}()

	err := r.sub.Receive(ctx, func(msgCtx context.Context, msg *pubsub.Message) {
		key, ok := stream.ClassifyGCPPubSubEntry(msg.Data)
		if !ok {
			msg.Ack()
			return
		}
		_ = r.acc.Add(msgCtx, key, msg.Data, stream.CommitCallbacks{
			OnCommit: msg.Ack,
			OnFail:   func(error) { msg.Nack() },
		})
	})

	stopFlusher()
	<-flusherDone

	flushCtx, cancel := context.WithTimeout(context.Background(), r.cfg.Accumulator.MaxAge)
	defer cancel()
	_ = r.acc.FlushAll(flushCtx)
	return err
}
