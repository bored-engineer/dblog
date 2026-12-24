package runner

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/messaging/azeventhubs"
	"github.com/bored-engineer/dblog/cloud/checkpoint"
	"github.com/bored-engineer/dblog/cloud/sink"
	"github.com/bored-engineer/dblog/cloud/stream"
)

// EventHubsConfig configures an Azure Event Hubs consumer.
type EventHubsConfig struct {
	Name                    string
	FullyQualifiedNamespace string
	EventHubName            string
	ConsumerGroup           string
	Accumulator             stream.AccumulatorConfig
}

type eventHubsRunner struct {
	cfg    EventHubsConfig
	client *azeventhubs.ConsumerClient
	acc    *stream.Accumulator
	cp     *checkpoint.Store
	logger *slog.Logger
}

// NewEventHubsRunner creates an Azure Event Hubs streaming source.
func NewEventHubsRunner(
	_ context.Context,
	cfg EventHubsConfig,
	dst sink.Sink,
	cp *checkpoint.Store,
	logger *slog.Logger,
	onFlush func(stream.FlushEvent),
) (stream.Runner, error) {
	if logger == nil {
		logger = slog.Default()
	}
	if cfg.ConsumerGroup == "" {
		cfg.ConsumerGroup = azeventhubs.DefaultConsumerGroup
	}
	cred, err := azidentity.NewDefaultAzureCredential(nil)
	if err != nil {
		return nil, fmt.Errorf("azure default credential for eventhubs %q: %w", cfg.Name, err)
	}
	client, err := azeventhubs.NewConsumerClient(cfg.FullyQualifiedNamespace, cfg.EventHubName, cfg.ConsumerGroup, cred, nil)
	if err != nil {
		return nil, fmt.Errorf("create eventhubs consumer client %q: %w", cfg.Name, err)
	}
	log := logger.With("source", cfg.Name, "type", "azure-eventhubs")
	return &eventHubsRunner{
		cfg:    cfg,
		client: client,
		acc:    stream.NewAccumulator(cfg.Accumulator, dst, log, onFlush),
		cp:     cp,
		logger: log,
	}, nil
}

func (r *eventHubsRunner) Name() string { return r.cfg.Name }
func (r *eventHubsRunner) Type() string { return "azure-eventhubs" }
func (r *eventHubsRunner) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return r.client.Close(ctx)
}

func (r *eventHubsRunner) Run(ctx context.Context) error {
	props, err := r.client.GetEventHubProperties(ctx, nil)
	if err != nil {
		return fmt.Errorf("eventhubs GetEventHubProperties (%s): %w", r.cfg.EventHubName, err)
	}

	r.logger.Info("starting azure event hubs streaming consumer",
		"namespace", r.cfg.FullyQualifiedNamespace,
		"event_hub", r.cfg.EventHubName,
		"partitions", len(props.PartitionIDs),
	)

	flusherCtx, stopFlusher := context.WithCancel(ctx)
	flusherDone := make(chan struct{})
	go func() {
		defer close(flusherDone)
		r.acc.RunAgeFlusher(flusherCtx)
	}()

	var wg sync.WaitGroup
	for _, pid := range props.PartitionIDs {
		wg.Add(1)
		go func(pid string) {
			defer wg.Done()
			r.consumePartition(ctx, pid)
		}(pid)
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

func (r *eventHubsRunner) consumePartition(ctx context.Context, partitionID string) {
	cursorKey := fmt.Sprintf("eventhubs:%s/%s/%s", r.cfg.FullyQualifiedNamespace, r.cfg.EventHubName, partitionID)
	earliest := true
	startPos := azeventhubs.StartPosition{Earliest: &earliest}
	if r.cp != nil {
		if seqStr := r.cp.GetCursor(cursorKey); seqStr != "" {
			if seq, err := strconv.ParseInt(seqStr, 10, 64); err == nil {
				startPos = azeventhubs.StartPosition{
					SequenceNumber: &seq,
					Inclusive:      false,
				}
			}
		}
	}

	partClient, err := r.client.NewPartitionClient(partitionID, &azeventhubs.PartitionClientOptions{
		StartPosition: startPos,
	})
	if err != nil {
		r.logger.Error("eventhubs NewPartitionClient failed", "partition", partitionID, "err", err)
		return
	}
	defer func() {
		cCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = partClient.Close(cCtx)
	}()

	for {
		if ctx.Err() != nil {
			return
		}
		recvCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		events, err := partClient.ReceiveEvents(recvCtx, 200, nil)
		cancel()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		for _, ev := range events {
			seq := strconv.FormatInt(ev.SequenceNumber, 10)
			r.handleEventBody(ctx, ev.Body, cursorKey, seq)
		}
	}
}

func (r *eventHubsRunner) handleEventBody(ctx context.Context, body []byte, cursorKey, seq string) {
	var envelope struct {
		Records []json.RawMessage `json:"records"`
	}
	if err := json.Unmarshal(body, &envelope); err == nil && len(envelope.Records) > 0 {
		for i, rec := range envelope.Records {
			key, ok := stream.ClassifyAzureEventHubRecord(rec)
			if !ok {
				continue
			}
			var cb stream.CommitCallbacks
			if i == len(envelope.Records)-1 && r.cp != nil {
				cb.OnCommit = func() { r.cp.SetCursor(cursorKey, seq) }
			}
			_ = r.acc.Add(ctx, key, rec, cb)
		}
		return
	}
	if key, ok := stream.ClassifyAzureEventHubRecord(body); ok {
		_ = r.acc.Add(ctx, key, body, stream.CommitCallbacks{
			OnCommit: func() {
				if r.cp != nil {
					r.cp.SetCursor(cursorKey, seq)
				}
			},
		})
	} else if r.cp != nil {
		r.cp.SetCursor(cursorKey, seq)
	}
}
