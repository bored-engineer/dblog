package lambda

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	"github.com/aws/aws-lambda-go/events"
	"github.com/bored-engineer/dblog/ingest"
	"github.com/bored-engineer/dblog/cloud/aws/awsclient"
	"github.com/bored-engineer/dblog/cloud/aws/rds"
)

// RDSClientFactory creates an RDS client for a given (account, region).
type RDSClientFactory func(ctx context.Context, account, region string) (RDSPoller, error)

// RDSPoller combines instance discovery and log file listing for PollHandler.
type RDSPoller interface {
	ingest.InstanceDiscoverer
	ListLogFiles(ctx context.Context, inst ingest.Instance) ([]ingest.LogFile, error)
}

// DefaultRDSClientFactory constructs a real rds.Client using awsclient.ConfigProvider.
func DefaultRDSClientFactory(cp awsclient.ConfigProvider, filter rds.TagFilter) RDSClientFactory {
	return func(ctx context.Context, account, region string) (RDSPoller, error) {
		cfg, err := cp.ForAccountRegion(ctx, account, region)
		if err != nil {
			return nil, err
		}
		return rds.NewClient(account, region, cfg, filter), nil
	}
}

// PollHandler processes SQS PollTask messages, polls RDS instances for rotated
// logs, and records newly rotated files as PENDING in DynamoDB.
type PollHandler struct {
	NewRDS   RDSClientFactory
	State    ingest.StateStore
	Rotation ingest.RotationConfig
	Now      func() time.Time
	Logger   *slog.Logger
}

// HandleSQS processes an SQS batch and reports partial failures so SQS retries
// only the failed (account, region) messages.
func (h *PollHandler) HandleSQS(ctx context.Context, ev events.SQSEvent) (events.SQSEventResponse, error) {
	var resp events.SQSEventResponse
	logger := h.logger()

	for _, msg := range ev.Records {
		var task PollTask
		if err := json.Unmarshal([]byte(msg.Body), &task); err != nil {
			logger.Error("invalid poll task json", "message_id", msg.MessageId, "err", err)
			// Malformed messages won't succeed on retry; skip reporting failure
			// so they don't block the queue.
			continue
		}
		if err := h.PollAccountRegion(ctx, task.Account, task.Region); err != nil {
			logger.Error("poll failed",
				"account", task.Account,
				"region", task.Region,
				"message_id", msg.MessageId,
				"err", err,
			)
			resp.BatchItemFailures = append(resp.BatchItemFailures, events.SQSBatchItemFailure{
				ItemIdentifier: msg.MessageId,
			})
		}
	}
	return resp, nil
}

// PollAccountRegion enumerates supported RDS instances in (account, region),
// lists their log files, detects rotations, and updates the state store.
func (h *PollHandler) PollAccountRegion(ctx context.Context, account, region string) error {
	logger := h.logger()
	client, err := h.NewRDS(ctx, account, region)
	if err != nil {
		return fmt.Errorf("create rds client (%s/%s): %w", account, region, err)
	}

	instances, err := client.ListInstances(ctx)
	if err != nil {
		return err
	}

	now := time.Now().UTC()
	if h.Now != nil {
		now = h.Now().UTC()
	}

	var firstErr error
	for _, inst := range instances {
		if err := h.pollInstance(ctx, client, inst, now); err != nil {
			logger.Error("poll instance failed",
				"account", inst.Account,
				"region", inst.Region,
				"instance", inst.ID,
				"err", err,
			)
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

func (h *PollHandler) pollInstance(ctx context.Context, client RDSPoller, inst ingest.Instance, now time.Time) error {
	logger := h.logger()
	files, err := client.ListLogFiles(ctx, inst)
	if err != nil {
		return err
	}
	tracked, err := h.State.ListTracked(ctx, inst)
	if err != nil {
		return err
	}

	plan := ingest.PlanPoll(inst, files, tracked, now, h.Rotation)

	for _, rec := range plan.Tracking {
		if err := h.State.UpsertTracking(ctx, rec); err != nil {
			return err
		}
	}

	queued := 0
	for _, rec := range plan.Pending {
		created, err := h.State.MarkPending(ctx, rec)
		if err != nil {
			return err
		}
		if created {
			queued++
		}
	}

	logger.Info("polled rds instance",
		"account", inst.Account,
		"region", inst.Region,
		"instance", inst.ID,
		"engine", inst.Engine,
		"files", len(files),
		"tracking", len(plan.Tracking),
		"queued_pending", queued,
	)
	return nil
}

func (h *PollHandler) logger() *slog.Logger {
	if h.Logger != nil {
		return h.Logger
	}
	return slog.Default()
}
