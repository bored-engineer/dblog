package lambda

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/aws/aws-lambda-go/events"
	"github.com/bored-engineer/dblog/ingest"
	"github.com/bored-engineer/dblog/cloud/aws/awsclient"
	"github.com/bored-engineer/dblog/cloud/aws/rds"
	"github.com/bored-engineer/dblog/cloud/aws/state"
)

// LogOpenerFactory opens a streaming log reader for a given (account, region).
type LogOpenerFactory func(ctx context.Context, account, region string) (LogOpener, error)

// LogOpener is the subset of ingest.LogSource needed by IngestHandler.
type LogOpener interface {
	OpenLogFile(ctx context.Context, inst ingest.Instance, path string) (io.ReadCloser, error)
}

// DefaultLogOpenerFactory creates a real v19 RDS streaming client for (account, region).
func DefaultLogOpenerFactory(cp awsclient.ConfigProvider) LogOpenerFactory {
	return func(ctx context.Context, account, region string) (LogOpener, error) {
		cfg, err := cp.ForAccountRegion(ctx, account, region)
		if err != nil {
			return nil, err
		}
		return rds.NewClient(account, region, cfg, rds.TagFilter{}), nil
	}
}

// IngestHandler processes DynamoDB Stream records for PENDING rotated log
// files, streams them via the RDS v19 API, converts them to Parquet on the
// fly, and streams the Parquet output to S3.
type IngestHandler struct {
	OpenLog       LogOpenerFactory
	State         ingest.StateStore
	Sink          ingest.Sink
	OutputPrefix  string
	Partition     ingest.PartitionTemplate
	Org           string
	SkipInvalid   bool
	KeepRaw       bool
	ThrottleDelay time.Duration // Optional cooldown between files in a batch
	Logger        *slog.Logger
}

// HandleStream processes a DynamoDB Streams batch with partial failure
// reporting (ReportBatchItemFailures). Because DynamoDB Streams partitions by
// PK (<account>#<region>#<instance>), records for the same DB instance are
// strictly serialized and never processed concurrently.
func (h *IngestHandler) HandleStream(ctx context.Context, ev events.DynamoDBEvent) (events.DynamoDBEventResponse, error) {
	var resp events.DynamoDBEventResponse
	logger := h.logger()

	for i, record := range ev.Records {
		if record.EventName != "INSERT" && record.EventName != "MODIFY" {
			continue
		}
		rec, err := state.DecodeStreamImage(record.Change.NewImage)
		if err != nil {
			logger.Error("failed to decode dynamodb stream image",
				"event_id", record.EventID,
				"err", err,
			)
			continue
		}
		// Defensive check in addition to DynamoDB Stream FilterCriteria.
		if rec.Status != ingest.StatusPending {
			continue
		}

		if i > 0 && h.ThrottleDelay > 0 {
			select {
			case <-ctx.Done():
				resp.BatchItemFailures = append(resp.BatchItemFailures, events.DynamoDBBatchItemFailure{
					ItemIdentifier: record.Change.SequenceNumber,
				})
				return resp, nil
			case <-time.After(h.ThrottleDelay):
			}
		}

		if err := h.IngestFile(ctx, rec); err != nil {
			logger.Error("ingest failed",
				"account", rec.Account,
				"region", rec.Region,
				"instance", rec.InstanceID,
				"file", rec.LogFileName,
				"err", err,
			)
			resp.BatchItemFailures = append(resp.BatchItemFailures, events.DynamoDBBatchItemFailure{
				ItemIdentifier: record.Change.SequenceNumber,
			})
		}
	}
	return resp, nil
}

// IngestFile downloads a single rotated log file via the RDS v19 API,
// converts it to Parquet, streams it to Sink, and updates StateStore.
func (h *IngestHandler) IngestFile(ctx context.Context, rec ingest.TrackedFile) error {
	logger := h.logger()
	opener, err := h.OpenLog(ctx, rec.Account, rec.Region)
	if err != nil {
		return fmt.Errorf("create rds log opener (%s/%s): %w", rec.Account, rec.Region, err)
	}

	inst := ingest.Instance{
		Provider:     "rds",
		Account:      rec.Account,
		Region:       rec.Region,
		ID:           rec.InstanceID,
		ARN:          rec.InstanceARN,
		Engine:       rec.Engine,
		EngineFamily: rec.EngineFamily,
	}

	rc, err := opener.OpenLogFile(ctx, inst, rec.LogFileName)
	if err != nil {
		if errors.Is(err, ingest.ErrLogNotFound) {
			logger.Warn("log file no longer exists on rds; marking expired",
				"account", rec.Account,
				"region", rec.Region,
				"instance", rec.InstanceID,
				"file", rec.LogFileName,
			)
			rec.Status = ingest.StatusExpired
			return h.State.MarkCompleted(ctx, rec)
		}
		return err
	}
	defer rc.Close()

	key := ingest.OutputKeyWithTemplate(
		h.Partition,
		h.OutputPrefix,
		h.Org,
		rec,
	)

	server := rec.InstanceARN
	if server == "" {
		server = rec.InstanceID
	}

	opts := ingest.ConvertOptions{
		EngineFamily: rec.EngineFamily,
		Format:       rec.Format,
		LogFile:      rec.LogFileName,
		SkipInvalid:  h.SkipInvalid,
		KeepRaw:      h.KeepRaw,
		Source: ingest.SourceMeta{
			Service: "rds",
			Server:  server,
			Attributes: map[string]string{
				"account":  rec.Account,
				"region":   rec.Region,
				"instance": rec.InstanceID,
				"engine":   rec.Engine,
			},
		},
	}

	// Lazily start the streaming Sink upload only when the first valid row is
	// produced so empty logs never create empty S3 objects.
	var (
		pw       *io.PipeWriter
		sinkDone chan error
		cancel   context.CancelFunc
	)
	openWriter := func() (io.Writer, error) {
		var sinkCtx context.Context
		sinkCtx, cancel = context.WithCancel(ctx)
		var pr *io.PipeReader
		pr, pw = io.Pipe()
		sinkDone = make(chan error, 1)
		go func() {
			err := h.Sink.Write(sinkCtx, key, func(w io.Writer) error {
				_, cpErr := io.Copy(w, pr)
				return cpErr
			})
			_ = pr.CloseWithError(err)
			sinkDone <- err
		}()
		return pw, nil
	}

	res, convErr := ingest.Convert(ctx, rc, opts, openWriter)

	if pw != nil {
		if convErr != nil {
			cancel()
			_ = pw.CloseWithError(convErr)
			<-sinkDone
			return fmt.Errorf("convert %s: %w", rec.LogFileName, convErr)
		}
		if err := pw.Close(); err != nil {
			cancel()
			<-sinkDone
			return fmt.Errorf("close parquet stream: %w", err)
		}
		sinkErr := <-sinkDone
		cancel()
		if sinkErr != nil {
			return fmt.Errorf("write parquet to sink (%s): %w", key, sinkErr)
		}
	} else if convErr != nil {
		return fmt.Errorf("convert %s: %w", rec.LogFileName, convErr)
	}

	if res.Empty {
		rec.Status = ingest.StatusSkippedEmpty
		rec.SHA256 = res.SHA256
		rec.Rows = 0
		logger.Info("skipped empty log file",
			"account", rec.Account,
			"region", rec.Region,
			"instance", rec.InstanceID,
			"file", rec.LogFileName,
			"bytes_read", res.BytesRead,
		)
	} else {
		rec.Status = ingest.StatusIngested
		rec.S3Key = key
		rec.SHA256 = res.SHA256
		rec.Rows = res.Rows
		logger.Info("ingested rds log file",
			"account", rec.Account,
			"region", rec.Region,
			"instance", rec.InstanceID,
			"file", rec.LogFileName,
			"s3_key", key,
			"rows", res.Rows,
			"skipped", res.Skipped,
			"bytes_read", res.BytesRead,
		)
	}

	return h.State.MarkCompleted(ctx, rec)
}

func (h *IngestHandler) logger() *slog.Logger {
	if h.Logger != nil {
		return h.Logger
	}
	return slog.Default()
}
