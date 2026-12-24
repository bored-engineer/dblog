// Package handler implements the AWS Lambda handlers for discovering accounts
// and regions, polling RDS instances for rotated log files, and streaming
// rotated logs to Parquet in S3.
package lambda

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	sqstypes "github.com/aws/aws-sdk-go-v2/service/sqs/types"
	"github.com/bored-engineer/dblog/cloud/aws/awsclient"
)

// PollTask is the SQS message payload sent by DiscoverHandler to PollHandler.
type PollTask struct {
	Account string `json:"account"`
	Region  string `json:"region"`
}

// SQSSender is the subset of the SQS client used by DiscoverHandler.
type SQSSender interface {
	SendMessageBatch(ctx context.Context, params *sqs.SendMessageBatchInput, optFns ...func(*sqs.Options)) (*sqs.SendMessageBatchOutput, error)
}

// DiscoverConfig configures DiscoverHandler.
type DiscoverConfig struct {
	AccountMode     awsclient.AccountMode
	SelfAccount     string
	AccountIDs      []string
	ExcludeAccounts []string

	RegionMode awsclient.RegionMode
	SelfRegion string
	Regions    []string

	PollQueueURL string
}

// DiscoverHandler enumerates target (account, region) pairs and enqueues a
// PollTask for each pair to SQS.
type DiscoverHandler struct {
	Config    DiscoverConfig
	OrgClient awsclient.OrganizationsAPI
	EC2Client awsclient.EC2RegionsAPI
	SQS       SQSSender
	Logger    *slog.Logger
}

// DiscoverResult summarizes a discovery run.
type DiscoverResult struct {
	Accounts int `json:"accounts"`
	Regions  int `json:"regions"`
	Enqueued int `json:"enqueued"`
}

// Handle executes one discovery pass.
func (h *DiscoverHandler) Handle(ctx context.Context) (DiscoverResult, error) {
	logger := h.logger()
	accounts, err := awsclient.EnumerateAccounts(
		ctx,
		h.Config.AccountMode,
		h.Config.SelfAccount,
		h.Config.AccountIDs,
		h.Config.ExcludeAccounts,
		h.OrgClient,
	)
	if err != nil {
		return DiscoverResult{}, err
	}
	regions, err := awsclient.EnumerateRegions(
		ctx,
		h.Config.RegionMode,
		h.Config.SelfRegion,
		h.Config.Regions,
		h.EC2Client,
	)
	if err != nil {
		return DiscoverResult{}, err
	}

	tasks := make([]PollTask, 0, len(accounts)*len(regions))
	for _, acct := range accounts {
		for _, reg := range regions {
			tasks = append(tasks, PollTask{Account: acct, Region: reg})
		}
	}

	enqueued, err := h.enqueue(ctx, tasks)
	if err != nil {
		return DiscoverResult{Accounts: len(accounts), Regions: len(regions), Enqueued: enqueued}, err
	}

	logger.Info("discovery complete",
		"accounts", len(accounts),
		"regions", len(regions),
		"enqueued", enqueued,
	)
	return DiscoverResult{
		Accounts: len(accounts),
		Regions:  len(regions),
		Enqueued: enqueued,
	}, nil
}

func (h *DiscoverHandler) enqueue(ctx context.Context, tasks []PollTask) (int, error) {
	const maxBatch = 10
	sent := 0
	for i := 0; i < len(tasks); i += maxBatch {
		end := i + maxBatch
		if end > len(tasks) {
			end = len(tasks)
		}
		entries := make([]sqstypes.SendMessageBatchRequestEntry, 0, end-i)
		for j, t := range tasks[i:end] {
			body, err := json.Marshal(t)
			if err != nil {
				return sent, fmt.Errorf("marshal poll task: %w", err)
			}
			entries = append(entries, sqstypes.SendMessageBatchRequestEntry{
				Id:          aws.String(fmt.Sprintf("%d", i+j)),
				MessageBody: aws.String(string(body)),
			})
		}
		out, err := h.SQS.SendMessageBatch(ctx, &sqs.SendMessageBatchInput{
			QueueUrl: aws.String(h.Config.PollQueueURL),
			Entries:  entries,
		})
		if err != nil {
			return sent, fmt.Errorf("sqs SendMessageBatch: %w", err)
		}
		sent += len(out.Successful)
		if len(out.Failed) > 0 {
			f := out.Failed[0]
			return sent, fmt.Errorf("sqs batch send had %d failures (first: %s: %s)",
				len(out.Failed), aws.ToString(f.Code), aws.ToString(f.Message))
		}
	}
	return sent, nil
}

func (h *DiscoverHandler) logger() *slog.Logger {
	if h.Logger != nil {
		return h.Logger
	}
	return slog.Default()
}
