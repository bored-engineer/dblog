// Command dblog-aws runs the AWS Lambda handlers (discover, poll, ingest) for
// serverless RDS log ingestion into S3 Parquet, and can also be invoked locally
// for one-off discovery or polling.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-lambda-go/lambda"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/bored-engineer/dblog/cloud/aws/awsclient"
	awslambda "github.com/bored-engineer/dblog/cloud/aws/lambda"
	"github.com/bored-engineer/dblog/cloud/aws/rds"
	"github.com/bored-engineer/dblog/cloud/aws/s3sink"
	"github.com/bored-engineer/dblog/cloud/aws/state"
	"github.com/bored-engineer/dblog/ingest"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	ctx := context.Background()
	cfg, err := awsconfig.LoadDefaultConfig(ctx)
	if err != nil {
		logger.Error("failed to load aws config", "err", err)
		os.Exit(1)
	}

	mode := strings.ToLower(strings.TrimSpace(os.Getenv("DBLOG_MODE")))
	if mode == "" && len(os.Args) > 1 {
		mode = strings.ToLower(strings.TrimSpace(os.Args[1]))
	}
	if mode == "" {
		fmt.Fprintln(os.Stderr, "usage: set DBLOG_MODE or pass subcommand: discover | poll | ingest")
		os.Exit(2)
	}

	factory := awsclient.NewFactory(cfg, awsclient.CrossAccountConfig{
		SelfAccountID: os.Getenv("DBLOG_SELF_ACCOUNT"),
		RoleName:      os.Getenv("DBLOG_CROSS_ACCOUNT_ROLE_NAME"),
		ExternalID:    os.Getenv("DBLOG_CROSS_ACCOUNT_EXTERNAL_ID"),
		Partition:     envOrDefault("DBLOG_AWS_PARTITION", "aws"),
	})

	selfAccount, err := factory.ResolveSelfAccount(ctx)
	if err != nil {
		logger.Error("failed to resolve self aws account", "err", err)
		os.Exit(1)
	}

	inLambda := os.Getenv("AWS_LAMBDA_RUNTIME_API") != ""

	switch mode {
	case "discover":
		h := &awslambda.DiscoverHandler{
			Config: awslambda.DiscoverConfig{
				AccountMode:     awsclient.AccountMode(envOrDefault("DBLOG_ACCOUNT_MODE", string(awsclient.AccountModeSelf))),
				SelfAccount:     selfAccount,
				AccountIDs:      awsclient.SplitCSV(os.Getenv("DBLOG_ACCOUNT_IDS")),
				ExcludeAccounts: awsclient.SplitCSV(os.Getenv("DBLOG_EXCLUDE_ACCOUNT_IDS")),
				RegionMode:      awsclient.RegionMode(envOrDefault("DBLOG_REGION_MODE", string(awsclient.RegionModeSelf))),
				SelfRegion:      cfg.Region,
				Regions:         awsclient.SplitCSV(os.Getenv("DBLOG_REGIONS")),
				PollQueueURL:    os.Getenv("DBLOG_POLL_QUEUE_URL"),
			},
			OrgClient: organizations.NewFromConfig(cfg),
			EC2Client: ec2.NewFromConfig(cfg),
			SQS:       sqs.NewFromConfig(cfg),
			Logger:    logger,
		}
		if inLambda {
			lambda.Start(h.Handle)
			return
		}
		res, err := h.Handle(ctx)
		if err != nil {
			logger.Error("discover failed", "err", err)
			os.Exit(1)
		}
		logger.Info("discover finished", "result", res)

	case "poll":
		ttl := time.Duration(envInt("DBLOG_STATE_TTL_DAYS", 30)) * 24 * time.Hour
		quietMinutes := envInt("DBLOG_QUIET_PERIOD_MINUTES", 65)
		st := state.NewStore(dynamodb.NewFromConfig(cfg), os.Getenv("DBLOG_STATE_TABLE"), ttl)
		tagFilter := rds.ParseTagFilter(os.Getenv("DBLOG_INSTANCE_TAG_FILTER"))
		h := &awslambda.PollHandler{
			NewRDS:   awslambda.DefaultRDSClientFactory(factory, tagFilter),
			State:    st,
			Rotation: ingest.RotationConfig{QuietPeriod: time.Duration(quietMinutes) * time.Minute},
			Logger:   logger,
		}
		if inLambda {
			lambda.Start(h.HandleSQS)
			return
		}
		acct := envOrDefault("DBLOG_TARGET_ACCOUNT", selfAccount)
		reg := envOrDefault("DBLOG_TARGET_REGION", cfg.Region)
		if err := h.PollAccountRegion(ctx, acct, reg); err != nil {
			logger.Error("poll failed", "err", err)
			os.Exit(1)
		}

	case "ingest":
		ttl := time.Duration(envInt("DBLOG_STATE_TTL_DAYS", 30)) * 24 * time.Hour
		st := state.NewStore(dynamodb.NewFromConfig(cfg), os.Getenv("DBLOG_STATE_TABLE"), ttl)
		s3Sink := s3sink.New(s3.NewFromConfig(cfg), os.Getenv("DBLOG_OUTPUT_BUCKET"), "")
		throttleMs := envInt("DBLOG_THROTTLE_DELAY_MS", 500)
		partTmpl, err := ingest.ParsePartitionTemplate(os.Getenv("DBLOG_OUTPUT_PARTITION"))
		if err != nil {
			logger.Error("invalid DBLOG_OUTPUT_PARTITION", "err", err)
			os.Exit(2)
		}
		h := &awslambda.IngestHandler{
			OpenLog:       awslambda.DefaultLogOpenerFactory(factory),
			State:         st,
			Sink:          s3Sink,
			OutputPrefix:  os.Getenv("DBLOG_OUTPUT_PREFIX"),
			Partition:     partTmpl,
			Org:           os.Getenv("DBLOG_ORG_NAME"),
			SkipInvalid:   envBool("DBLOG_SKIP_INVALID", true),
			KeepRaw:       envBool("DBLOG_KEEP_RAW", false),
			ThrottleDelay: time.Duration(throttleMs) * time.Millisecond,
			Logger:        logger,
		}
		if inLambda {
			lambda.Start(h.HandleStream)
			return
		}
		fmt.Fprintln(os.Stderr, "ingest mode is intended to run as a DynamoDB Streams Lambda handler")
		os.Exit(2)

	default:
		fmt.Fprintf(os.Stderr, "unknown DBLOG_MODE %q (expected discover, poll, or ingest)\n", mode)
		os.Exit(2)
	}
}

func envOrDefault(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func envInt(k string, def int) int {
	v := strings.TrimSpace(os.Getenv(k))
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}

func envBool(k string, def bool) bool {
	v := strings.TrimSpace(os.Getenv(k))
	if v == "" {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return def
	}
	return b
}
