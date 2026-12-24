// Package runner provides long-lived daemon source runners for AWS
// (RDS polling via v19 streaming API, Firehose HTTP, and Kinesis Data Streams),
// reusing cloud/aws/awsclient and cloud/aws/rds with zero SDK duplication.
package runner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	"github.com/bored-engineer/dblog/cloud/aws/awsclient"
	"github.com/bored-engineer/dblog/cloud/aws/rds"
	"github.com/bored-engineer/dblog/cloud/checkpoint"
	"github.com/bored-engineer/dblog/cloud/sink"
	"github.com/bored-engineer/dblog/cloud/stream"
	"github.com/bored-engineer/dblog/ingest"
)

// RDSConfig configures the long-lived AWS RDS polling runner.
type RDSConfig struct {
	Name                 string
	PollInterval         time.Duration
	Concurrency          int
	OutputPrefix         string
	Partition            ingest.PartitionTemplate
	Org                  string
	SkipInvalid          bool
	KeepRaw              bool
	AccountMode          awsclient.AccountMode
	AccountIDs           []string
	ExcludeAccountIDs    []string
	CrossAccountRoleName string
	CrossAccountExtID    string
	PartitionAWS         string
	RegionMode           awsclient.RegionMode
	Regions              []string
	InstanceTagFilter    string
	QuietPeriod          time.Duration
	ThrottleDelay        time.Duration
}

// RDSRunner polls AWS RDS / Aurora instances and streams rotated logs via the
// shared awsclient + rds v19 downloader into any sink.Sink.
type RDSRunner struct {
	cfg         RDSConfig
	factory     *awsclient.Factory
	selfAccount string
	selfRegion  string
	orgClient   *organizations.Client
	ec2Client   *ec2.Client
	tagFilter   rds.TagFilter
	dst         sink.Sink
	cp          *checkpoint.Store
	logger      *slog.Logger
}

// NewRDSRunner initializes an RDSRunner using default AWS credentials.
func NewRDSRunner(
	ctx context.Context,
	cfg RDSConfig,
	dst sink.Sink,
	cp *checkpoint.Store,
	logger *slog.Logger,
) (*RDSRunner, error) {
	if logger == nil {
		logger = slog.Default()
	}
	baseCfg, err := awsconfig.LoadDefaultConfig(ctx)
	if err != nil {
		return nil, fmt.Errorf("load aws config for %q: %w", cfg.Name, err)
	}
	factory := awsclient.NewFactory(baseCfg, awsclient.CrossAccountConfig{
		RoleName:   cfg.CrossAccountRoleName,
		ExternalID: cfg.CrossAccountExtID,
		Partition:  cfg.PartitionAWS,
	})
	selfAcct, err := factory.ResolveSelfAccount(ctx)
	if err != nil {
		return nil, err
	}
	return &RDSRunner{
		cfg:         cfg,
		factory:     factory,
		selfAccount: selfAcct,
		selfRegion:  baseCfg.Region,
		orgClient:   organizations.NewFromConfig(baseCfg),
		ec2Client:   ec2.NewFromConfig(baseCfg),
		tagFilter:   rds.ParseTagFilter(cfg.InstanceTagFilter),
		dst:         dst,
		cp:          cp,
		logger:      logger.With("source", cfg.Name, "type", "aws-rds"),
	}, nil
}

func (r *RDSRunner) Name() string                { return r.cfg.Name }
func (r *RDSRunner) Type() string                { return "aws-rds" }
func (r *RDSRunner) PollInterval() time.Duration { return r.cfg.PollInterval }
func (r *RDSRunner) Close() error                { return nil }

func (r *RDSRunner) PollOnce(ctx context.Context) (stream.PollStats, error) {
	accounts, err := awsclient.EnumerateAccounts(ctx, r.cfg.AccountMode, r.selfAccount, r.cfg.AccountIDs, r.cfg.ExcludeAccountIDs, r.orgClient)
	if err != nil {
		return stream.PollStats{}, err
	}
	regions, err := awsclient.EnumerateRegions(ctx, r.cfg.RegionMode, r.selfRegion, r.cfg.Regions, r.ec2Client)
	if err != nil {
		return stream.PollStats{}, err
	}

	type scopedInstance struct {
		client *rds.Client
		inst   ingest.Instance
	}
	var work []scopedInstance
	for _, acct := range accounts {
		for _, reg := range regions {
			awsCfg, err := r.factory.ForAccountRegion(ctx, acct, reg)
			if err != nil {
				r.logger.Error("aws config failed", "account", acct, "region", reg, "err", err)
				continue
			}
			client := rds.NewClient(acct, reg, awsCfg, r.tagFilter)
			insts, err := client.ListInstances(ctx)
			if err != nil {
				r.logger.Error("list rds instances failed", "account", acct, "region", reg, "err", err)
				continue
			}
			for _, inst := range insts {
				work = append(work, scopedInstance{client: client, inst: inst})
			}
		}
	}

	concurrency := r.cfg.Concurrency
	if concurrency <= 0 {
		concurrency = 4
	}
	sem := make(chan struct{}, concurrency)
	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		total stream.PollStats
	)
	for _, w := range work {
		select {
		case <-ctx.Done():
			break
		case sem <- struct{}{}:
		}
		wg.Add(1)
		go func(w scopedInstance) {
			defer wg.Done()
			defer func() { <-sem }()
			st := r.pollInstance(ctx, w.client, w.inst)
			mu.Lock()
			total.FilesIngested += st.FilesIngested
			total.RowsIngested += st.RowsIngested
			total.FilesSkipped += st.FilesSkipped
			total.FilesFailed += st.FilesFailed
			mu.Unlock()
		}(w)
	}
	wg.Wait()
	return total, ctx.Err()
}

func (r *RDSRunner) pollInstance(ctx context.Context, client *rds.Client, inst ingest.Instance) stream.PollStats {
	var st stream.PollStats
	files, err := client.ListLogFiles(ctx, inst)
	if err != nil {
		r.logger.Error("DescribeDBLogFiles failed", "account", inst.Account, "region", inst.Region, "instance", inst.ID, "err", err)
		st.FilesFailed++
		return st
	}

	tracked, _ := r.cp.ListTracked(ctx, inst)
	plan := ingest.PlanPoll(inst, files, tracked, time.Now().UTC(), ingest.RotationConfig{
		QuietPeriod: r.cfg.QuietPeriod,
	})
	for _, rec := range plan.Tracking {
		_ = r.cp.UpsertTracking(ctx, rec)
	}

	for i, rec := range plan.Pending {
		if i > 0 && r.cfg.ThrottleDelay > 0 {
			select {
			case <-ctx.Done():
				return st
			case <-time.After(r.cfg.ThrottleDelay):
			}
		}

		outKey := ingest.OutputKeyWithTemplate(r.cfg.Partition, r.cfg.OutputPrefix, r.cfg.Org, rec)
		if exists, err := r.dst.Exists(ctx, outKey); err == nil && exists {
			rec.Status = ingest.StatusIngested
			rec.S3Key = outKey
			_ = r.cp.MarkCompleted(ctx, rec)
			st.FilesSkipped++
			continue
		}

		res, err := r.ingestOne(ctx, client, inst, rec, outKey)
		if err != nil {
			if errors.Is(err, ingest.ErrLogNotFound) {
				rec.Status = ingest.StatusExpired
				_ = r.cp.MarkCompleted(ctx, rec)
				st.FilesSkipped++
				continue
			}
			r.logger.Error("ingest rds file failed", "account", inst.Account, "region", inst.Region, "instance", inst.ID, "file", rec.LogFileName, "err", err)
			st.FilesFailed++
			continue
		}

		if res.Empty {
			rec.Status = ingest.StatusSkippedEmpty
			st.FilesSkipped++
		} else {
			rec.Status = ingest.StatusIngested
			rec.S3Key = outKey
			rec.Rows = res.Rows
			rec.SHA256 = res.SHA256
			st.FilesIngested++
			st.RowsIngested += res.Rows
		}
		_ = r.cp.MarkCompleted(ctx, rec)
	}
	return st
}

func (r *RDSRunner) ingestOne(
	ctx context.Context,
	client *rds.Client,
	inst ingest.Instance,
	rec ingest.TrackedFile,
	outKey string,
) (ingest.ConvertResult, error) {
	rc, err := client.OpenLogFile(ctx, inst, rec.LogFileName)
	if err != nil {
		return ingest.ConvertResult{}, err
	}
	defer rc.Close()

	server := inst.ARN
	if server == "" {
		server = inst.ID
	}

	var (
		wc       io.WriteCloser
		writeCtx context.Context
		cancelW  context.CancelFunc
	)
	res, convErr := ingest.Convert(ctx, rc, ingest.ConvertOptions{
		EngineFamily: inst.EngineFamily,
		Format:       rec.Format,
		LogFile:      rec.LogFileName,
		SkipInvalid:  r.cfg.SkipInvalid,
		KeepRaw:      r.cfg.KeepRaw,
		Source: ingest.SourceMeta{
			Service: "rds",
			Server:  server,
			Attributes: map[string]string{
				"account":  inst.Account,
				"region":   inst.Region,
				"instance": inst.ID,
				"engine":   inst.Engine,
			},
		},
	}, func() (io.Writer, error) {
		writeCtx, cancelW = context.WithCancel(ctx)
		var err error
		wc, err = r.dst.OpenWriter(writeCtx, outKey)
		return wc, err
	})

	if wc != nil {
		if convErr != nil {
			cancelW()
			_ = wc.Close()
			return res, convErr
		}
		closeErr := wc.Close()
		cancelW()
		if closeErr != nil {
			return res, closeErr
		}
	} else if convErr != nil {
		return res, convErr
	}
	return res, nil
}
