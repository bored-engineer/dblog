package lambda_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-lambda-go/events"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	sqstypes "github.com/aws/aws-sdk-go-v2/service/sqs/types"
	"github.com/bored-engineer/dblog/ingest"
	"github.com/bored-engineer/dblog/cloud/aws/awsclient"
	"github.com/bored-engineer/dblog/cloud/aws/lambda"
	"github.com/parquet-go/parquet-go"
)

type fakeSQS struct {
	sent []lambda.PollTask
}

func (f *fakeSQS) SendMessageBatch(_ context.Context, in *sqs.SendMessageBatchInput, _ ...func(*sqs.Options)) (*sqs.SendMessageBatchOutput, error) {
	out := &sqs.SendMessageBatchOutput{}
	for _, e := range in.Entries {
		var task lambda.PollTask
		if err := json.Unmarshal([]byte(aws.ToString(e.MessageBody)), &task); err != nil {
			return nil, err
		}
		f.sent = append(f.sent, task)
		out.Successful = append(out.Successful, sqstypes.SendMessageBatchResultEntry{Id: e.Id})
	}
	return out, nil
}

type memState struct {
	records map[string]ingest.TrackedFile
}

func newMemState() *memState {
	return &memState{records: make(map[string]ingest.TrackedFile)}
}

func (m *memState) ListTracked(_ context.Context, inst ingest.Instance) ([]ingest.TrackedFile, error) {
	pk := ingest.InstanceKey(inst)
	var out []ingest.TrackedFile
	for _, r := range m.records {
		if r.InstanceKey == pk {
			out = append(out, r)
		}
	}
	return out, nil
}

func (m *memState) UpsertTracking(_ context.Context, rec ingest.TrackedFile) error {
	k := rec.InstanceKey + "|" + rec.SortKey
	if prev, ok := m.records[k]; ok && prev.Status != ingest.StatusTracking {
		return nil
	}
	rec.Status = ingest.StatusTracking
	m.records[k] = rec
	return nil
}

func (m *memState) MarkPending(_ context.Context, rec ingest.TrackedFile) (bool, error) {
	k := rec.InstanceKey + "|" + rec.SortKey
	if prev, ok := m.records[k]; ok && prev.Status != ingest.StatusTracking {
		return false, nil
	}
	rec.Status = ingest.StatusPending
	m.records[k] = rec
	return true, nil
}

func (m *memState) MarkCompleted(_ context.Context, rec ingest.TrackedFile) error {
	k := rec.InstanceKey + "|" + rec.SortKey
	m.records[k] = rec
	return nil
}

type fakePoller struct {
	instances []ingest.Instance
	files     map[string][]ingest.LogFile
}

func (f *fakePoller) ListInstances(_ context.Context) ([]ingest.Instance, error) {
	return f.instances, nil
}

func (f *fakePoller) ListLogFiles(_ context.Context, inst ingest.Instance) ([]ingest.LogFile, error) {
	return f.files[inst.ID], nil
}

type fakeOpener struct {
	body string
	err  error
}

func (f *fakeOpener) OpenLogFile(_ context.Context, _ ingest.Instance, _ string) (io.ReadCloser, error) {
	if f.err != nil {
		return nil, f.err
	}
	return io.NopCloser(strings.NewReader(f.body)), nil
}

type memSink struct {
	objects map[string][]byte
}

func (m *memSink) Write(_ context.Context, key string, writeFn func(w io.Writer) error) error {
	var buf bytes.Buffer
	if err := writeFn(&buf); err != nil {
		return err
	}
	m.objects[key] = buf.Bytes()
	return nil
}

func TestDiscoverPollIngestPipeline(t *testing.T) {
	ctx := context.Background()

	// 1. Discover enqueues (account, region) pairs to SQS.
	fakeQueue := &fakeSQS{}
	disc := &lambda.DiscoverHandler{
		Config: lambda.DiscoverConfig{
			AccountMode:  awsclient.AccountModeExplicit,
			AccountIDs:   []string{"111111111111", "222222222222"},
			RegionMode:   awsclient.RegionModeExplicit,
			Regions:      []string{"us-west-2"},
			PollQueueURL: "https://sqs.us-west-2.amazonaws.com/111111111111/poll",
		},
		SQS: fakeQueue,
	}
	dres, err := disc.Handle(ctx)
	if err != nil {
		t.Fatalf("Discover failed: %v", err)
	}
	if dres.Enqueued != 2 || len(fakeQueue.sent) != 2 {
		t.Fatalf("expected 2 enqueued tasks, got %+v", dres)
	}

	// 2. Poll detects a rotated PostgreSQL CSV log and marks it PENDING.
	st := newMemState()
	poller := &fakePoller{
		instances: []ingest.Instance{
			{
				Provider:     "rds",
				Account:      "111111111111",
				Region:       "us-west-2",
				ID:           "pg-prod",
				ARN:          "arn:aws:rds:us-west-2:111111111111:db:pg-prod",
				Engine:       "postgres",
				EngineFamily: ingest.EnginePostgres,
			},
		},
		files: map[string][]ingest.LogFile{
			"pg-prod": {
				{Path: "error/postgresql.log.2026-12-23-21.csv", Size: 512, LastWritten: 1798063115929},
				{Path: "error/postgresql.log.2026-12-23-22.csv", Size: 1024, LastWritten: 1798064608814},
			},
		},
	}
	pollH := &lambda.PollHandler{
		NewRDS: func(_ context.Context, _, _ string) (lambda.RDSPoller, error) {
			return poller, nil
		},
		State:    st,
		Rotation: ingest.DefaultRotationConfig(),
		Now:      func() time.Time { return time.Date(2026, 12, 23, 22, 30, 0, 0, time.UTC) },
	}
	if err := pollH.PollAccountRegion(ctx, "111111111111", "us-west-2"); err != nil {
		t.Fatalf("PollAccountRegion failed: %v", err)
	}

	pendingKey := "111111111111#us-west-2#pg-prod|error/postgresql.log.2026-12-23-21.csv"
	pendingRec, ok := st.records[pendingKey]
	if !ok || pendingRec.Status != ingest.StatusPending {
		t.Fatalf("expected rotated log to be PENDING, got %+v", pendingRec)
	}

	// 3. Ingest receives the DynamoDB Stream event, converts to Parquet, writes to S3, and marks INGESTED.
	csvSample := "2026-12-23 21:00:00.000 UTC,\"postgres\",\"mydb\",1234,\"10.0.0.1:5432\",6789abc.4d2,1,\"SELECT\",2026-12-23 20:59:00 UTC,3/1,0,LOG,00000,\"statement: SELECT 1\",,,,,,,,,\"psql\",\"client backend\",,42\n"
	s3Sink := &memSink{objects: make(map[string][]byte)}
	ingestH := &lambda.IngestHandler{
		OpenLog: func(_ context.Context, _, _ string) (lambda.LogOpener, error) {
			return &fakeOpener{body: csvSample}, nil
		},
		State:       st,
		Sink:        s3Sink,
		SkipInvalid: true,
	}

	streamEv := events.DynamoDBEvent{
		Records: []events.DynamoDBEventRecord{
			{
				EventID:   "ev-1",
				EventName: "INSERT",
				Change: events.DynamoDBStreamRecord{
					SequenceNumber: "1001",
					NewImage: map[string]events.DynamoDBAttributeValue{
						"pk":            events.NewStringAttribute(pendingRec.InstanceKey),
						"sk":            events.NewStringAttribute(pendingRec.SortKey),
						"account":       events.NewStringAttribute(pendingRec.Account),
						"region":        events.NewStringAttribute(pendingRec.Region),
						"instance_id":   events.NewStringAttribute(pendingRec.InstanceID),
						"instance_arn":  events.NewStringAttribute(pendingRec.InstanceARN),
						"engine":        events.NewStringAttribute(pendingRec.Engine),
						"engine_family": events.NewStringAttribute(string(pendingRec.EngineFamily)),
						"log_file_name": events.NewStringAttribute(pendingRec.LogFileName),
						"format":        events.NewStringAttribute(pendingRec.Format),
						"rotation":      events.NewStringAttribute(string(pendingRec.Rotation)),
						"size":          events.NewNumberAttribute("512"),
						"last_written":  events.NewNumberAttribute("1798063115929"),
						"status":        events.NewStringAttribute("PENDING"),
					},
				},
			},
		},
	}

	resp, err := ingestH.HandleStream(ctx, streamEv)
	if err != nil || len(resp.BatchItemFailures) != 0 {
		t.Fatalf("HandleStream failed: resp=%+v err=%v", resp, err)
	}

	wantS3Key := "111111111111/us-west-2/pg-prod/error/postgresql.log.2026-12-23-21.csv.parquet"
	data, ok := s3Sink.objects[wantS3Key]
	if !ok {
		t.Fatalf("expected S3 object %q, got keys: %v", wantS3Key, s3Sink.objects)
	}
	pf, err := parquet.OpenFile(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatalf("invalid parquet output: %v", err)
	}
	if pf.NumRows() != 1 {
		t.Fatalf("expected 1 parquet row, got %d", pf.NumRows())
	}
	if st.records[pendingKey].Status != ingest.StatusIngested {
		t.Fatalf("expected status INGESTED, got %s", st.records[pendingKey].Status)
	}
}

func TestIngestMarksExpiredOnNotFound(t *testing.T) {
	st := newMemState()
	s3Sink := &memSink{objects: make(map[string][]byte)}
	ingestH := &lambda.IngestHandler{
		OpenLog: func(_ context.Context, _, _ string) (lambda.LogOpener, error) {
			return &fakeOpener{err: ingest.ErrLogNotFound}, nil
		},
		State: st,
		Sink:  s3Sink,
	}
	rec := ingest.TrackedFile{
		InstanceKey:  "111111111111#us-west-2#pg-1",
		SortKey:      "error/postgresql.log.2026-12-23-20.csv",
		Account:      "111111111111",
		Region:       "us-west-2",
		InstanceID:   "pg-1",
		Engine:       "postgres",
		EngineFamily: ingest.EnginePostgres,
		LogFileName:  "error/postgresql.log.2026-12-23-20.csv",
		Format:       "csv",
		Rotation:     ingest.RotationTimestamped,
		Status:       ingest.StatusPending,
	}
	if err := ingestH.IngestFile(context.Background(), rec); err != nil {
		t.Fatalf("expected nil error on ErrLogNotFound, got %v", err)
	}
	if len(s3Sink.objects) != 0 {
		t.Fatalf("expected no S3 upload for expired file")
	}
	if got := st.records[rec.InstanceKey+"|"+rec.SortKey].Status; got != ingest.StatusExpired {
		t.Fatalf("expected StatusExpired, got %s", got)
	}
}
