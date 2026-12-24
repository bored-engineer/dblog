// Package state implements the DynamoDB-backed ingest.StateStore and
// DynamoDB Streams event decoding.
package state

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/aws/aws-lambda-go/events"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/feature/dynamodb/attributevalue"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
	"github.com/bored-engineer/dblog/ingest"
)

// DynamoAPI is the subset of the AWS SDK DynamoDB client used by Store.
type DynamoAPI interface {
	Query(ctx context.Context, params *dynamodb.QueryInput, optFns ...func(*dynamodb.Options)) (*dynamodb.QueryOutput, error)
	PutItem(ctx context.Context, params *dynamodb.PutItemInput, optFns ...func(*dynamodb.Options)) (*dynamodb.PutItemOutput, error)
	UpdateItem(ctx context.Context, params *dynamodb.UpdateItemInput, optFns ...func(*dynamodb.Options)) (*dynamodb.UpdateItemOutput, error)
}

// Store persists tracked log files in DynamoDB with per-instance partition
// keys (PK = "<account>#<region>#<instance>") and TTL expiration matching
// maximum RDS log retention.
type Store struct {
	Client    DynamoAPI
	TableName string
	TTL       time.Duration
	Now       func() time.Time
}

// NewStore creates a DynamoDB Store with the given table name and TTL duration.
func NewStore(client DynamoAPI, tableName string, ttl time.Duration) *Store {
	if ttl <= 0 {
		ttl = 30 * 24 * time.Hour
	}
	return &Store{
		Client:    client,
		TableName: tableName,
		TTL:       ttl,
		Now:       time.Now,
	}
}

type ddbItem struct {
	PK           string `dynamodbav:"pk"`
	SK           string `dynamodbav:"sk"`
	Account      string `dynamodbav:"account"`
	Region       string `dynamodbav:"region"`
	InstanceID   string `dynamodbav:"instance_id"`
	InstanceARN  string `dynamodbav:"instance_arn,omitempty"`
	Engine       string `dynamodbav:"engine"`
	EngineFamily string `dynamodbav:"engine_family"`
	LogFileName  string `dynamodbav:"log_file_name"`
	Format       string `dynamodbav:"format"`
	Rotation     string `dynamodbav:"rotation"`
	Size         int64  `dynamodbav:"size"`
	LastWritten  int64  `dynamodbav:"last_written"`
	Status       string `dynamodbav:"status"`
	S3Key        string `dynamodbav:"s3_key,omitempty"`
	SHA256       string `dynamodbav:"sha256,omitempty"`
	Rows         int64  `dynamodbav:"rows,omitempty"`
	FirstSeenAt  int64  `dynamodbav:"first_seen_at"`
	UpdatedAt    int64  `dynamodbav:"updated_at"`
	TTL          int64  `dynamodbav:"ttl"`
}

func toItem(rec ingest.TrackedFile, ttlEpoch int64) ddbItem {
	return ddbItem{
		PK:           rec.InstanceKey,
		SK:           rec.SortKey,
		Account:      rec.Account,
		Region:       rec.Region,
		InstanceID:   rec.InstanceID,
		InstanceARN:  rec.InstanceARN,
		Engine:       rec.Engine,
		EngineFamily: string(rec.EngineFamily),
		LogFileName:  rec.LogFileName,
		Format:       rec.Format,
		Rotation:     string(rec.Rotation),
		Size:         rec.Size,
		LastWritten:  rec.LastWritten,
		Status:       string(rec.Status),
		S3Key:        rec.S3Key,
		SHA256:       rec.SHA256,
		Rows:         rec.Rows,
		FirstSeenAt:  rec.FirstSeenAt.UTC().UnixMilli(),
		UpdatedAt:    rec.UpdatedAt.UTC().UnixMilli(),
		TTL:          ttlEpoch,
	}
}

func fromItem(it ddbItem) ingest.TrackedFile {
	return ingest.TrackedFile{
		InstanceKey:  it.PK,
		SortKey:      it.SK,
		Account:      it.Account,
		Region:       it.Region,
		InstanceID:   it.InstanceID,
		InstanceARN:  it.InstanceARN,
		Engine:       it.Engine,
		EngineFamily: ingest.EngineFamily(it.EngineFamily),
		LogFileName:  it.LogFileName,
		Format:       it.Format,
		Rotation:     ingest.RotationStyle(it.Rotation),
		Size:         it.Size,
		LastWritten:  it.LastWritten,
		Status:       ingest.FileStatus(it.Status),
		S3Key:        it.S3Key,
		SHA256:       it.SHA256,
		Rows:         it.Rows,
		FirstSeenAt:  time.UnixMilli(it.FirstSeenAt).UTC(),
		UpdatedAt:    time.UnixMilli(it.UpdatedAt).UTC(),
		TTL:          it.TTL,
	}
}

// ListTracked returns all tracked log file records for an instance.
func (s *Store) ListTracked(ctx context.Context, inst ingest.Instance) ([]ingest.TrackedFile, error) {
	pk := ingest.InstanceKey(inst)
	var out []ingest.TrackedFile
	var startKey map[string]types.AttributeValue

	for {
		resp, err := s.Client.Query(ctx, &dynamodb.QueryInput{
			TableName:              aws.String(s.TableName),
			KeyConditionExpression: aws.String("pk = :pk"),
			ExpressionAttributeValues: map[string]types.AttributeValue{
				":pk": &types.AttributeValueMemberS{Value: pk},
			},
			ExclusiveStartKey: startKey,
		})
		if err != nil {
			return nil, fmt.Errorf("dynamodb Query (%s): %w", pk, err)
		}
		var page []ddbItem
		if err := attributevalue.UnmarshalListOfMaps(resp.Items, &page); err != nil {
			return nil, fmt.Errorf("unmarshal tracked items: %w", err)
		}
		for _, it := range page {
			out = append(out, fromItem(it))
		}
		if len(resp.LastEvaluatedKey) == 0 {
			break
		}
		startKey = resp.LastEvaluatedKey
	}
	return out, nil
}

// UpsertTracking stores or updates an active (unrotated) log file record.
// A conditional expression prevents overwriting a record that has already
// transitioned to PENDING/INGESTED.
func (s *Store) UpsertTracking(ctx context.Context, rec ingest.TrackedFile) error {
	rec.Status = ingest.StatusTracking
	av, err := attributevalue.MarshalMap(toItem(rec, s.ttlEpoch()))
	if err != nil {
		return fmt.Errorf("marshal tracking item: %w", err)
	}
	_, err = s.Client.PutItem(ctx, &dynamodb.PutItemInput{
		TableName:           aws.String(s.TableName),
		Item:                av,
		ConditionExpression: aws.String("attribute_not_exists(#st) OR #st = :tracking"),
		ExpressionAttributeNames: map[string]string{
			"#st": "status",
		},
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":tracking": &types.AttributeValueMemberS{Value: string(ingest.StatusTracking)},
		},
	})
	if err != nil {
		var cfe *types.ConditionalCheckFailedException
		if errors.As(err, &cfe) {
			return nil
		}
		return fmt.Errorf("dynamodb UpsertTracking (%s/%s): %w", rec.InstanceKey, rec.SortKey, err)
	}
	return nil
}

// MarkPending transitions a rotated log file to PENDING, triggering the
// DynamoDB Stream event source mapping for the Ingest Lambda.
// Returns (false, nil) if the record was already PENDING or completed.
func (s *Store) MarkPending(ctx context.Context, rec ingest.TrackedFile) (bool, error) {
	rec.Status = ingest.StatusPending
	av, err := attributevalue.MarshalMap(toItem(rec, s.ttlEpoch()))
	if err != nil {
		return false, fmt.Errorf("marshal pending item: %w", err)
	}
	_, err = s.Client.PutItem(ctx, &dynamodb.PutItemInput{
		TableName:           aws.String(s.TableName),
		Item:                av,
		ConditionExpression: aws.String("attribute_not_exists(#st) OR #st = :tracking"),
		ExpressionAttributeNames: map[string]string{
			"#st": "status",
		},
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":tracking": &types.AttributeValueMemberS{Value: string(ingest.StatusTracking)},
		},
	})
	if err != nil {
		var cfe *types.ConditionalCheckFailedException
		if errors.As(err, &cfe) {
			return false, nil
		}
		return false, fmt.Errorf("dynamodb MarkPending (%s/%s): %w", rec.InstanceKey, rec.SortKey, err)
	}
	return true, nil
}

// MarkCompleted updates a record to INGESTED, SKIPPED_EMPTY, or EXPIRED.
func (s *Store) MarkCompleted(ctx context.Context, rec ingest.TrackedFile) error {
	now := s.Now().UTC()
	_, err := s.Client.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName: aws.String(s.TableName),
		Key: map[string]types.AttributeValue{
			"pk": &types.AttributeValueMemberS{Value: rec.InstanceKey},
			"sk": &types.AttributeValueMemberS{Value: rec.SortKey},
		},
		UpdateExpression: aws.String("SET #st = :st, s3_key = :s3, sha256 = :sha, #rows = :rows, updated_at = :upd, #ttl = :ttl"),
		ExpressionAttributeNames: map[string]string{
			"#st":   "status",
			"#rows": "rows",
			"#ttl":  "ttl",
		},
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":st":   &types.AttributeValueMemberS{Value: string(rec.Status)},
			":s3":   &types.AttributeValueMemberS{Value: rec.S3Key},
			":sha":  &types.AttributeValueMemberS{Value: rec.SHA256},
			":rows": &types.AttributeValueMemberN{Value: strconv.FormatInt(rec.Rows, 10)},
			":upd":  &types.AttributeValueMemberN{Value: strconv.FormatInt(now.UnixMilli(), 10)},
			":ttl":  &types.AttributeValueMemberN{Value: strconv.FormatInt(s.ttlEpoch(), 10)},
		},
	})
	if err != nil {
		return fmt.Errorf("dynamodb MarkCompleted (%s/%s): %w", rec.InstanceKey, rec.SortKey, err)
	}
	return nil
}

func (s *Store) ttlEpoch() int64 {
	return s.Now().UTC().Add(s.TTL).Unix()
}

// DecodeStreamImage decodes a DynamoDB Streams NewImage map into an
// ingest.TrackedFile.
func DecodeStreamImage(img map[string]events.DynamoDBAttributeValue) (ingest.TrackedFile, error) {
	if len(img) == 0 {
		return ingest.TrackedFile{}, errors.New("empty dynamodb stream image")
	}
	str := func(k string) string {
		if v, ok := img[k]; ok && v.DataType() == events.DataTypeString {
			return v.String()
		}
		return ""
	}
	num := func(k string) int64 {
		if v, ok := img[k]; ok && v.DataType() == events.DataTypeNumber {
			n, _ := v.Integer()
			return n
		}
		return 0
	}

	rec := ingest.TrackedFile{
		InstanceKey:  str("pk"),
		SortKey:      str("sk"),
		Account:      str("account"),
		Region:       str("region"),
		InstanceID:   str("instance_id"),
		InstanceARN:  str("instance_arn"),
		Engine:       str("engine"),
		EngineFamily: ingest.EngineFamily(str("engine_family")),
		LogFileName:  str("log_file_name"),
		Format:       str("format"),
		Rotation:     ingest.RotationStyle(str("rotation")),
		Size:         num("size"),
		LastWritten:  num("last_written"),
		Status:       ingest.FileStatus(str("status")),
		S3Key:        str("s3_key"),
		SHA256:       str("sha256"),
		Rows:         num("rows"),
		FirstSeenAt:  time.UnixMilli(num("first_seen_at")).UTC(),
		UpdatedAt:    time.UnixMilli(num("updated_at")).UTC(),
		TTL:          num("ttl"),
	}
	if rec.InstanceKey == "" || rec.SortKey == "" || rec.LogFileName == "" {
		return ingest.TrackedFile{}, fmt.Errorf("incomplete stream record: pk=%q sk=%q log=%q", rec.InstanceKey, rec.SortKey, rec.LogFileName)
	}
	return rec, nil
}
