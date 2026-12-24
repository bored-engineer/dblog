// Package s3sink implements a streaming Amazon S3 Parquet sink satisfying
// both ingest.Sink and cloud/sink.Sink, and registers the "s3://" URI scheme.
package s3sink

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/feature/s3/manager"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/bored-engineer/dblog/cloud/sink"
)

func init() {
	sink.Register("s3", func(ctx context.Context, u *url.URL) (sink.Sink, error) {
		return Open(ctx, u.Host, strings.Trim(u.Path, "/"))
	})
}

// Uploader is the subset of manager.Uploader used by S3Sink.
type Uploader interface {
	Upload(ctx context.Context, input *s3.PutObjectInput, opts ...func(*manager.Uploader)) (*manager.UploadOutput, error)
}

// S3Sink streams Parquet bytes directly to S3 via multipart upload.
type S3Sink struct {
	Client   *s3.Client
	Uploader Uploader
	Bucket   string
	Prefix   string
}

// Open creates an S3Sink using default AWS credentials.
func Open(ctx context.Context, bucket, prefix string) (*S3Sink, error) {
	if bucket == "" {
		return nil, errors.New("s3 sink requires bucket name (s3://<bucket>[/<prefix>])")
	}
	cfg, err := awsconfig.LoadDefaultConfig(ctx)
	if err != nil {
		return nil, fmt.Errorf("load aws config for s3 sink: %w", err)
	}
	return New(s3.NewFromConfig(cfg), bucket, prefix), nil
}

// New wraps an existing *s3.Client with streaming multipart upload defaults.
func New(client *s3.Client, bucket, prefix string) *S3Sink {
	uploader := manager.NewUploader(client, func(u *manager.Uploader) {
		u.PartSize = 5 << 20
		u.Concurrency = 2
	})
	return &S3Sink{
		Client:   client,
		Uploader: uploader,
		Bucket:   bucket,
		Prefix:   prefix,
	}
}

// Exists reports whether key already exists in S3.
func (s *S3Sink) Exists(ctx context.Context, key string) (bool, error) {
	if s.Client == nil {
		return false, nil
	}
	fullKey := sink.JoinKey(s.Prefix, key)
	_, err := s.Client.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: aws.String(s.Bucket),
		Key:    aws.String(fullKey),
	})
	if err != nil {
		var notFound *types.NotFound
		if errors.As(err, &notFound) {
			return false, nil
		}
		var noSuchKey *types.NoSuchKey
		if errors.As(err, &noSuchKey) {
			return false, nil
		}
		var respErr interface{ HTTPStatusCode() int }
		if errors.As(err, &respErr) && respErr.HTTPStatusCode() == 404 {
			return false, nil
		}
		return false, fmt.Errorf("s3 HeadObject s3://%s/%s: %w", s.Bucket, fullKey, err)
	}
	return true, nil
}

// Write streams Parquet bytes produced by writeFn directly to S3.
func (s *S3Sink) Write(ctx context.Context, key string, writeFn func(w io.Writer) error) error {
	wc, err := s.OpenWriter(ctx, key)
	if err != nil {
		return err
	}
	pw := wc.(*sink.PipeWriteCloser)
	if err := writeFn(pw); err != nil {
		pw.Abort(err)
		return err
	}
	return pw.Close()
}

// OpenWriter opens a streaming io.WriteCloser backed by S3 multipart upload.
func (s *S3Sink) OpenWriter(ctx context.Context, key string) (io.WriteCloser, error) {
	fullKey := sink.JoinKey(s.Prefix, key)
	return sink.NewPipeWriteCloser(ctx, func(uCtx context.Context, r io.Reader) error {
		_, err := s.Uploader.Upload(uCtx, &s3.PutObjectInput{
			Bucket:      aws.String(s.Bucket),
			Key:         aws.String(fullKey),
			Body:        r,
			ContentType: aws.String("application/vnd.apache.parquet"),
		})
		if err != nil {
			return fmt.Errorf("s3 upload s3://%s/%s: %w", s.Bucket, fullKey, err)
		}
		return nil
	}), nil
}

// Close implements sink.Sink.
func (s *S3Sink) Close() error { return nil }
