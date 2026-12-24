package s3sink_test

import (
	"context"
	"errors"
	"io"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/feature/s3/manager"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/bored-engineer/dblog/cloud/aws/s3sink"
)

type fakeUploader struct {
	bucket string
	key    string
	body   []byte
	err    error
}

func (f *fakeUploader) Upload(ctx context.Context, in *s3.PutObjectInput, _ ...func(*manager.Uploader)) (*manager.UploadOutput, error) {
	f.bucket = aws.ToString(in.Bucket)
	f.key = aws.ToString(in.Key)
	if f.err != nil {
		return nil, f.err
	}
	b, err := io.ReadAll(in.Body)
	if err != nil {
		return nil, err
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	f.body = b
	return &manager.UploadOutput{}, nil
}

func TestS3SinkWrite(t *testing.T) {
	up := &fakeUploader{}
	s := &s3sink.S3Sink{Bucket: "my-bucket", Uploader: up}

	err := s.Write(context.Background(), "acct/region/inst/file.parquet", func(w io.Writer) error {
		_, err := io.WriteString(w, "parquet-bytes")
		return err
	})
	if err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	if up.bucket != "my-bucket" || up.key != "acct/region/inst/file.parquet" || string(up.body) != "parquet-bytes" {
		t.Fatalf("unexpected upload: bucket=%q key=%q body=%q", up.bucket, up.key, string(up.body))
	}

	wantErr := errors.New("boom")
	err = s.Write(context.Background(), "acct/region/inst/fail.parquet", func(w io.Writer) error {
		_, _ = io.WriteString(w, "partial")
		return wantErr
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("expected %v, got %v", wantErr, err)
	}
}
