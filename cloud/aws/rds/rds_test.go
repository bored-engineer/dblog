package rds_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/bored-engineer/dblog/ingest"
	"github.com/bored-engineer/dblog/cloud/aws/rds"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestOpenLogFileV19Streaming(t *testing.T) {
	var gotURL, gotAuth string
	httpClient := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			gotURL = r.URL.String()
			gotAuth = r.Header.Get("Authorization")
			switch {
			case strings.HasSuffix(r.URL.Path, "missing.log"):
				return &http.Response{
					StatusCode: http.StatusNotFound,
					Body:       io.NopCloser(strings.NewReader("LogFileNotFound")),
				}, nil
			case strings.HasSuffix(r.URL.Path, "throttled.log"):
				return &http.Response{
					StatusCode: http.StatusTooManyRequests,
					Body:       io.NopCloser(strings.NewReader("SlowDown")),
				}, nil
			default:
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader("2026-12-23 22:00:00 UTC::@:[1]:LOG:  hello\n")),
				}, nil
			}
		}),
	}

	client := &rds.Client{
		Account: "123456789012",
		Region:  "us-west-2",
		AWSConfig: aws.Config{
			Region:      "us-west-2",
			Credentials: credentials.NewStaticCredentialsProvider("AKIAEXAMPLE", "SECRETEXAMPLE", ""),
		},
		HTTPClient: httpClient,
	}

	inst := ingest.Instance{ID: "my-pg-db", Account: "123456789012", Region: "us-west-2"}

	t.Run("success-sigv4-v19", func(t *testing.T) {
		rc, err := client.OpenLogFile(context.Background(), inst, "error/postgresql.log.2026-12-23-22")
		if err != nil {
			t.Fatalf("OpenLogFile failed: %v", err)
		}
		defer rc.Close()
		body, err := io.ReadAll(rc)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		if !strings.Contains(string(body), "hello") {
			t.Fatalf("unexpected body: %q", string(body))
		}
		wantURL := "https://rds.us-west-2.amazonaws.com/v19/downloadCompleteLogFile/my-pg-db/error/postgresql.log.2026-12-23-22"
		if gotURL != wantURL {
			t.Errorf("request URL = %q, want %q", gotURL, wantURL)
		}
		if !strings.HasPrefix(gotAuth, "AWS4-HMAC-SHA256 ") || !strings.Contains(gotAuth, "/us-west-2/rds/aws4_request") {
			t.Errorf("expected SigV4 RDS Authorization header, got %q", gotAuth)
		}
	})

	t.Run("not-found", func(t *testing.T) {
		_, err := client.OpenLogFile(context.Background(), inst, "error/missing.log")
		if !errors.Is(err, ingest.ErrLogNotFound) {
			t.Fatalf("expected ErrLogNotFound, got %v", err)
		}
	})

	t.Run("retryable-429", func(t *testing.T) {
		_, err := client.OpenLogFile(context.Background(), inst, "error/throttled.log")
		var re *rds.RetryableError
		if !errors.As(err, &re) || re.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("expected RetryableError(429), got %v", err)
		}
	})
}
