// Package rds implements AWS RDS instance discovery, log file listing, and
// streaming log downloads using the RDS v19 REST API signed with SigV4.
package rds

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	awrds "github.com/aws/aws-sdk-go-v2/service/rds"
	"github.com/bored-engineer/dblog/ingest"
)

const (
	// emptyPayloadHash is the SHA-256 hex digest of an empty HTTP request body,
	// required by AWS SigV4 for GET requests.
	emptyPayloadHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

	defaultReadBufferSize = 256 << 10 // 256 KiB buffered reader over RDS HTTP stream
)

// API is the subset of the AWS SDK RDS client used for discovery and listing.
type API interface {
	DescribeDBInstances(ctx context.Context, params *awrds.DescribeDBInstancesInput, optFns ...func(*awrds.Options)) (*awrds.DescribeDBInstancesOutput, error)
	DescribeDBLogFiles(ctx context.Context, params *awrds.DescribeDBLogFilesInput, optFns ...func(*awrds.Options)) (*awrds.DescribeDBLogFilesOutput, error)
}

// TagFilter optionally restricts discovered RDS instances to those having a
// matching tag key (and value, if Value is non-empty).
type TagFilter struct {
	Key   string
	Value string
}

// ParseTagFilter parses "key=value" or "key" into a TagFilter.
func ParseTagFilter(expr string) TagFilter {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return TagFilter{}
	}
	k, v, ok := strings.Cut(expr, "=")
	if !ok {
		return TagFilter{Key: strings.TrimSpace(expr)}
	}
	return TagFilter{Key: strings.TrimSpace(k), Value: strings.TrimSpace(v)}
}

// Matches reports whether tags satisfy the filter.
func (f TagFilter) Matches(tags map[string]string) bool {
	if f.Key == "" {
		return true
	}
	val, ok := tags[f.Key]
	if !ok {
		return false
	}
	if f.Value == "" {
		return true
	}
	return val == f.Value
}

// Client implements ingest.InstanceDiscoverer and ingest.LogSource for a
// specific AWS (account, region).
type Client struct {
	Account    string
	Region     string
	API        API
	AWSConfig  aws.Config
	HTTPClient *http.Client
	TagFilter  TagFilter
	// EndpointOverride replaces https://rds.<region>.amazonaws.com (for tests).
	EndpointOverride string
	// ReadBufferSize overrides the default 256 KiB stream buffer.
	ReadBufferSize int
}

// NewClient creates an RDS Client from an aws.Config scoped to (account, region).
func NewClient(account, region string, cfg aws.Config, filter TagFilter) *Client {
	return &Client{
		Account:   account,
		Region:    region,
		API:       awrds.NewFromConfig(cfg),
		AWSConfig: cfg,
		HTTPClient: &http.Client{
			// Do not set a short overall Timeout because large log files may
			// stream for several minutes; context cancellation controls lifetime.
			Transport: &http.Transport{
				ResponseHeaderTimeout: 30 * time.Second,
				IdleConnTimeout:       90 * time.Second,
			},
		},
		TagFilter:      filter,
		ReadBufferSize: defaultReadBufferSize,
	}
}

// ListInstances returns all supported RDS / Aurora DB instances in the client's
// account and region matching TagFilter.
func (c *Client) ListInstances(ctx context.Context) ([]ingest.Instance, error) {
	p := awrds.NewDescribeDBInstancesPaginator(c.API, &awrds.DescribeDBInstancesInput{})
	var instances []ingest.Instance
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("rds DescribeDBInstances (%s/%s): %w", c.Account, c.Region, err)
		}
		for _, db := range page.DBInstances {
			engine := aws.ToString(db.Engine)
			family, ok := ingest.NormalizeEngine(engine)
			if !ok {
				continue
			}
			// Skip instances that are not yet ready or being deleted.
			status := strings.ToLower(aws.ToString(db.DBInstanceStatus))
			if status == "creating" || status == "deleting" {
				continue
			}
			tags := make(map[string]string, len(db.TagList))
			for _, t := range db.TagList {
				if t.Key != nil {
					tags[*t.Key] = aws.ToString(t.Value)
				}
			}
			if !c.TagFilter.Matches(tags) {
				continue
			}
			instances = append(instances, ingest.Instance{
				Provider:     "rds",
				Account:      c.Account,
				Region:       c.Region,
				ID:           aws.ToString(db.DBInstanceIdentifier),
				ARN:          aws.ToString(db.DBInstanceArn),
				Engine:       engine,
				EngineFamily: family,
				Tags:         tags,
			})
		}
	}
	return instances, nil
}

// ListLogFiles lists all log files currently available on the DB instance.
func (c *Client) ListLogFiles(ctx context.Context, inst ingest.Instance) ([]ingest.LogFile, error) {
	p := awrds.NewDescribeDBLogFilesPaginator(c.API, &awrds.DescribeDBLogFilesInput{
		DBInstanceIdentifier: aws.String(inst.ID),
	})
	var files []ingest.LogFile
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("rds DescribeDBLogFiles (%s/%s/%s): %w", inst.Account, inst.Region, inst.ID, err)
		}
		for _, f := range page.DescribeDBLogFiles {
			files = append(files, ingest.LogFile{
				Path:        aws.ToString(f.LogFileName),
				Size:        aws.ToInt64(f.Size),
				LastWritten: aws.ToInt64(f.LastWritten),
			})
		}
	}
	return files, nil
}

// RetryableError marks transient HTTP errors (429, 5xx) that callers/Lambda
// event source mappings should retry with backoff.
type RetryableError struct {
	StatusCode int
	Message    string
}

func (e *RetryableError) Error() string {
	return fmt.Sprintf("rds v19 download retryable error (HTTP %d): %s", e.StatusCode, e.Message)
}

// OpenLogFile streams the complete log file using the RDS v19 REST endpoint:
//
//	GET https://rds.<region>.amazonaws.com/v19/downloadCompleteLogFile/<DBInstanceIdentifier>/<LogFileName>
//
// The returned io.ReadCloser is buffered for efficient scanning.
func (c *Client) OpenLogFile(ctx context.Context, inst ingest.Instance, logPath string) (io.ReadCloser, error) {
	endpoint := c.EndpointOverride
	if endpoint == "" {
		endpoint = fmt.Sprintf("https://rds.%s.amazonaws.com", c.Region)
	}
	endpoint = strings.TrimRight(endpoint, "/")

	// Escape each path segment individually so slashes in LogFileName
	// (e.g. "error/postgresql.log.2026-12-23-22") remain path separators.
	escapedSegments := escapePathSegments(logPath)
	rawURL := fmt.Sprintf("%s/v19/downloadCompleteLogFile/%s/%s",
		endpoint,
		url.PathEscape(inst.ID),
		escapedSegments,
	)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build v19 request: %w", err)
	}

	creds, err := c.AWSConfig.Credentials.Retrieve(ctx)
	if err != nil {
		return nil, fmt.Errorf("retrieve aws credentials: %w", err)
	}
	signer := v4.NewSigner()
	if err := signer.SignHTTP(ctx, creds, req, emptyPayloadHash, "rds", c.Region, time.Now().UTC()); err != nil {
		return nil, fmt.Errorf("sign v19 request: %w", err)
	}

	httpClient := c.HTTPClient
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("rds v19 download request: %w", err)
	}

	if resp.StatusCode == http.StatusOK {
		bufSize := c.ReadBufferSize
		if bufSize <= 0 {
			bufSize = defaultReadBufferSize
		}
		return &bufferedReadCloser{
			Reader: bufio.NewReaderSize(resp.Body, bufSize),
			Closer: resp.Body,
		}, nil
	}

	// Read a small snippet of the error body for diagnostics.
	snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	msg := strings.TrimSpace(string(snippet))

	switch {
	case resp.StatusCode == http.StatusNotFound:
		return nil, fmt.Errorf("%w: %s (%s)", ingest.ErrLogNotFound, logPath, msg)
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		return nil, &RetryableError{StatusCode: resp.StatusCode, Message: msg}
	default:
		return nil, fmt.Errorf("rds v19 download failed (HTTP %d): %s", resp.StatusCode, msg)
	}
}

type bufferedReadCloser struct {
	*bufio.Reader
	io.Closer
}

func escapePathSegments(p string) string {
	p = strings.TrimPrefix(p, "/")
	parts := strings.Split(p, "/")
	for i, seg := range parts {
		parts[i] = url.PathEscape(seg)
	}
	return strings.Join(parts, "/")
}

// Verify emptyPayloadHash at init time is unnecessary, keep sha256 unused guard clean.
var _ = sha256.New
var _ = hex.EncodeToString
