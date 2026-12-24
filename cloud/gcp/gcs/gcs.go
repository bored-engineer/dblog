// Package gcs implements streaming Google Cloud Storage readers and Parquet
// writers, and registers the "gs://" and "gcs://" URI schemes with cloud/sink.
package gcs

import (
	"bufio"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"

	"cloud.google.com/go/storage"
	"github.com/bored-engineer/dblog/cloud/sink"
	"github.com/bored-engineer/dblog/ingest"
)

const (
	defaultReadBufferSize  = 256 << 10
	defaultUploadChunkSize = 4 << 20
)

func init() {
	opener := func(ctx context.Context, u *url.URL) (sink.Sink, error) {
		return OpenSink(ctx, u.Host, strings.Trim(u.Path, "/"))
	}
	sink.Register("gs", opener)
	sink.Register("gcs", opener)
}

// ObjectStore abstracts GCS operations for testability.
type ObjectStore interface {
	Open(ctx context.Context, bucket, object string) (io.ReadCloser, error)
	OpenWriter(ctx context.Context, bucket, object string) (io.WriteCloser, error)
	Delete(ctx context.Context, bucket, object string) error
}

// Store implements ObjectStore backed by cloud.google.com/go/storage.
type Store struct {
	Client          *storage.Client
	ReadBufferSize  int
	UploadChunkSize int
}

// NewStore wraps a *storage.Client with streaming defaults.
func NewStore(client *storage.Client) *Store {
	return &Store{
		Client:          client,
		ReadBufferSize:  defaultReadBufferSize,
		UploadChunkSize: defaultUploadChunkSize,
	}
}

// Open opens a GCS object for streaming reads, transparently decompressing .gz.
func (s *Store) Open(ctx context.Context, bucket, object string) (io.ReadCloser, error) {
	r, err := s.Client.Bucket(bucket).Object(object).NewReader(ctx)
	if err != nil {
		if errors.Is(err, storage.ErrObjectNotExist) {
			return nil, fmt.Errorf("%w: gs://%s/%s", ingest.ErrLogNotFound, bucket, object)
		}
		return nil, fmt.Errorf("gcs open gs://%s/%s: %w", bucket, object, err)
	}
	bufSize := s.ReadBufferSize
	if bufSize <= 0 {
		bufSize = defaultReadBufferSize
	}
	br := bufio.NewReaderSize(r, bufSize)

	if strings.HasSuffix(strings.ToLower(object), ".gz") {
		if head, err := br.Peek(2); err == nil && head[0] == 0x1f && head[1] == 0x8b {
			gz, err := gzip.NewReader(br)
			if err != nil {
				_ = r.Close()
				return nil, fmt.Errorf("gzip open gs://%s/%s: %w", bucket, object, err)
			}
			return &multiCloser{Reader: gz, closers: []io.Closer{gz, r}}, nil
		}
	}
	return &bufferedReadCloser{Reader: br, Closer: r}, nil
}

// OpenWriter opens a streaming resumable GCS writer for a Parquet object.
func (s *Store) OpenWriter(ctx context.Context, bucket, object string) (io.WriteCloser, error) {
	w := s.Client.Bucket(bucket).Object(object).NewWriter(ctx)
	w.ContentType = "application/vnd.apache.parquet"
	chunkSize := s.UploadChunkSize
	if chunkSize <= 0 {
		chunkSize = defaultUploadChunkSize
	}
	w.ChunkSize = chunkSize
	return w, nil
}

// Delete removes a source object from GCS.
func (s *Store) Delete(ctx context.Context, bucket, object string) error {
	err := s.Client.Bucket(bucket).Object(object).Delete(ctx)
	if err != nil && !errors.Is(err, storage.ErrObjectNotExist) {
		return fmt.Errorf("gcs delete gs://%s/%s: %w", bucket, object, err)
	}
	return nil
}

// Sink adapts Store to cloud/sink.Sink for a target bucket and optional prefix.
type Sink struct {
	store  *Store
	bucket string
	prefix string
}

// OpenSink creates a GCS Sink using Application Default Credentials.
func OpenSink(ctx context.Context, bucket, prefix string) (*Sink, error) {
	if bucket == "" {
		return nil, errors.New("gs sink requires bucket name (gs://<bucket>[/<prefix>])")
	}
	client, err := storage.NewClient(ctx)
	if err != nil {
		return nil, fmt.Errorf("create gcs client: %w", err)
	}
	return &Sink{store: NewStore(client), bucket: bucket, prefix: prefix}, nil
}

func (g *Sink) Exists(ctx context.Context, key string) (bool, error) {
	fullKey := sink.JoinKey(g.prefix, key)
	_, err := g.store.Client.Bucket(g.bucket).Object(fullKey).Attrs(ctx)
	if err != nil {
		if errors.Is(err, storage.ErrObjectNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("gcs Attrs gs://%s/%s: %w", g.bucket, fullKey, err)
	}
	return true, nil
}

func (g *Sink) Write(ctx context.Context, key string, writeFn func(w io.Writer) error) error {
	writeCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	wc, err := g.OpenWriter(writeCtx, key)
	if err != nil {
		return err
	}
	if err := writeFn(wc); err != nil {
		cancel()
		_ = wc.Close()
		return err
	}
	return wc.Close()
}

func (g *Sink) OpenWriter(ctx context.Context, key string) (io.WriteCloser, error) {
	return g.store.OpenWriter(ctx, g.bucket, sink.JoinKey(g.prefix, key))
}

func (g *Sink) Close() error { return g.store.Client.Close() }

type bufferedReadCloser struct {
	*bufio.Reader
	io.Closer
}

type multiCloser struct {
	io.Reader
	closers []io.Closer
}

func (m *multiCloser) Close() error {
	var firstErr error
	for _, c := range m.closers {
		if err := c.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
