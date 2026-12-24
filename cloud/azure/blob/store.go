// Package blob implements streaming Azure Blob Storage operations and
// registers the "azblob://" URI scheme with cloud/sink.
package blob

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob"
	azblobtypes "github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/blob"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/bloberror"
	"github.com/bored-engineer/dblog/cloud/sink"
	"github.com/bored-engineer/dblog/ingest"
)

const (
	defaultReadBufferSize = 256 << 10
	defaultBlockSize      = 4 << 20
)

func init() {
	sink.Register("azblob", func(ctx context.Context, u *url.URL) (sink.Sink, error) {
		container, prefix, _ := strings.Cut(strings.Trim(u.Path, "/"), "/")
		return OpenSink(ctx, u.Host, container, strings.Trim(prefix, "/"))
	})
}

// Item describes a blob returned by ListBlobs.
type Item struct {
	Name string
	Size int64
}

// Store abstracts source and output Azure Blob Storage operations.
type Store interface {
	ListContainers(ctx context.Context) ([]string, error)
	ListBlobs(ctx context.Context, container string) ([]Item, error)
	Open(ctx context.Context, container, name string) (io.ReadCloser, error)
	Exists(ctx context.Context, container, name string) (bool, error)
	Write(ctx context.Context, container, name string, writeFn func(w io.Writer) error) error
	Delete(ctx context.Context, container, name string) error
}

// AzureStore implements Store backed by azblob.Client instances.
type AzureStore struct {
	SourceClient   *azblob.Client
	OutputClient   *azblob.Client
	ReadBufferSize int
	BlockSize      int64
}

// NewAzureStore creates an AzureStore. If outputClient is nil, sourceClient is
// used for both reads and writes.
func NewAzureStore(sourceClient, outputClient *azblob.Client) *AzureStore {
	if outputClient == nil {
		outputClient = sourceClient
	}
	return &AzureStore{
		SourceClient:   sourceClient,
		OutputClient:   outputClient,
		ReadBufferSize: defaultReadBufferSize,
		BlockSize:      defaultBlockSize,
	}
}

func (s *AzureStore) ListContainers(ctx context.Context) ([]string, error) {
	pager := s.SourceClient.NewListContainersPager(nil)
	var out []string
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("azure ListContainers: %w", err)
		}
		for _, c := range page.ContainerItems {
			if c.Name != nil {
				out = append(out, *c.Name)
			}
		}
	}
	return out, nil
}

func (s *AzureStore) ListBlobs(ctx context.Context, container string) ([]Item, error) {
	pager := s.SourceClient.NewListBlobsFlatPager(container, nil)
	var out []Item
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			if bloberror.HasCode(err, bloberror.ContainerNotFound) {
				return nil, nil
			}
			return nil, fmt.Errorf("azure ListBlobs (%s): %w", container, err)
		}
		for _, b := range page.Segment.BlobItems {
			if b.Name == nil {
				continue
			}
			var size int64
			if b.Properties != nil && b.Properties.ContentLength != nil {
				size = *b.Properties.ContentLength
			}
			out = append(out, Item{Name: *b.Name, Size: size})
		}
	}
	return out, nil
}

func (s *AzureStore) Open(ctx context.Context, container, name string) (io.ReadCloser, error) {
	resp, err := s.SourceClient.DownloadStream(ctx, container, name, nil)
	if err != nil {
		if bloberror.HasCode(err, bloberror.BlobNotFound, bloberror.ContainerNotFound) {
			return nil, fmt.Errorf("%w: %s/%s", ingest.ErrLogNotFound, container, name)
		}
		return nil, fmt.Errorf("azure DownloadStream (%s/%s): %w", container, name, err)
	}
	bufSize := s.ReadBufferSize
	if bufSize <= 0 {
		bufSize = defaultReadBufferSize
	}
	return &bufferedReadCloser{
		Reader: bufio.NewReaderSize(resp.Body, bufSize),
		Closer: resp.Body,
	}, nil
}

func (s *AzureStore) Exists(ctx context.Context, container, name string) (bool, error) {
	_, err := s.OutputClient.ServiceClient().NewContainerClient(container).NewBlobClient(name).GetProperties(ctx, nil)
	if err != nil {
		if bloberror.HasCode(err, bloberror.BlobNotFound, bloberror.ContainerNotFound) {
			return false, nil
		}
		return false, fmt.Errorf("azure GetProperties (%s/%s): %w", container, name, err)
	}
	return true, nil
}

func (s *AzureStore) Write(ctx context.Context, container, name string, writeFn func(w io.Writer) error) error {
	blockSize := s.BlockSize
	if blockSize <= 0 {
		blockSize = defaultBlockSize
	}
	pw := sink.NewPipeWriteCloser(ctx, func(uCtx context.Context, r io.Reader) error {
		_, err := s.OutputClient.UploadStream(uCtx, container, name, r, &azblob.UploadStreamOptions{
			BlockSize:   blockSize,
			Concurrency: 2,
			HTTPHeaders: &azblobtypes.HTTPHeaders{
				BlobContentType: to.Ptr("application/vnd.apache.parquet"),
			},
		})
		if err != nil {
			return fmt.Errorf("azure UploadStream (%s/%s): %w", container, name, err)
		}
		return nil
	})
	if err := writeFn(pw); err != nil {
		pw.Abort(err)
		return err
	}
	return pw.Close()
}

func (s *AzureStore) Delete(ctx context.Context, container, name string) error {
	_, err := s.SourceClient.DeleteBlob(ctx, container, name, nil)
	if err != nil && !bloberror.HasCode(err, bloberror.BlobNotFound) {
		return fmt.Errorf("azure DeleteBlob (%s/%s): %w", container, name, err)
	}
	return nil
}

// Sink adapts AzureStore to cloud/sink.Sink for a destination container + prefix.
type Sink struct {
	store     *AzureStore
	container string
	prefix    string
}

// OpenSink creates an Azure Blob Sink using DefaultAzureCredential.
func OpenSink(_ context.Context, host, container, prefix string) (*Sink, error) {
	if host == "" {
		return nil, errors.New("azblob sink requires host (azblob://<account>.blob.core.windows.net/<container>[/<prefix>])")
	}
	if container == "" {
		return nil, errors.New("azblob sink requires container name")
	}
	cred, err := azidentity.NewDefaultAzureCredential(nil)
	if err != nil {
		return nil, fmt.Errorf("azure default credential for azblob sink: %w", err)
	}
	client, err := azblob.NewClient("https://"+host, cred, nil)
	if err != nil {
		return nil, fmt.Errorf("create azblob client for %s: %w", host, err)
	}
	return &Sink{store: NewAzureStore(client, client), container: container, prefix: prefix}, nil
}

func (a *Sink) Exists(ctx context.Context, key string) (bool, error) {
	return a.store.Exists(ctx, a.container, sink.JoinKey(a.prefix, key))
}

func (a *Sink) Write(ctx context.Context, key string, writeFn func(w io.Writer) error) error {
	return a.store.Write(ctx, a.container, sink.JoinKey(a.prefix, key), writeFn)
}

func (a *Sink) OpenWriter(ctx context.Context, key string) (io.WriteCloser, error) {
	fullKey := sink.JoinKey(a.prefix, key)
	return sink.NewPipeWriteCloser(ctx, func(uCtx context.Context, r io.Reader) error {
		_, err := a.store.OutputClient.UploadStream(uCtx, a.container, fullKey, r, &azblob.UploadStreamOptions{
			BlockSize:   defaultBlockSize,
			Concurrency: 2,
			HTTPHeaders: &azblobtypes.HTTPHeaders{
				BlobContentType: to.Ptr("application/vnd.apache.parquet"),
			},
		})
		if err != nil {
			return fmt.Errorf("azblob upload %s/%s: %w", a.container, fullKey, err)
		}
		return nil
	}), nil
}

func (a *Sink) Close() error { return nil }

type bufferedReadCloser struct {
	*bufio.Reader
	io.Closer
}
