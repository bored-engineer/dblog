// Package sink provides the cloud-agnostic Sink interface, streaming pipe
// helpers, a local file:// sink, and a scheme registry so cloud provider
// packages (cloud/aws, cloud/gcp, cloud/azure) register their URI openers
// without forcing single-cloud binaries to link other cloud SDKs.
package sink

import (
	"context"
	"fmt"
	"io"
	"net/url"
	"path"
	"strings"
	"sync"
)

// Sink is the multi-cloud destination interface used by all cloud adapters and
// the long-lived daemon.
type Sink interface {
	// Exists checks whether key already exists in the destination store.
	Exists(ctx context.Context, key string) (bool, error)
	// Write streams Parquet bytes produced by writeFn to key. If writeFn fails,
	// any partial upload is aborted.
	Write(ctx context.Context, key string, writeFn func(w io.Writer) error) error
	// OpenWriter opens a streaming io.WriteCloser for key. Cancelling ctx
	// before Close aborts the upload.
	OpenWriter(ctx context.Context, key string) (io.WriteCloser, error)
	// Close releases underlying cloud client resources.
	Close() error
}

// Opener constructs a Sink from a parsed URI.
type Opener func(ctx context.Context, u *url.URL) (Sink, error)

var (
	regMu   sync.RWMutex
	openers = map[string]Opener{}
)

// Register associates a URI scheme (e.g. "s3", "gs", "azblob") with an Opener.
func Register(scheme string, fn Opener) {
	regMu.Lock()
	openers[strings.ToLower(scheme)] = fn
	regMu.Unlock()
}

// Open constructs a Sink from a URI (s3://, gs://, azblob://, or file://).
func Open(ctx context.Context, rawURI string) (Sink, error) {
	u, err := url.Parse(strings.TrimSpace(rawURI))
	if err != nil {
		return nil, fmt.Errorf("parse sink uri %q: %w", rawURI, err)
	}
	scheme := strings.ToLower(u.Scheme)
	regMu.RLock()
	fn, ok := openers[scheme]
	regMu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("unsupported sink scheme %q (expected s3, gs, azblob, or file)", u.Scheme)
	}
	return fn(ctx, u)
}

// JoinKey normalizes and joins an optional prefix with key.
func JoinKey(prefix, key string) string {
	key = strings.TrimPrefix(path.Clean("/"+key), "/")
	if p := strings.Trim(prefix, "/"); p != "" {
		return p + "/" + key
	}
	return key
}

// PipeWriteCloser adapts a streaming reader-consuming uploader into an
// io.WriteCloser that aborts the upload if its context is cancelled.
type PipeWriteCloser struct {
	PW     *io.PipeWriter
	Cancel context.CancelFunc
	Done   <-chan error
}

// NewPipeWriteCloser starts fn in a goroutine reading from an io.Pipe.
func NewPipeWriteCloser(ctx context.Context, fn func(ctx context.Context, r io.Reader) error) *PipeWriteCloser {
	uploadCtx, cancel := context.WithCancel(ctx)
	pr, pw := io.Pipe()
	done := make(chan error, 1)
	go func() {
		err := fn(uploadCtx, pr)
		_ = pr.CloseWithError(err)
		done <- err
	}()
	return &PipeWriteCloser{PW: pw, Cancel: cancel, Done: done}
}

func (p *PipeWriteCloser) Write(b []byte) (int, error) {
	return p.PW.Write(b)
}

func (p *PipeWriteCloser) Abort(err error) {
	p.Cancel()
	_ = p.PW.CloseWithError(err)
	<-p.Done
}

func (p *PipeWriteCloser) Close() error {
	closeErr := p.PW.Close()
	uploadErr := <-p.Done
	p.Cancel()
	if closeErr != nil {
		return closeErr
	}
	return uploadErr
}
