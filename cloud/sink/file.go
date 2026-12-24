package sink

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
)

func init() {
	Register("file", func(_ context.Context, u *url.URL) (Sink, error) {
		dir := u.Path
		if u.Host != "" {
			dir = "/" + u.Host + u.Path
		}
		return OpenFile(dir)
	})
}

type fileSink struct {
	root string
}

// OpenFile creates a local filesystem Sink that writes Parquet files atomically.
func OpenFile(dir string) (Sink, error) {
	if dir == "" {
		return nil, errors.New("file sink requires a directory path (file:///path/to/dir)")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("mkdir file sink %s: %w", dir, err)
	}
	return &fileSink{root: dir}, nil
}

func (f *fileSink) fullPath(key string) string {
	return filepath.Join(f.root, filepath.FromSlash(JoinKey("", key)))
}

func (f *fileSink) Exists(_ context.Context, key string) (bool, error) {
	_, err := os.Stat(f.fullPath(key))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

func (f *fileSink) Write(ctx context.Context, key string, writeFn func(w io.Writer) error) error {
	wc, err := f.OpenWriter(ctx, key)
	if err != nil {
		return err
	}
	aw := wc.(*atomicFileWriter)
	if err := writeFn(aw); err != nil {
		aw.abort()
		return err
	}
	return aw.Close()
}

func (f *fileSink) OpenWriter(_ context.Context, key string) (io.WriteCloser, error) {
	dst := f.fullPath(key)
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".dblog-part-*.tmp")
	if err != nil {
		return nil, err
	}
	return &atomicFileWriter{tmp: tmp, dst: dst}, nil
}

func (f *fileSink) Close() error { return nil }

type atomicFileWriter struct {
	tmp    *os.File
	dst    string
	closed bool
}

func (a *atomicFileWriter) Write(p []byte) (int, error) { return a.tmp.Write(p) }

func (a *atomicFileWriter) abort() {
	if a.closed {
		return
	}
	a.closed = true
	name := a.tmp.Name()
	_ = a.tmp.Close()
	_ = os.Remove(name)
}

func (a *atomicFileWriter) Close() error {
	if a.closed {
		return nil
	}
	a.closed = true
	name := a.tmp.Name()
	if err := a.tmp.Sync(); err != nil {
		_ = a.tmp.Close()
		_ = os.Remove(name)
		return err
	}
	if err := a.tmp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Rename(name, a.dst); err != nil {
		_ = os.Remove(name)
		return err
	}
	return nil
}
