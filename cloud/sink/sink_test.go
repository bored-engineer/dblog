package sink_test

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/bored-engineer/dblog/cloud/sink"
)

func TestFileSinkAtomicWriteAndAbort(t *testing.T) {
	dir := t.TempDir()
	s, err := sink.Open(context.Background(), "file://"+dir)
	if err != nil {
		t.Fatalf("Open file sink failed: %v", err)
	}
	defer s.Close()

	key := "111/us-west-2/pg-1/error/test.parquet"
	if exists, err := s.Exists(context.Background(), key); err != nil || exists {
		t.Fatalf("expected Exists=false, got (%v, %v)", exists, err)
	}

	if err := s.Write(context.Background(), key, func(w io.Writer) error {
		_, err := io.WriteString(w, "parquet-data")
		return err
	}); err != nil {
		t.Fatalf("Write failed: %v", err)
	}

	if exists, err := s.Exists(context.Background(), key); err != nil || !exists {
		t.Fatalf("expected Exists=true, got (%v, %v)", exists, err)
	}
	b, err := os.ReadFile(filepath.Join(dir, key))
	if err != nil || string(b) != "parquet-data" {
		t.Fatalf("unexpected file contents: %q, %v", string(b), err)
	}

	// Aborted write must not leave destination file behind.
	failKey := "111/us-west-2/pg-1/error/fail.parquet"
	wantErr := errors.New("stream failed")
	if err := s.Write(context.Background(), failKey, func(w io.Writer) error {
		_, _ = io.WriteString(w, "partial")
		return wantErr
	}); !errors.Is(err, wantErr) {
		t.Fatalf("expected %v, got %v", wantErr, err)
	}
	if exists, _ := s.Exists(context.Background(), failKey); exists {
		t.Fatal("aborted write must not publish destination file")
	}
}
