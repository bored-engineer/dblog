package ingest

import (
	"context"
	"errors"
	"io"
)

// ErrLogNotFound indicates that a log file is no longer available on the
// database instance (for example, it aged out of RDS retention before ingest).
var ErrLogNotFound = errors.New("log file not found")

// InstanceDiscoverer enumerates supported database instances for a scope
// (such as an account/region pair, a GCP project, or a Kubernetes namespace).
type InstanceDiscoverer interface {
	ListInstances(ctx context.Context) ([]Instance, error)
}

// LogSource lists and streams raw log files from a database instance.
type LogSource interface {
	ListLogFiles(ctx context.Context, inst Instance) ([]LogFile, error)
	OpenLogFile(ctx context.Context, inst Instance, path string) (io.ReadCloser, error)
}

// StateStore tracks observed log files per instance across polls and
// coordinates ingestion status transitions.
type StateStore interface {
	// ListTracked returns all currently tracked files for the given instance.
	ListTracked(ctx context.Context, inst Instance) ([]TrackedFile, error)
	// UpsertTracking records or updates a file that is still active.
	UpsertTracking(ctx context.Context, rec TrackedFile) error
	// MarkPending transitions a rotated file to PENDING (idempotently: must
	// not overwrite INGESTED, SKIPPED_EMPTY, or EXPIRED records).
	// Returns true if the record was newly marked PENDING.
	MarkPending(ctx context.Context, rec TrackedFile) (bool, error)
	// MarkCompleted updates a file to INGESTED, SKIPPED_EMPTY, or EXPIRED.
	MarkCompleted(ctx context.Context, rec TrackedFile) error
}

// Sink writes converted Parquet streams to durable object storage (S3, GCS,
// Azure Blob, or local disk).
type Sink interface {
	// Write streams bytes produced by writeFn to the given object key.
	// If writeFn returns an error, the upload must be aborted so partial
	// objects are not published.
	Write(ctx context.Context, key string, writeFn func(w io.Writer) error) error
}
