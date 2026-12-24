// Package ingest provides cloud-agnostic primitives for discovering database
// instances, classifying and tracking rotated log files, streaming conversion
// to Parquet, and writing outputs to object storage.
//
// Cloud-specific runners (AWS Lambda, future GCP/Azure serverless, or
// long-running Kubernetes workers) implement the Provider, StateStore, and
// Sink interfaces and reuse the rotation detection and streaming converter
// defined here.
package ingest

import "time"

// EngineFamily identifies which dblog parser family handles a database engine.
type EngineFamily string

const (
	EnginePostgres  EngineFamily = "postgres"
	EngineMariaDB   EngineFamily = "mariadb"
	EngineSQLServer EngineFamily = "sqlserver"
)

// RotationStyle describes how the database engine names rotated log files.
type RotationStyle string

const (
	// RotationTimestamped means each rotated file has a distinct timestamped
	// filename (e.g. error/postgresql.log.2026-12-23-22 or
	// general/mysql-general.log.2026-12-23.22).
	RotationTimestamped RotationStyle = "timestamped"

	// RotationRolling means the engine reuses a fixed set of numeric suffixes
	// on rotation (e.g. log/ERROR.1..log/ERROR.6 or audit/server_audit.log.01).
	// Output keys for rolling files include LastWritten to prevent overwrites.
	RotationRolling RotationStyle = "rolling"

	// RotationActiveOnly means the file is an always-active file that never
	// rotates under its own name (e.g. general/mysql-general.log).
	RotationActiveOnly RotationStyle = "active_only"
)

// FileStatus represents the lifecycle state of a tracked log file.
type FileStatus string

const (
	StatusTracking     FileStatus = "TRACKING"
	StatusPending      FileStatus = "PENDING"
	StatusIngested     FileStatus = "INGESTED"
	StatusSkippedEmpty FileStatus = "SKIPPED_EMPTY"
	StatusExpired      FileStatus = "EXPIRED"
)

// Instance describes a database server instance managed by a cloud provider
// or Kubernetes cluster.
type Instance struct {
	// Provider identifies the platform (e.g. "rds", "cloudsql", "azure", "k8s").
	Provider string `json:"provider"`
	// Account is the cloud account, project, or subscription identifier.
	Account string `json:"account"`
	// Region is the cloud region or cluster zone.
	Region string `json:"region"`
	// ID is the instance identifier (e.g. RDS DBInstanceIdentifier).
	ID string `json:"id"`
	// ARN is the globally unique resource identifier when available.
	ARN string `json:"arn,omitempty"`
	// Engine is the raw provider engine name (e.g. "aurora-postgresql", "mariadb").
	Engine string `json:"engine"`
	// EngineFamily is the normalized dblog parser family.
	EngineFamily EngineFamily `json:"engine_family"`
	// Tags holds optional provider tags/labels.
	Tags map[string]string `json:"tags,omitempty"`
}

// LogFile describes a single log file reported by a database instance.
type LogFile struct {
	// Path is the relative log file path reported by the provider
	// (e.g. "error/postgresql.log.2026-12-23-22").
	Path string `json:"path"`
	// Size is the file size in bytes.
	Size int64 `json:"size"`
	// LastWritten is the last modification timestamp in Unix milliseconds.
	LastWritten int64 `json:"last_written"`
}

// Classification describes how dblog should parse and track a LogFile.
type Classification struct {
	Supported     bool
	EngineFamily  EngineFamily
	Format        string        // e.g. "text", "csv", "json", "error", "general", "slow", "audit", "agent"
	RotationStyle RotationStyle
	// StreamKey groups files that belong to the same rotating stream so we can
	// tell when a newer file supersedes an older active file in that stream.
	StreamKey string
	// AlreadyRotated is true when the filename itself proves the file is a
	// rotated archive (e.g. mysql-general.log.2026-12-23.22, log/ERROR.1,
	// audit/server_audit.log.01), as opposed to a timestamped stream where the
	// newest file is still active (e.g. postgresql.log.2026-12-23-22).
	AlreadyRotated bool
}

// TrackedFile represents a persisted state record for a log file on an instance.
type TrackedFile struct {
	InstanceKey string     `json:"instance_key"`
	SortKey     string     `json:"sort_key"`
	Account     string     `json:"account"`
	Region      string     `json:"region"`
	InstanceID  string     `json:"instance_id"`
	InstanceARN string     `json:"instance_arn,omitempty"`
	Engine      string     `json:"engine"`
	EngineFamily EngineFamily `json:"engine_family"`
	LogFileName string     `json:"log_file_name"`
	Format      string     `json:"format"`
	Rotation    RotationStyle `json:"rotation"`
	Size        int64      `json:"size"`
	LastWritten int64      `json:"last_written"`
	Status      FileStatus `json:"status"`
	S3Key       string     `json:"s3_key,omitempty"`
	SHA256      string     `json:"sha256,omitempty"`
	Rows        int64      `json:"rows,omitempty"`
	FirstSeenAt time.Time  `json:"first_seen_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
	TTL         int64      `json:"ttl,omitempty"`
}

// ConvertResult summarizes a single streaming log-to-Parquet conversion.
type ConvertResult struct {
	Rows      int64
	Skipped   int64
	Repaired  int64
	BytesRead int64
	SHA256    string
	Empty     bool
}
