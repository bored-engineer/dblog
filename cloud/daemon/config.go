// Package config loads YAML and environment configuration for the long-lived
// multi-cloud dblog daemon.
package daemon

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/bored-engineer/dblog/ingest"
	"gopkg.in/yaml.v3"
)

// Config is the top-level configuration for dblog-daemon.
type Config struct {
	// ListenAddr is the HTTP bind address for /healthz, /readyz, and /metrics.
	ListenAddr string `yaml:"listen_addr"`
	// StateFile is the path to an optional persistent JSON checkpoint file
	// (e.g. "/data/state.json" on a Kubernetes PVC).
	StateFile string `yaml:"state_file"`
	// StateTTL controls how long checkpoint entries are retained (default 30d).
	StateTTL Duration `yaml:"state_ttl"`
	// Sink is the destination URI for Parquet output:
	//   - s3://<bucket>[/<prefix>]
	//   - gs://<bucket>[/<prefix>]
	//   - azblob://<account>.blob.core.windows.net/<container>[/<prefix>]
	//   - file://<directory>
	Sink string `yaml:"sink"`
	// Partition is a preset name ("instance", "day", "hour", "hive", "org-day",
	// "org-hour", "account") or custom template (e.g. "dt={date}/hr={hour}/{account}/{file}").
	Partition string `yaml:"partition"`
	// Org is an optional organization/tenant label used when Partition contains {org}.
	Org string `yaml:"org"`
	// SkipInvalid skips malformed log entries instead of failing a file.
	SkipInvalid *bool `yaml:"skip_invalid"`
	// KeepRaw retains raw log text where supported.
	KeepRaw bool `yaml:"keep_raw"`

	// Sources lists one or more cloud log sources to poll concurrently.
	Sources []SourceConfig `yaml:"sources"`
}

// SourceConfig configures a single cloud source runner.
type SourceConfig struct {
	// Name is an optional human-readable label for logs and metrics.
	Name string `yaml:"name"`
	// Type must be one of:
	//   Poll sources:      "aws-rds", "gcp-gcs", "azure-blob"
	//   Streaming sources: "gcp-pubsub", "aws-firehose-http", "aws-kinesis", "azure-eventhubs"
	Type string `yaml:"type"`
	// PollInterval is how often this source polls (default 5m for AWS/GCP, 15m for Azure).
	PollInterval Duration `yaml:"poll_interval"`
	// Concurrency is the max concurrent file conversions for this source (default 4).
	Concurrency int `yaml:"concurrency"`
	// OutputPrefix overrides/appends a prefix under the sink for this source.
	OutputPrefix string `yaml:"output_prefix"`
	// Partition optionally overrides the top-level Partition template for this source.
	Partition string `yaml:"partition"`
	// Org optionally overrides the top-level Org label for this source.
	Org string `yaml:"org"`
	// Chunk configures Parquet chunking thresholds for streaming sources.
	Chunk *ChunkConfig `yaml:"chunk,omitempty"`

	// Poll source configs
	AWS   *AWSRDSConfig    `yaml:"aws,omitempty"`
	GCP   *GCPGCSConfig    `yaml:"gcp,omitempty"`
	Azure *AzureBlobConfig `yaml:"azure,omitempty"`

	// Streaming source configs
	PubSub    *GCPPubSubConfig       `yaml:"pubsub,omitempty"`
	Firehose  *AWSFirehoseHTTPConfig `yaml:"firehose,omitempty"`
	Kinesis   *AWSKinesisConfig      `yaml:"kinesis,omitempty"`
	EventHubs *AzureEventHubsConfig  `yaml:"eventhubs,omitempty"`
}

// ChunkConfig controls Parquet chunk sizing and flush windows for streaming sources.
type ChunkConfig struct {
	MaxBytes       int64    `yaml:"max_bytes"`        // default 64 MiB
	MaxRecords     int      `yaml:"max_records"`      // default 100000
	MaxAge         Duration `yaml:"max_age"`          // default 5m
	GlobalMaxBytes int64    `yaml:"global_max_bytes"` // default 512 MiB
}

// GCPPubSubConfig configures a GCP Pub/Sub pull subscription streaming source.
type GCPPubSubConfig struct {
	ProjectID              string `yaml:"project_id"`
	SubscriptionID         string `yaml:"subscription_id"`
	MaxOutstandingMessages int    `yaml:"max_outstanding_messages"`
}

// AWSFirehoseHTTPConfig configures an AWS Kinesis Data Firehose HTTP endpoint.
type AWSFirehoseHTTPConfig struct {
	Path       string `yaml:"path"`        // default "/firehose/<source-name>"
	AccessKey  string `yaml:"access_key"`  // optional X-Amz-Firehose-Access-Key
	Region     string `yaml:"region"`
	EngineHint string `yaml:"engine_hint"`
}

// AWSKinesisConfig configures an AWS Kinesis Data Streams shard consumer.
type AWSKinesisConfig struct {
	StreamName string   `yaml:"stream_name"`
	Region     string   `yaml:"region"`
	EngineHint string   `yaml:"engine_hint"`
	PollDelay  Duration `yaml:"poll_delay"`
}

// AzureEventHubsConfig configures an Azure Event Hubs consumer.
type AzureEventHubsConfig struct {
	FullyQualifiedNamespace string `yaml:"fully_qualified_namespace"`
	EventHubName            string `yaml:"event_hub_name"`
	ConsumerGroup           string `yaml:"consumer_group"` // default "$Default"
}

// AWSRDSConfig configures AWS RDS / Aurora log discovery and v19 streaming.
type AWSRDSConfig struct {
	AccountMode          string   `yaml:"account_mode"` // "self", "explicit", "organization"
	AccountIDs           []string `yaml:"account_ids"`
	ExcludeAccountIDs    []string `yaml:"exclude_account_ids"`
	CrossAccountRoleName string   `yaml:"cross_account_role_name"`
	CrossAccountExtID    string   `yaml:"cross_account_external_id"`
	Partition            string   `yaml:"partition"` // default "aws"
	RegionMode           string   `yaml:"region_mode"` // "self", "explicit", "all"
	Regions              []string `yaml:"regions"`
	InstanceTagFilter    string   `yaml:"instance_tag_filter"`
	QuietPeriod          Duration `yaml:"quiet_period"`    // default 65m
	ThrottleDelay        Duration `yaml:"throttle_delay"`  // default 500ms per DB
}

// GCPGCSConfig configures polling a Google Cloud Logging GCS sink bucket.
type GCPGCSConfig struct {
	Bucket       string `yaml:"bucket"`
	Prefix       string `yaml:"prefix"`
	DeleteSource bool   `yaml:"delete_source"`
}

// AzureBlobConfig configures polling an Azure Monitor Storage Account.
type AzureBlobConfig struct {
	AccountURL   string   `yaml:"account_url"` // e.g. https://<account>.blob.core.windows.net
	Containers   []string `yaml:"containers"`  // empty = all supported insights-logs-*
	GracePeriod  Duration `yaml:"grace_period"` // default 10m
	Lookback     Duration `yaml:"lookback"`     // 0 = full backfill
	DeleteSource bool     `yaml:"delete_source"`
}

// Duration is a time.Duration that unmarshals from YAML strings like "5m" or "24h".
type Duration struct {
	time.Duration
}

// UnmarshalYAML parses a Go duration string.
func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind != yaml.ScalarNode {
		return fmt.Errorf("duration must be a scalar string")
	}
	s := strings.TrimSpace(value.Value)
	if s == "" || s == "0" {
		d.Duration = 0
		return nil
	}
	parsed, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("parse duration %q: %w", s, err)
	}
	d.Duration = parsed
	return nil
}

// SkipInvalidEnabled returns SkipInvalid (defaulting to true).
func (c Config) SkipInvalidEnabled() bool {
	if c.SkipInvalid == nil {
		return true
	}
	return *c.SkipInvalid
}

// Load reads a YAML configuration file and applies defaults and env overrides.
func Load(path string) (Config, error) {
	var cfg Config
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return cfg, fmt.Errorf("read config %s: %w", path, err)
		}
		if err := yaml.Unmarshal(b, &cfg); err != nil {
			return cfg, fmt.Errorf("parse config %s: %w", path, err)
		}
	}

	if v := strings.TrimSpace(os.Getenv("DBLOG_LISTEN_ADDR")); v != "" {
		cfg.ListenAddr = v
	}
	if v := strings.TrimSpace(os.Getenv("DBLOG_STATE_FILE")); v != "" {
		cfg.StateFile = v
	}
	if v := strings.TrimSpace(os.Getenv("DBLOG_SINK")); v != "" {
		cfg.Sink = v
	}
	if v := strings.TrimSpace(os.Getenv("DBLOG_OUTPUT_PARTITION")); v != "" {
		cfg.Partition = v
	}
	if v := strings.TrimSpace(os.Getenv("DBLOG_ORG_NAME")); v != "" {
		cfg.Org = v
	}

	if cfg.ListenAddr == "" {
		cfg.ListenAddr = ":8080"
	}
	if cfg.StateTTL.Duration <= 0 {
		cfg.StateTTL.Duration = 30 * 24 * time.Hour
	}

	if err := cfg.Validate(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// Validate checks required fields and applies per-source defaults.
func (c *Config) Validate() error {
	if strings.TrimSpace(c.Sink) == "" {
		return fmt.Errorf("sink is required (s3://, gs://, azblob://, or file://)")
	}
	if _, err := ingest.ParsePartitionTemplate(c.Partition); err != nil {
		return fmt.Errorf("invalid partition: %w", err)
	}
	if len(c.Sources) == 0 {
		return fmt.Errorf("at least one source must be configured")
	}
	for i := range c.Sources {
		s := &c.Sources[i]
		if s.Partition == "" {
			s.Partition = c.Partition
		}
		if s.Org == "" {
			s.Org = c.Org
		}
		if _, err := ingest.ParsePartitionTemplate(s.Partition); err != nil {
			return fmt.Errorf("source %q: invalid partition: %w", s.Name, err)
		}
		s.Type = strings.ToLower(strings.TrimSpace(s.Type))
		if s.Name == "" {
			s.Name = fmt.Sprintf("%s-%d", s.Type, i)
		}
		if s.Concurrency <= 0 {
			s.Concurrency = 4
		}
		switch s.Type {
		case "aws-rds":
			if s.AWS == nil {
				s.AWS = &AWSRDSConfig{}
			}
			if s.PollInterval.Duration <= 0 {
				s.PollInterval.Duration = 5 * time.Minute
			}
			if s.AWS.AccountMode == "" {
				s.AWS.AccountMode = "self"
			}
			if s.AWS.RegionMode == "" {
				s.AWS.RegionMode = "self"
			}
			if s.AWS.Partition == "" {
				s.AWS.Partition = "aws"
			}
			if s.AWS.QuietPeriod.Duration <= 0 {
				s.AWS.QuietPeriod.Duration = 65 * time.Minute
			}
			if s.AWS.ThrottleDelay.Duration <= 0 {
				s.AWS.ThrottleDelay.Duration = 500 * time.Millisecond
			}
		case "gcp-gcs":
			if s.GCP == nil || strings.TrimSpace(s.GCP.Bucket) == "" {
				return fmt.Errorf("source %q (gcp-gcs): gcp.bucket is required", s.Name)
			}
			if s.PollInterval.Duration <= 0 {
				s.PollInterval.Duration = 5 * time.Minute
			}
		case "azure-blob":
			if s.Azure == nil || strings.TrimSpace(s.Azure.AccountURL) == "" {
				return fmt.Errorf("source %q (azure-blob): azure.account_url is required", s.Name)
			}
			if s.PollInterval.Duration <= 0 {
				s.PollInterval.Duration = 15 * time.Minute
			}
			if s.Azure.GracePeriod.Duration <= 0 {
				s.Azure.GracePeriod.Duration = 10 * time.Minute
			}
		case "gcp-pubsub":
			if s.PubSub == nil || strings.TrimSpace(s.PubSub.ProjectID) == "" || strings.TrimSpace(s.PubSub.SubscriptionID) == "" {
				return fmt.Errorf("source %q (gcp-pubsub): pubsub.project_id and pubsub.subscription_id are required", s.Name)
			}
		case "aws-firehose-http":
			if s.Firehose == nil {
				s.Firehose = &AWSFirehoseHTTPConfig{}
			}
		case "aws-kinesis":
			if s.Kinesis == nil || strings.TrimSpace(s.Kinesis.StreamName) == "" {
				return fmt.Errorf("source %q (aws-kinesis): kinesis.stream_name is required", s.Name)
			}
		case "azure-eventhubs":
			if s.EventHubs == nil || strings.TrimSpace(s.EventHubs.FullyQualifiedNamespace) == "" || strings.TrimSpace(s.EventHubs.EventHubName) == "" {
				return fmt.Errorf("source %q (azure-eventhubs): eventhubs.fully_qualified_namespace and eventhubs.event_hub_name are required", s.Name)
			}
		default:
			return fmt.Errorf("source %q: unsupported type %q", s.Name, s.Type)
		}
	}
	return nil
}

// IsStreaming reports whether SourceConfig is a continuous streaming source.
func (s SourceConfig) IsStreaming() bool {
	switch s.Type {
	case "gcp-pubsub", "aws-firehose-http", "aws-kinesis", "azure-eventhubs":
		return true
	default:
		return false
	}
}
