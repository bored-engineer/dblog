package stream

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/bored-engineer/dblog/ingest"
)

// PollStats summarizes one poll cycle of a polling source runner.
type PollStats struct {
	FilesIngested int64
	RowsIngested  int64
	FilesSkipped  int64
	FilesFailed   int64
}

// PollRunner is a periodic polling source (AWS RDS, GCP GCS, Azure Blob).
type PollRunner interface {
	Name() string
	Type() string
	PollInterval() time.Duration
	PollOnce(ctx context.Context) (PollStats, error)
	Close() error
}

// Runner is a long-lived real-time streaming source (Pub/Sub, Kinesis,
// Firehose HTTP, Event Hubs) that runs until ctx is cancelled.
type Runner interface {
	Name() string
	Type() string
	Run(ctx context.Context) error
	Close() error
}

// HTTPRegistrar is implemented by push-based streaming sources (such as AWS
// Kinesis Data Firehose HTTP Destination) that expose an HTTP handler on the
// daemon's HTTP server.
type HTTPRegistrar interface {
	RegisterHTTP(mux *http.ServeMux)
}

// MaybeGunzip decompresses payload if it starts with the gzip magic header.
func MaybeGunzip(payload []byte) ([]byte, error) {
	if len(payload) >= 2 && payload[0] == 0x1f && payload[1] == 0x8b {
		gz, err := gzip.NewReader(bytes.NewReader(payload))
		if err != nil {
			return nil, err
		}
		defer gz.Close()
		return io.ReadAll(gz)
	}
	return payload, nil
}

// cwSubscriptionEnvelope is the JSON payload delivered by CloudWatch Logs
// subscription filters to Kinesis Data Streams and Kinesis Data Firehose.
type cwSubscriptionEnvelope struct {
	MessageType string `json:"messageType"`
	Owner       string `json:"owner"`
	LogGroup    string `json:"logGroup"`
	LogStream   string `json:"logStream"`
}

func ClassifyCloudWatchRecord(raw []byte, region, engineHint string) (ChunkKey, bool) {
	var env cwSubscriptionEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return ChunkKey{}, false
	}
	if env.MessageType != "" && env.MessageType != "DATA_MESSAGE" {
		// Ignore CONTROL_MESSAGE handshakes.
		return ChunkKey{}, false
	}
	cls := ingest.ClassifyCloudWatchLogGroup(env.LogGroup, engineHint)
	if !cls.Supported {
		return ChunkKey{}, false
	}
	acct := env.Owner
	if acct == "" {
		acct = "unknown"
	}
	if region == "" {
		region = "unknown"
	}
	return ChunkKey{
		Cloud:        CloudWatch,
		Account:      acct,
		Region:       region,
		Instance:     cls.Instance,
		Stream:       cls.LogType,
		EngineFamily: cls.EngineFamily,
		Format:       cls.Format,
	}, true
}

// ClassifyGCPPubSubEntry inspects a single Cloud Logging LogEntry JSON message
// delivered via Pub/Sub and returns its ChunkKey.
func ClassifyGCPPubSubEntry(raw []byte) (ChunkKey, bool) {
	var entry struct {
		LogName  string          `json:"logName"`
		Resource json.RawMessage `json:"resource"`
		Proto    struct {
			Request struct {
				Type string `json:"@type"`
			} `json:"request"`
		} `json:"protoPayload"`
	}
	if err := json.Unmarshal(raw, &entry); err != nil {
		return ChunkKey{}, false
	}

	lowerLog := strings.ToLower(entry.LogName)
	var (
		fam        ingest.EngineFamily
		format     string
		streamName string
	)
	switch {
	case strings.Contains(lowerLog, "cloudsql.googleapis.com%2fpostgres.log"),
		strings.Contains(lowerLog, "alloydb.googleapis.com%2fpostgres.log"):
		fam, format, streamName = ingest.EnginePostgres, "text", "postgres.log"
	case strings.Contains(lowerLog, "cloudsql.googleapis.com%2fmysql.err"):
		fam, format, streamName = ingest.EngineMariaDB, "error", "mysql.err"
	case strings.Contains(lowerLog, "cloudsql.googleapis.com%2fmysql-general.log"):
		fam, format, streamName = ingest.EngineMariaDB, "general", "mysql-general.log"
	case strings.Contains(lowerLog, "cloudsql.googleapis.com%2fmysql-slow.log"):
		fam, format, streamName = ingest.EngineMariaDB, "slow", "mysql-slow.log"
	case strings.Contains(lowerLog, "cloudsql.googleapis.com%2fsqlserver.err"):
		fam, format, streamName = ingest.EngineSQLServer, "error", "sqlserver.err"
	case strings.Contains(lowerLog, "cloudsql.googleapis.com%2fsqlagent.out"):
		fam, format, streamName = ingest.EngineSQLServer, "agent", "sqlagent.out"
	case strings.Contains(lowerLog, "cloudaudit.googleapis.com%2fdata_access"):
		switch {
		case strings.HasSuffix(entry.Proto.Request.Type, ".PgAuditEntry"):
			fam, format, streamName = ingest.EnginePostgres, "text", "pgaudit"
		case strings.HasSuffix(entry.Proto.Request.Type, ".MysqlAuditEntry"):
			fam, format, streamName = ingest.EngineMariaDB, "audit", "mysqlaudit"
		default:
			return ChunkKey{}, false
		}
	default:
		return ChunkKey{}, false
	}

	attrs := ""
	if len(entry.Resource) > 0 {
		attrs = `{"resource":` + string(entry.Resource) + `}`
	}
	part := ingest.ExtractGCPPartition("", attrs)

	return ChunkKey{
		Cloud:        CloudLogging,
		Account:      part.Project,
		Region:       part.Region,
		Instance:     part.Instance,
		Stream:       streamName,
		EngineFamily: fam,
		Format:       format,
	}, true
}

// ClassifyAzureEventHubRecord classifies a single Azure Monitor JSON record
// from an Event Hub message's "records" array.
func ClassifyAzureEventHubRecord(raw []byte) (ChunkKey, bool) {
	var rec struct {
		Category   string `json:"category"`
		CategoryUp string `json:"Category"`
		ResourceID string `json:"resourceId"`
		ResIDUp    string `json:"ResourceId"`
	}
	if err := json.Unmarshal(raw, &rec); err != nil {
		return ChunkKey{}, false
	}
	cat := strings.ToLower(strings.TrimSpace(rec.Category))
	if cat == "" {
		cat = strings.ToLower(strings.TrimSpace(rec.CategoryUp))
	}
	var (
		fam    ingest.EngineFamily
		format string
		stream string
	)
	switch cat {
	case "postgresqllogs", "pgsqlserverlogs":
		fam, format, stream = ingest.EnginePostgres, "text", "insights-logs-postgresqllogs"
	case "mysqlslowlogs":
		fam, format, stream = ingest.EngineMariaDB, "slow", "insights-logs-mysqlslowlogs"
	case "mysqlauditlogs":
		fam, format, stream = ingest.EngineMariaDB, "audit", "insights-logs-mysqlauditlogs"
	case "errors", "azuresqlerrors", "sqlerrors":
		fam, format, stream = ingest.EngineSQLServer, "error", "insights-logs-errors"
	case "sqlsecurityauditevents":
		fam, format, stream = ingest.EngineSQLServer, "audit", "insights-logs-sqlsecurityauditevents"
	case "devopsoperationsaudit":
		fam, format, stream = ingest.EngineSQLServer, "audit", "insights-logs-devopsoperationsaudit"
	default:
		return ChunkKey{}, false
	}

	resID := rec.ResourceID
	if resID == "" {
		resID = rec.ResIDUp
	}
	// Reuse ClassifyAzureMonitorBlob's ARM resourceId parser.
	synthetic := "resourceId=" + resID + "/y=2000/m=01/d=01/h=00/m=00/PT1H.json"
	b := ingest.ClassifyAzureMonitorBlob(stream, synthetic)

	return ChunkKey{
		Cloud:        AzureMonitor,
		Account:      b.Subscription,
		Region:       b.ResourceGroup,
		Instance:     b.Instance,
		Stream:       stream,
		EngineFamily: fam,
		Format:       format,
	}, true
}
