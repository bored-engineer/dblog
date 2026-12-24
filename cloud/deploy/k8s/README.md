# dblog Multi-Cloud Long-Lived Daemon

A single distroless Docker image (`dblog-daemon`) designed for Kubernetes or standalone Docker that continuously ingests database logs from **any cloud** and streams Zstandard-compressed Parquet output to **any cloud**.

## Supported Sources (Mix & Match)

### Batch / Polling Sources
- **`aws-rds`**: Enumerates AWS accounts (`self`, `explicit`, `organization`) and regions (`self`, `explicit`, `all`), assumes cross-account IAM roles, detects log rotations, and streams rotated logs via the **RDS v19 REST API** (serialized per DB instance with configurable throttling).
- **`gcp-gcs`**: Polls a Google Cloud Logging GCS sink bucket, demultiplexes hourly org-level NDJSON shards by `project/region/instance`, and splits mixed `cloudaudit.googleapis.com/data_access` files into `.pgaudit.parquet` and `.mysqlaudit.parquet`.
- **`azure-blob`**: Polls an Azure Storage Account receiving Azure Monitor Diagnostic Settings (`insights-logs-*`), waits for each hourly `PT1H.json` window to close plus a grace period, and streams completed hours to Parquet.

### Real-Time Chunked Streaming Sources
All streaming sources buffer incoming events per `(account/project, region, instance, stream)` partition and flush optimal-size Parquet files when hitting `chunk.max_bytes` (default 64 MiB), `chunk.max_records` (default 100k), `chunk.max_age` (default 5m), or `chunk.global_max_bytes` (default 512 MiB). Messages are acked / checkpoints advanced **strictly after** durable Parquet commit to the sink.

- **`gcp-pubsub`**: Pulls Cloud Logging `LogEntry` messages from a GCP Pub/Sub subscription and acks only after the Parquet chunk commits.
- **`aws-firehose-http`**: Exposes `POST /firehose/<name>` for AWS Kinesis Data Firehose HTTP Endpoint delivery (fed by CloudWatch Logs account subscription filters), auto-decompresses gzipped `DATA_MESSAGE` records, and converts each Firehose batch synchronously.
- **`aws-kinesis`**: Consumes CloudWatch Logs subscription filter records from AWS Kinesis Data Streams shards, persisting per-shard sequence checkpoints after Parquet commit.
- **`azure-eventhubs`**: Consumes Azure Monitor diagnostic JSON batches from Azure Event Hubs partitions, persisting per-partition sequence checkpoints after Parquet commit.

## Supported Output Sinks

Set `sink` in YAML (or `DBLOG_SINK`):
- **Amazon S3**: `s3://<bucket>[/<prefix>]`
- **Google Cloud Storage**: `gs://<bucket>[/<prefix>]`
- **Azure Blob Storage**: `azblob://<account>.blob.core.windows.net/<container>[/<prefix>]`
- **Local / NFS / PVC**: `file:///path/to/output`

## Build & Run

Build from the repository root so the local `go.mod` replace directive resolves:

```sh
docker build -f daemon/Dockerfile -t dblog-daemon .
```

Run locally with a YAML config (see [config.example.yaml](config.example.yaml)):

```sh
docker run --rm \
  -v $(pwd)/config.yaml:/etc/dblog/config.yaml:ro \
  -v $(pwd)/data:/data \
  -p 8080:8080 \
  dblog-daemon --config=/etc/dblog/config.yaml
```

Pass `--once` to execute a single poll cycle across all configured sources and exit (useful for Kubernetes `CronJob`s or smoke tests).

## Observability & Kubernetes

- `GET /healthz`: liveness probe
- `GET /readyz`: readiness probe
- `GET /metrics`: Prometheus counters (`dblog_poll_cycles_total`, `dblog_ingested_files_total`, `dblog_ingested_rows_total`, `dblog_skipped_files_total`, `dblog_failed_files_total`, `dblog_last_poll_timestamp_seconds`)
- See [deploy/k8s/deployment.yaml](deploy/k8s/deployment.yaml) for a ready-to-adapt Deployment, ConfigMap, PVC, and Service manifest (compatible with AWS IRSA / EKS Pod Identity, GKE Workload Identity, and AKS Workload Identity).
