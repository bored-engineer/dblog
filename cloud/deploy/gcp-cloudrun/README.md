# dblog Serverless GCP Cloud Run v2 Ingestor

Receives **Eventarc** `google.cloud.storage.object.v1.finalized` CloudEvents whenever a Google Cloud Logging sink (organization, folder, or project level) writes an hourly sharded JSON log file to Cloud Storage, demultiplexes entries by `(project, region, instance)`, and streams Zstandard-compressed Parquet files to a destination GCS bucket.

## Why GCS Sink + Eventarc (instead of Pub/Sub)?

Cloud Logging Pub/Sub sinks emit one message per individual log entry, which would invoke Cloud Run per log line and produce tiny Parquet files. Cloud Logging's **Cloud Storage sink** batches log entries into hourly sharded NDJSON files (`<log_id>/YYYY/MM/DD/<HH:MM:SS>_<HH:MM:SS>_S0.json`), so Eventarc triggers Cloud Run once per finalized hourly shard.

## Output Layout

Each hourly GCS sink file (which in an org-level sink contains logs from many projects and instances) is demultiplexed into:

```text
[prefix/]<project>/<region>/<instance>/<original gcs object path>.parquet
```

For `cloudaudit.googleapis.com/data_access/...` objects, database audit events are separated by engine schema while non-DB Data Access audit events are dropped:
- PostgreSQL / AlloyDB `PgAuditEntry`: `<project>/<region>/<instance>/<object>.pgaudit.parquet`
- Cloud SQL MySQL `MysqlAuditEntry`: `<project>/<region>/<instance>/<object>.mysqlaudit.parquet`

## Supported Cloud Logging Streams

- `cloudsql.googleapis.com/postgres.log/*`
- `alloydb.googleapis.com/postgres.log/*`
- `cloudsql.googleapis.com/mysql.err/*`
- `cloudsql.googleapis.com/mysql-general.log/*`
- `cloudsql.googleapis.com/mysql-slow.log/*`
- `cloudsql.googleapis.com/sqlserver.err/*`
- `cloudsql.googleapis.com/sqlagent.out/*`
- `cloudaudit.googleapis.com/data_access/*` (`PgAuditEntry` and `MysqlAuditEntry`)

All other GCS object paths (including `.parquet` outputs and non-database logs) are ignored without downloading.

## Build & Deploy

### 1. Build and push the container image

Run from the repository root so the local `go.mod` replace directive resolves:

```sh
docker build -f serverless/gcp/Dockerfile \
  -t us-central1-docker.pkg.dev/YOUR_PROJECT/dblog/dblog-gcp:latest .
docker push us-central1-docker.pkg.dev/YOUR_PROJECT/dblog/dblog-gcp:latest
```

### 2. Deploy with Terraform

```hcl
module "dblog_gcp" {
  source = "./serverless/gcp/terraform"

  project_id      = "my-logging-project"
  region          = "us-central1"
  image           = "us-central1-docker.pkg.dev/my-logging-project/dblog/dblog-gcp:latest"
  organization_id = "123456789012" # Creates an org-wide Cloud Logging sink (include_children = true)
}
```

### Alternative: Manual `gcloud` Deployment

```sh
gcloud run deploy dblog-gcp-ingestor \
  --image=us-central1-docker.pkg.dev/YOUR_PROJECT/dblog/dblog-gcp:latest \
  --region=us-central1 \
  --ingress=internal \
  --no-allow-unauthenticated \
  --memory=2Gi --cpu=2 --timeout=900 --concurrency=4 \
  --set-env-vars="DBLOG_OUTPUT_BUCKET=YOUR_PARQUET_BUCKET"

gcloud eventarc triggers create dblog-gcs-finalized \
  --location=us-central1 \
  --destination-run-service=dblog-gcp-ingestor \
  --destination-run-region=us-central1 \
  --event-filters="type=google.cloud.storage.object.v1.finalized" \
  --event-filters="bucket=YOUR_RAW_LOGS_BUCKET" \
  --service-account="YOUR_EVENTARC_SA@YOUR_PROJECT.iam.gserviceaccount.com"
```
