# dblog Cloud Adapters, Serverless & Daemon Runtimes

This Go module (`github.com/bored-engineer/dblog/cloud`) contains all cloud provider adapters, streaming chunking primitives, and thin deployment entrypoints—keeping the root `github.com/bored-engineer/dblog` CLI and parser module completely free of cloud SDK dependencies.

## Layout

- **Shared cloud-agnostic packages**:
  - `sink/`: `Sink` interface, URI scheme registry (`s3://`, `gs://`, `azblob://`, `file://`), streaming `PipeWriteCloser`, and atomic local `file://` sink.
  - `checkpoint/`: Persistent TTL-pruned JSON checkpoint store (RDS rotation state, processed object keys, Kinesis/Event Hubs cursors).
  - `stream/`: Memory-bounded chunked Parquet `Accumulator` with post-commit ack/checkpoint callbacks.
- **Reusable per-cloud adapters** (no cross-cloud imports):
  - `aws/`: `awsclient` (Org/EC2/STS), `rds` (v19 SigV4 streaming downloader), `s3sink`, `state` (DynamoDB + Streams), `lambda` (Discover/Poll/Ingest), `runner` (RDS polling, Firehose HTTP, Kinesis Data Streams).
  - `gcp/`: `gcs` (ObjectStore + streaming `gs://` sink), `cloudrun` (Eventarc CloudEvent handler), `runner` (GCS polling, Pub/Sub pull streaming).
  - `azure/`: `blob` (Azure Blob Store + streaming `azblob://` sink), `sweeper` (`PT1H.json` Container Apps Job sweeper), `runner` (Blob polling, Event Hubs streaming).
- **Thin entrypoints (`cmd/`)** — Go's linker only compiles the cloud SDKs each binary imports:
  - `cmd/dblog-aws`: AWS Lambda (`provided.al2023`, `arm64`) — links AWS only.
  - `cmd/dblog-gcp`: GCP Cloud Run v2 — links GCP only.
  - `cmd/dblog-azure`: Azure Container Apps Job — links Azure only.
  - `cmd/dblog-daemon`: Long-lived multi-cloud Kubernetes/Docker daemon (any cloud source -> any cloud sink, batch polling + real-time streaming).
- **Infrastructure & Deployment (`deploy/`)**:
  - [deploy/aws-sam/](deploy/aws-sam/README.md): AWS SAM / SAR `template.yaml` + cross-account `member-role.yaml`.
  - [deploy/gcp-cloudrun/](deploy/gcp-cloudrun/README.md): Cloud Run v2 `Dockerfile` + Terraform.
  - [deploy/azure-containerapp/](deploy/azure-containerapp/README.md): Container Apps Job `Dockerfile` + Terraform.
  - [deploy/k8s/](deploy/k8s/README.md): Multi-cloud daemon `Dockerfile`, `config.example.yaml`, and Kubernetes Deployment/PVC/Service manifest.
