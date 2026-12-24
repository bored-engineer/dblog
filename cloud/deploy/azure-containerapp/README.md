# dblog Serverless Azure Container Apps Job Ingestor

Runs as a scheduled **Azure Container Apps Job** (authenticated via User-Assigned Managed Identity) that sweeps completed hourly `PT1H.json` diagnostic blobs written by Azure Monitor Diagnostic Settings into an Azure Storage Account, converts them on-the-fly to Zstandard-compressed Parquet, and streams the output directly to an output Blob container.

## Why a Scheduled Container Apps Job?

Azure Monitor Diagnostic Settings archive database logs into hourly `PT1H.json` blobs and continue appending to the active hour's blob until the hour ends. Triggering immediately on Event Grid `Microsoft.Storage.BlobCreated` would read incomplete data from minute 1 of the hour.

A scheduled Container Apps Job (default: `15 * * * *`, 15 minutes past every hour):
- Parses `y=YYYY/m=MM/d=DD/h=HH/m=00/PT1H.json` and only ingests blobs whose hour has elapsed plus a configurable grace period (default 10 minutes).
- Checks whether the destination Parquet blob already exists for idempotency—no external state database required, and missed hours are automatically backfilled.
- Scales to zero between runs and uses pure Entra ID Managed Identity RBAC (`Storage Blob Data Reader` / `Storage Blob Data Contributor`, no storage account keys).

## Output Layout

```text
[prefix/]<subscription>/<resource-group>/<instance>/<container>/<blob-path>.parquet
```

## Supported Azure Monitor Containers

- `insights-logs-postgresqllogs` (Azure Database for PostgreSQL)
- `insights-logs-mysqlslowlogs` (Azure Database for MySQL slow query log)
- `insights-logs-mysqlauditlogs` (Azure Database for MySQL audit log)
- `insights-logs-errors` (Azure SQL Database / Managed Instance errors)
- `insights-logs-sqlsecurityauditevents` (Azure SQL Security Audit)
- `insights-logs-devopsoperationsaudit` (Azure SQL DevOps Operations Audit)

## Build & Deploy

### 1. Build and push the container image

Run from the repository root so the local `go.mod` replace directive resolves:

```sh
docker build -f serverless/azure/Dockerfile \
  -t myacr.azurecr.io/dblog-azure:latest .
docker push myacr.azurecr.io/dblog-azure:latest
```

### 2. Deploy with Terraform

```hcl
module "dblog_azure" {
  source = "./serverless/azure/terraform"

  resource_group_name         = "rg-dblog-logging"
  location                    = "eastus"
  image                       = "myacr.azurecr.io/dblog-azure:latest"
  source_storage_account_id   = "/subscriptions/.../resourceGroups/.../providers/Microsoft.Storage/storageAccounts/rawdiaglogs"
  source_storage_account_url  = "https://rawdiaglogs.blob.core.windows.net"
  output_storage_account_name = "dblogparquetoutput01"
}
```
