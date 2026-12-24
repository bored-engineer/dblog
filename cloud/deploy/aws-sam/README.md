# dblog Serverless AWS RDS Ingestor

Automatically discovers supported Amazon RDS and Amazon Aurora instances across AWS accounts and regions, tracks log rotations in DynamoDB, streams rotated log files via the **RDS v19 REST API**, converts them on-the-fly to Zstandard-compressed Parquet, and streams the Parquet output directly to Amazon S3.

## Output Layout

Parquet files are written to S3 partitioned by account, region, and DB instance identifier:

- **Timestamped log files** (PostgreSQL, Aurora PostgreSQL, MySQL/MariaDB hourly logs, Aurora MySQL sharded audit logs):
  ```text
  [prefix/]<account>/<region>/<instance>/<original file path>.parquet
  ```
- **Rolling numeric log files** (SQL Server `log/ERROR.1`, `log/SQLAGENT.1`, MySQL/MariaDB `audit/server_audit.log.01`):
  ```text
  [prefix/]<account>/<region>/<instance>/<original file path>.<lastWritten>.parquet
  ```

## Supported Engines

- **PostgreSQL & Aurora PostgreSQL**: text, `csvlog`, and `jsonlog`
- **MySQL, MariaDB & Aurora MySQL**: error, general, slow query, and audit logs
- **SQL Server**: error (`ERROR.N`) and SQL Agent (`SQLAGENT.N`) logs

Unsupported engines (Oracle, Db2) and internal/binary files (`RocksDB/*`, `mysqlUpgrade`, `*.xel`, `*.trc`, `instance/instance.log`) are automatically skipped.

## Architecture

1. **Discover Lambda** (EventBridge schedule): enumerates target AWS accounts (`self`, `explicit`, or `organization`) and regions (`self`, `explicit`, or `all`), enqueuing `(account, region)` tasks to an SQS queue.
2. **Poll Lambda** (SQS trigger): assumes the cross-account role for remote accounts, enumerates supported RDS instances (`DescribeDBInstances`), lists log files (`DescribeDBLogFiles`), detects rotated files, and marks newly rotated files `status = PENDING` in DynamoDB (with TTL matching RDS retention).
3. **Ingest Lambda** (DynamoDB Streams trigger, filtered to `status == PENDING`):
   - Partitioned by `PK = <account>#<region>#<instance>` so DynamoDB Streams natively serializes invocations per DB instance and never hits the same DB concurrently.
   - Streams the complete log file from `GET https://rds.<region>.amazonaws.com/v19/downloadCompleteLogFile/<instance>/<file>` (SigV4 signed).
   - Streams Parquet conversion through `io.Pipe` into an S3 multipart upload without buffering the file on disk.
   - Automatic retries, batch bisection, and DLQ on persistent failures.

## Deployment (AWS SAM / Serverless Application Repository)

### Single Account / Single Region

```sh
cd serverless/aws
sam build
sam deploy --guided
```

### Multi-Account / Organization-Wide

1. Deploy `member-role.yaml` into each target member account (for example via CloudFormation StackSets), passing the collector account ID and optional `ExternalId`.
2. Deploy `template.yaml` in the collector account with:
   - `AccountMode=organization` (or `AccountMode=explicit` + `AccountIds=111111111111,222222222222`)
   - `RegionMode=all` (or `RegionMode=explicit` + `Regions=us-east-1,us-west-2`)
   - `CrossAccountRoleName=dblog-rds-log-reader`
   - `CrossAccountExternalId=<matching-secret>` (optional)
