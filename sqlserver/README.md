# SQL Server and Azure SQL logs

[Install dblog](../README.md#install)

## Usage

```sh
dblog sqlserver ./logs
dblog sqlserver --format error --timezone America/Chicago ./ERRORLOG.1
dblog mssql --cloud cloudwatch --format error ./s3-export
dblog azure-sql --cloud azure-monitor --format audit ./insights-logs-sqlsecurityauditevents
```

`dblog sqlserver` walks directories recursively, handles rotated filenames (`ERRORLOG.1`, `SQLAGENT.1`, dated suffixes, and `old`), decodes both UTF-16 (Windows) and UTF-8 (Linux and cloud exports), and detects gzip, Zstandard, bzip2, xz, and LZ4 by content (`.gz`, `.zst`, `.bz2`, `.xz`, `.lz4`). JSON files found in directories are sniffed to distinguish SQL Server audit exports from unrelated JSON files.

### Formats and outputs

Each input file writes one Parquet file beside the source (or under `--out` / `-o`, preserving relative paths) using a schema specific to the log type ([parquet/row.go](parquet/row.go)):

| Format | Recognized filenames | Output suffix |
| --- | --- | --- |
| `error` | `ERRORLOG`, `ERROR` (Amazon RDS), `errorlog.log`, `error.log`, `sqlserver.log`, `sqlserver-error.log`, `sqlserver_error.log`, `mssql.log`, `mssql-error.log`, `mssql_error.log`, `FDLAUNCHERRORLOG`, `fdlauncherrorlog.log`, `*.err` | `.sqlserver_error.parquet` |
| `agent` | `SQLAGENT.OUT`, `SQLAGENT.1`..`SQLAGENT.N`, `sqlagent.log`, `sqlserver-agent.log`, `sqlserver_agent.log`, `sqlserver-agent.out`, `sqlserver_agent.out`, `mssql-agent.log`, `mssql_agent.log`, `mssql-agent.out`, `mssql_agent.out` | `.sqlserver_agent.parquet` |
| `audit` | `audit.csv`, `sqlaudit.csv`, `sql_audit.csv`, `sqlserver-audit.csv`, `sqlserver_audit.csv`, `mssql-audit.csv`, `mssql_audit.csv`, `*.json`/`*.jsonl`/`*.ndjson` (`sys.fn_get_audit_file` exports) | `.sqlserver_audit.parquet` |

In `ERRORLOG`, SQL Server writes `Error: <number>, Severity: <severity>, State: <state>.` on a separate line right before the error message on the same `ProcessInfo`. The scanner folds the pair into a single record holding `error_number`, `severity`, `state`, and `message`. Standalone error headers (at EOF, followed by another header, or from a different source) are emitted as their own records. The one-line records of a trace flag 1222 deadlock graph are joined into one.

Every `.sqlserver_error.parquet` row also carries three optional nested struct columns when the English message matches:

- `logon` — authentication successes, login failures, and pre-login/SSPI handshake errors (`[CLIENT: ...]`)
- `backup` — database, differential, and transaction log backups and restores, LSN bounds, dump devices, throughput summaries, and backup/restore failures
- `event` — I/O stall warnings (833), I/O retries and errors (823/824/825), deadlock victims (1205) and trace flag 1222 deadlock graphs, database startup and recovery phases, database option changes, `DBCC CHECKDB` summaries, and `sp_configure` changes

Audit conversion reads JSON (JSONL, concatenated objects, or JSON arrays) and headered CSV exports of `sys.fn_get_audit_file` / `sys.fn_get_audit_file_v2` (both UTF-8 and UTF-16). Native binary `.sqlaudit` and `.xel` Extended Events container files are ignored during directory discovery; export them via `sys.fn_get_audit_file` or Azure Monitor diagnostic settings first.

Symbolic links found in directories are listed but not followed.

### Cloud logs

Pass `--cloud` with the service the logs were exported from, and `--format` with the log they hold.

```sh
aws logs filter-log-events --log-group-name /aws/rds/instance/mydb/error --output json > error.json
dblog sqlserver --cloud cloudwatch --format error error.json

gcloud logging read 'logName:"sqlserver.err"' --order=asc --format=json > error.json
dblog sqlserver --cloud cloud-logging --format error error.json

dblog sqlserver --cloud azure-monitor --format audit ./insights-logs-sqlsecurityauditevents
```

| `--cloud` | `--format` | Inputs |
| --- | --- | --- |
| `cloudwatch` | `error`, `agent`, `audit` | S3 files of a CloudWatch Logs export task; JSON output of `get-log-events` and `filter-log-events`; subscription filter messages, such as those Amazon Data Firehose delivers to S3 |
| `cloud-logging` | `error`, `agent` | Cloud Storage files of a log sink; JSON output of `gcloud logging read` and `entries.list` (`sqlserver.err` and `sqlagent.out`) |
| `azure-monitor` | `error`, `audit` | `PT1H.json` files of a diagnostic setting; Event Hubs messages; `AzureSQLErrors`, `SQLSecurityAuditEvents`, `DevOpsOperationsAudit`, and `AzureDiagnostics` rows as JSON objects, such as the output of `az monitor log-analytics query` |

In directories, JSON files are converted, as are S3 objects named by an export task (`000000.gz`) or Amazon Data Firehose with `--cloud cloudwatch`. Records of other streams or categories are skipped and counted. The `audit` log is the one the `SQLSERVER_AUDIT` option of Amazon RDS publishes.

SQL Server Audit times are UTC, so `--timezone` does not apply to them. `connection_id` is an upper-case GUID whatever the source.

Because an `Error: N, Severity: S, State: T.` header and its message line can arrive as consecutive events, export logs oldest first. Logs of several servers can be mixed.

An export task names every file `000000.gz` and its lines do not say which log they came from, so convert one log at a time, with a directory per log.

Records that other processes write in the middle of a deadlock graph follow it in the output.

#### Source columns

For logs exported from a log service, the optional struct column `source` holds what the service recorded besides the log text. It is null for other logs unless [flags](#flags) set it.

| Column | Contents |
| --- | --- |
| `source.service` | `cloudwatch`, `cloud-logging` or `azure-monitor` |
| `source.server` | The database server: the CloudWatch log stream, the `database_id` or `instance_id` label of the Google Cloud resource, or the Azure resource ID |
| `source.event_id` | The service's ID for the event |
| `source.timestamp` | The time the service gave the event |
| `source.ingestion_time` | The time the service received it |
| `source.attributes` | JSON object of the service's other fields, under their original names |

Flags set the service, server, and attributes of any input, such as plain log files:

```sh
dblog sqlserver --source-server sql-prod-01 --source-attribute env=prod ./logs
```

```sql
-- Failed logins by client IP
SELECT timestamp, error_number, state, logon.user, logon.reason, logon.client
FROM read_parquet('logs/**/*.sqlserver_error.parquet')
WHERE logon.event = 'failed';

-- I/O stall warnings and deadlocks
SELECT timestamp, spid, event.kind, event.file_path, event.occurrences, event.victim_spid, message
FROM read_parquet('logs/**/*.sqlserver_error.parquet')
WHERE event.kind IN ('io_stall', 'deadlock_victim', 'deadlock_graph');

-- Failed audited actions
SELECT timestamp, action_id, server_principal_name, database_name, client_ip, statement
FROM read_parquet('logs/**/*.sqlserver_audit.parquet')
WHERE NOT succeeded;
```

### Flags

- `--format` — `auto` (default), `error`, `agent`, `audit`
- `--cloud` — service the logs were exported from: `cloudwatch`, `cloud-logging`, `azure-monitor`
- `-o`, `--out` — output directory
- `--source-service`, `--source-server` — set the `source.service` and `source.server` columns
- `--source-attribute` — set a `key=value` pair in `source.attributes`; repeat for more
- `-j`, `--jobs` — number of parallel workers (default: `GOMAXPROCS`)
- `--timezone` — zone for error and agent log timestamps without an offset (IANA name, `Local`, `UTC`, or `±HH:MM`; default `UTC`). Repeated local times resolve to the first occurrence
- `--keep-raw` — retain the raw record text in the `raw` column (omitted by default)
- `--skip-invalid` — skip and count malformed cloud or audit records
- `--remove-source` — remove each source file after successful conversion. Files with skipped records, invalid UTF-8, invalid UTF-16, or unpaired JSON surrogates are kept, along with symbolic links and active files without a rotation or compression suffix (`ERRORLOG`, `SQLAGENT.OUT`)
- `--remove-active` — with `--remove-source`, remove active files too. Only use it once nothing is writing them
- `--keep-replaced` — preserve outputs whose source was rotated away or rewritten (`ERRORLOG.1.0123456789ab.sqlserver_error.parquet`)
- `--force` — rebuild existing outputs
- `--dry-run` — list planned outputs and ignored files without converting

## Go library

Import `github.com/bored-engineer/dblog/sqlserver`.

The `sqlserver` parser package and its `logon`, `backup`, and `event` subpackages have zero third-party dependencies (standard library only): `NewScanner` (`ErrorLog`, `AgentLog`), `NewAuditScanner`, `NewCloudWatchScanner`, `NewCloudLoggingScanner`, `NewAzureMonitorScanner`, and `NewAzureMonitorAuditScanner`. The `sqlserver/parquet` subpackage exports the Parquet row schemas (`ErrorRow`, `AgentRow`, `AuditRow`) and `parquet-go` writer options used by `dblog sqlserver`.

```go
s := sqlserver.NewScanner(r, sqlserver.ErrorLog)
for s.Scan() {
    if auth, ok := logon.Parse(s.Entry()); ok {
        fmt.Println(auth.Event, auth.User, auth.Client)
    }
}
return s.Err()
```

## Tests

```sh
go test ./...
```
