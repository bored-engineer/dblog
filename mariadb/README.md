# MariaDB and MySQL logs

[Install dblog](../README.md#install)

## Usage

```sh
dblog mariadb ./logs
dblog mariadb --format slow --timezone America/New_York ./slow.log
dblog mariadb --format json -o ./parquet - < error.json
```

`dblog mariadb` walks directories recursively, handles rotated filenames (numbered, dated, `old`, and audit logs with an embedded rotation time), and detects gzip, Zstandard, bzip2, xz, and LZ4 by content (`.gz`, `.zst`, `.bz2`, `.xz`, `.lz4`). JSON files are sniffed (in directories, or with `--format auto`) to distinguish MySQL error logs, MySQL Enterprise/Percona audit logs, and unrelated JSON files.

### Formats and outputs

Each input file writes one Parquet file beside the source (or under `--out` / `-o`, preserving relative paths) using a schema specific to the log type ([parquet/row.go](parquet/row.go)):

| Format | Recognized filenames | Output suffix |
| --- | --- | --- |
| `error` | `mysql-error.log`, `mysql_error.log`, `mysql-error-running.log`, `error.log`, `mysqld.log`, `mariadb.log`, `mariadbd.log`, `*.err` | `.mysql_error.parquet` |
| `json` | `*.json`, `*.jsonl`, `*.ndjson` (`log_sink_json`) | `.mysql_error.parquet` |
| `general` | `mysql-general.log`, `mysql_general.log`, `general.log`, `mysql.log` | `.mysql_general.parquet` |
| `slow` | `mysql-slowquery.log`, `mysql-slow.log`, `mysql_slow.log`, `slow-query.log`, `slow_query.log`, `slowquery.log`, `slow.log`, `*-slow.log` | `.mysql_slow.parquet` |
| `audit` | `server_audit.log`, `audit.log`, `mysql-audit.log`, `audit_filter.log`, `audit.csv`, `audit_log.csv`, `audit_filter.xml`, `audit_log.xml`, `audit.xml`, `*.json`/`*.jsonl`/`*.ndjson` (audit events) | `.mysql_audit.parquet` |

Audit conversion supports MariaDB `server_audit` (CSV and JSON), RDS/Aurora audit CSV, MySQL Enterprise `audit_log`/`audit_log_filter` (JSON and XML), and Percona `audit_log`/`audit_log_filter` (JSON and XML) and `audit_log` CSV. `server_audit` and Percona records sent to syslog under their default identifiers are read too, one record per line. Other programs' lines count as skipped, so mixed syslog files are kept. `server_audit` leaves the time to syslog, so the scanner assigns a missing year by choosing the latest matching date no later than 24 hours after the file's modification time. Files the server is still writing, without a closing `]` or `</AUDIT>`, are accepted. For table access events, `object` is the table and `query` is the SQL text. `priv_user` (Percona) and `login_user` (MySQL Enterprise) record identities that can differ from `username`. Percona's combined `priv_user[user] @ host [ip]` form is split into those columns, so `username` is the same in connection and query events. MariaDB table events end with a comma and have no return code, which is stored as 0, so commas and numbers before that comma belong to the table name. `server_audit` writes user names without quotes or escapes, and any client can choose one with a failed login. The parser finds the fields after the username from the end of connection records, so commas in a username do not break or forge them. SQL text is never searched for those fields. A server crash report becomes its own `ERROR` record in the error log.

Slow logs support MySQL's [short format](https://github.com/mysql/mysql-server/blob/8.4/sql/log.cc#L658-L688). When both the time and user headers are absent, the scanner uses the query counters to find record boundaries and `SET timestamp` for the statement start time. If the server omits a repeated `use`, the scanner carries the database forward only across consecutive entries with the same nonempty thread ID and matching user/host. An explicit empty `Schema` or a restart banner clears it. Counters without a column of their own are kept as a JSON object in `extra`.

Symbolic links found in directories are listed but not followed.

### Forged records

Clients choose SQL text and user names, and these logs do not escape all of them. Do not rely on the following records as evidence without checking them.

- **General and slow logs:** SQL text with newlines can hold lines that look like the start of another record. The parser then returns a record that no server wrote, and cuts the real one short.
- **`server_audit` and Aurora audit logs:** user names are written without quotes or escapes. Connection records are read correctly even when a user name imitates the fields after it, as any client can try with a failed login. A statement or table record of an account with such a name can be misread. Creating that account needs the privilege to do so.

The audit log is not affected by newlines in SQL text, so use it rather than the general or slow log for security questions.

### Cloud logs

Pass `--cloud` with the service the logs were exported from, and `--format` with the log they hold.

```sh
aws logs filter-log-events --log-group-name /aws/rds/instance/mydb/slowquery --output json > slow.json
dblog mariadb --cloud cloudwatch --format slow slow.json

gcloud logging read 'logName:"mysql.err"' --order=asc --format=json > error.json
dblog mariadb --cloud cloud-logging --format error error.json

dblog mariadb --cloud azure-monitor --format audit ./insights-logs-mysqlauditlogs
```

| `--cloud` | `--format` | Inputs |
| --- | --- | --- |
| `cloudwatch` | `error`, `general`, `slow`, `audit` | S3 files of a CloudWatch Logs export task; JSON output of `get-log-events` and `filter-log-events`; subscription filter messages, such as those Amazon Data Firehose delivers to S3 |
| `cloud-logging` | `error`, `general`, `slow`, `audit` | Cloud Storage files of a log sink; JSON output of `gcloud logging read` and `entries.list`. Audit events are the `MysqlAuditEntry` records in Data Access audit logs |
| `azure-monitor` | `slow`, `audit` | `PT1H.json` files of a diagnostic setting; Event Hubs messages; `MySQLSlowLogs`, `MySQLAuditLogs` and `AzureDiagnostics` rows as JSON objects, such as the output of `az monitor log-analytics query` |

In directories, files with the JSON names above are converted, as are S3 objects named by an export task (`000000.gz`) or Amazon Data Firehose with `--cloud cloudwatch`. Records of other logs are skipped and counted. `--format error` also reads the `iam-db-auth-error` log of RDS and Aurora.

A record can take up several events, and take its time or database from the one before, so export logs oldest first. Logs of several servers can be mixed.

CloudWatch Logs holds about 256 KiB of text in an event, and RDS publishes a longer entry as several events with the same time. They are joined. An entry that ends just short of that size is told apart from a cut one by the time of the next event, so two entries of the same millisecond can be read as one.

An export task names every file `000000.gz` and its lines do not say which log they came from, so convert one log at a time, with a directory per log.

Azure exports parsed fields instead of log text. `timestamp` is the time a slow query started, where MySQL's own log has the time it ended. It truncates SQL text to 2,048 characters. For Google Cloud audit events, `operation` is the SQL command, `object` the statement, and `extra_fields` the tables it used.

#### Source columns

For logs exported from a log service, the optional struct column `source` holds what the service recorded besides the log text. It is null for other logs unless [flags](#flags) set it.

| Column | Contents |
| --- | --- |
| `source.service` | `cloudwatch`, `cloud-logging` or `azure-monitor` |
| `source.server` | The database server: the CloudWatch log stream, the `database_id` or `instance_id` label of the Google Cloud resource, or the Azure resource ID |
| `source.event_id` | The service's ID for the event |
| `source.timestamp` | The time the service gave the event |
| `source.ingestion_time` | The time the service received it |
| `source.attributes` | JSON object of the service's other fields, under their original names, such as the log group, resource labels or category |

MariaDB leaves the time out of general log lines that share it with the line before. In CloudWatch logs, a record with no earlier line to take it from has the time of its event.

A record made up of several events has the values of the first one. Fields that are missing or empty in the export are left out, as are page tokens. The files of a CloudWatch Logs export task hold only the timestamp; `log_file` has their path, which includes the log stream. In CloudWatch and Google Cloud API responses, fields that follow the list of events are not read.

Flags set the service, server and attributes of any input, such as plain log files:

```sh
dblog mariadb --source-server orders-db --source-attribute env=prod ./logs
```

They apply to every record of the run and replace values from the input. Attributes with other keys are kept. With `--remove-source`, the replaced values are gone once the source is removed. Rerunning with other values rebuilds the output.

```sql
-- Slowest queries
SELECT timestamp, user_host, database, query_time_us, message
FROM read_parquet('logs/**/*.mysql_slow.parquet')
ORDER BY query_time_us DESC
LIMIT 20;

-- Audit events
SELECT timestamp, username, operation, database, object
FROM read_parquet('logs/**/*.mysql_audit.parquet')
WHERE return_code != 0;
```

### Flags

- `--format` — `auto` (default), `error`, `json`, `general`, `slow`, `audit`
- `--cloud` — service the logs were exported from: `cloudwatch`, `cloud-logging`, `azure-monitor`
- `-o`, `--out` — output directory
- `--source-service`, `--source-server` — set the `source.service` and `source.server` columns
- `--source-attribute` — set a `key=value` pair in `source.attributes`; repeat for more
- `-j`, `--jobs` — number of parallel workers (default: `GOMAXPROCS`)
- `--timezone` — zone for timestamps without an offset (IANA name, `Local`, `UTC`, or `±HH:MM`; default `UTC`). MySQL Enterprise JSON audit timestamps are always UTC. Repeated local times resolve to the first occurrence. Times skipped by a clock change and invalid numeric offsets follow the same rules as other malformed timestamps
- `--keep-raw` — retain the raw record text in the `raw` column (omitted by default)
- `--skip-invalid` — skip and count malformed JSON or audit records
- `--remove-source` — remove each source file after successful conversion. Files with skipped records, invalid UTF-8, unpaired JSON surrogates, or repaired XML characters are kept. So are changed inputs and symbolic links, along with files without a rotation or compression suffix (`error.log`, `audit.log`), which a server may still be writing
- `--remove-active` — with `--remove-source`, remove those files too. Only use it once nothing is writing them
- `--keep-replaced` — preserve outputs whose source was rotated away or rewritten (see below)
- `--force` — rebuild existing outputs
- `--dry-run` — list planned outputs and ignored files without converting

With `--format FORMAT -`, stdin is written to `stdin.<suffix>`. Reruns skip files whose SHA-256 digest and conversion flags match the existing Parquet footer. Yearless syslog records also depend on the source modification time. Before deleting a source, the converter rebuilds the output even if its footer matches.

In auto mode, the converter keeps ambiguous JSON sources. Every error event needs an error identifier or both a timestamp and priority. For audit events the converter looks for a Percona `audit_record` envelope, a MariaDB `connectionid`, or both `id` and `connection_id` alongside the event and class. Use `--format json` or `--format audit` on known logs to override the corresponding check.

Only remove closed logs. A writer can append between the final file check and deletion. Keep the source if you need a byte-for-byte archive, since the parser normalizes line endings and omits unrecognized fields.

Empty or banner-only inputs are skipped and never overwrite existing outputs.

When rebuilding a complete archive from the same or an extended source, the converter refuses to replace it if the new conversion skips records or repairs invalid characters. Choose a different `--out` directory to inspect the partial result. Use `--force` only if you intend to replace the archive.

By default an output mirrors the file now at its source path, so when numbered rotation renames logs, the outputs follow. With `--keep-replaced`, `--remove-source` or stdin, an output whose source no longer starts with the bytes it was converted from is first preserved under a name that includes that source's digest, such as `error.log.1.0123456789ab.mysql_error.parquet`. Outputs written with `--remove-source` or from stdin are preserved this way on later runs whatever their flags. If the archive path already exists, conversion stops unless it holds an identical copy. Globs like `*.mysql_error.parquet` include the preserved files. When querying outputs from different versions together, use DuckDB's `union_by_name=true`. Invalid UTF-8 bytes are replaced with U+FFFD.

## Go library

Import `github.com/bored-engineer/dblog/mariadb`.

The `mariadb` parser package has zero third-party dependencies (standard library only): `NewScanner` (`ErrorLog`, `GeneralLog`, `SlowLog`, `JSONLog`), `NewAuditScanner`, and their cloud counterparts `NewCloudWatchScanner`, `NewCloudLoggingScanner`, `NewAzureMonitorScanner`, `NewCloudWatchAuditScanner`, `NewCloudLoggingAuditScanner` and `NewAzureMonitorAuditScanner`. The `mariadb/parquet` subpackage exports the Parquet row schemas (`ErrorRow`, `GeneralRow`, `SlowRow`, `AuditRow`) and `parquet-go` writer options used by `dblog mariadb`.

```go
s := mariadb.NewScanner(r, mariadb.SlowLog)
for s.Scan() {
    e := s.Entry()
    if e.QueryTimeUS != nil {
        fmt.Println(e.Timestamp, *e.QueryTimeUS, e.Message)
    }
}
return s.Err()
```

## Tests

```sh
go test ./...
```

Tests run against captured MySQL 8.4 and MariaDB 11.4 logs, including MariaDB `server_audit` ([testdata/generate.sh](testdata/generate.sh)), and MySQL 5.7, `log_sink_json`, crash report and Percona 8.0 and 8.4 audit and slow logs ([testdata/generate_extra.sh](testdata/generate_extra.sh)). MySQL Enterprise audit, RDS and Aurora are tested against hand-written samples.
