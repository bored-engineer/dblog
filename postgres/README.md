# PostgreSQL logs

[Install dblog](../README.md#install)

## Usage

```sh
dblog postgres ./logs
dblog postgres --format csv ./export
dblog postgres --format json -o ./parquet - < db.json
dblog postgres --prefix '%t [%p]: [%l-1] user=%u,db=%d ' ./postgresql.log
```

`dblog postgres` walks directories recursively, handles rotated filenames (e.g. `db.csv.1.gz`, `postgresql.log-20260718`, `db.log.old`), and detects gzip, Zstandard, bzip2, xz, and LZ4 by content (`.gz`, `.zst`, `.bz2`, `.xz`, `.lz4`). Files in a directory with unrecognized names are counted and reported. The converter reports recognized log symlinks found inside directories and follows them only when you pass them explicitly. Scanners skip leading NUL padding left by log rotation before checking for a UTF-8 BOM.

| Format | Recognized filenames |
| --- | --- |
| `text` | `*.log`, `*.txt`, `postgresql.log.*` |
| `csv` | `*.csv`, `*.csvlog`, `postgresql.csv.*` |
| `json` | `*.json`, `*.jsonlog`, `*.jsonl`, `*.ndjson`, `postgresql.json.*` |
| `syslog` | same as `text`, only with `--format syslog` |
| `cloudwatch` | same as `json`, and S3 objects named by an export task (`000000.gz`) or Amazon Data Firehose, only with `--format cloudwatch` |
| `cloud-logging`, `azure-monitor`, `cloudnativepg` | same as `json`, only with the matching `--format` |

`syslog` reads files written with `log_destination = 'syslog'`. It needs `syslog_sequence_numbers = on` (the default) and a `log_line_prefix` with a timestamp. With `syslog_split_messages = off`, the daemon must escape newlines as `#012`, as rsyslog does by default. Lines of other programs are skipped. A gap or duplicate in the chunks of an open message fails conversion. The scanner waits up to 1,000 intervening lines for more chunks. If an unfinished message blocks more than 2,000 queued messages or 128 MiB of buffered text including host, process and sequence identifiers, conversion fails. With `--skip-invalid`, the whole damaged message is dropped. A missing final chunk cannot be detected from the numbering alone.

### Cloud logs

Each service has a format of its own. Pass it with `--format`, as these files are never detected.

```sh
aws logs filter-log-events --log-group-name /aws/rds/instance/mydb/postgresql --output json > events.json
dblog postgres --format cloudwatch events.json

gcloud logging read 'logName:"postgres.log"' --order=asc --format=json > entries.json
dblog postgres --format cloud-logging entries.json

dblog postgres --format azure-monitor ./insights-logs-postgresqllogs
```

| Format | Inputs |
| --- | --- |
| `cloudwatch` | S3 files of a CloudWatch Logs export task; JSON output of `get-log-events` and `filter-log-events`; subscription filter messages, such as those Amazon Data Firehose delivers to S3 |
| `cloud-logging` | Cloud Storage files of a log sink; JSON output of `gcloud logging read` and `entries.list`. Reads Cloud SQL and AlloyDB `postgres.log` entries, and pgAudit events from Data Access audit logs |
| `azure-monitor` | `PT1H.json` files of a diagnostic setting; Event Hubs messages; `PGSQLServerLogs` and `AzureDiagnostics` rows as JSON objects, such as the output of `az monitor log-analytics query` |
| `cloudnativepg` | CloudNativePG container logs |

JSON objects can follow one another, with or without newlines, or be elements of an array. Records that hold no PostgreSQL entry are skipped. Malformed records fail conversion unless you pass `--skip-invalid`.

Services store the `DETAIL`, `HINT`, `CONTEXT` and `STATEMENT` lines of an entry as separate records. They are folded into the entry when they follow it, so export logs oldest first. In other orders, such as the default of `gcloud logging read`, they can become rows of their own.

If Amazon Data Firehose extracts the messages before delivery, no envelope is left: use `--format text`.

Google Cloud splits long entries into chunks, which are joined in any order. If some are missing from a file, the others are skipped and counted. pgAudit events in Data Access audit logs have no process ID, and `session_id` holds their `databaseSessionId`.

With `cloudwatch`, the `iam-db-auth-error` log and the Aurora `instance` log are read too. Their downloaded files are read as `text`. Other output in those events, such as messages of other programs, is skipped and counted.

CloudWatch Logs holds about 256 KiB of text in an event, and RDS publishes a longer entry as several events with the same time. They are joined. An entry that ends just short of that size is told apart from a cut one by the time of the next event, so two entries of the same millisecond can be read as one.

A CloudNativePG record with a log time must supply a message or a pgAudit object, or a process ID and a severity if its message is empty.

### Output

Each input file produces `<file>.postgres.parquet` beside the source (or under `--out` / `-o`, preserving relative paths). With `--format FORMAT -`, stdin is written to `stdin.postgres.parquet`.

Every row carries `log_file`, `log_line` (1-based physical line in the decompressed input), standard PostgreSQL log columns ([parquet/row.go](parquet/row.go)), and five optional nested struct columns when the message matches:

- `pgaudit` — pgAudit `SESSION` and `OBJECT` events
- `autoexplain` — `contrib/auto_explain` plans and durations
- `statement_log` — `log_statement`, `log_duration`, `log_min_duration_statement`, bound parameters in `DETAIL`, the `PREPARE` behind an `EXECUTE`, and fastpath function calls
- `connection` — `log_connections` and `log_disconnections` lifecycle events, and failed connection attempts (`event = 'failed'`), including those refused for a connection limit, a missing privilege or an unavailable database
- `event` — lock waits, `NOWAIT` lock failures (`log_lock_failures`), deadlocks, temporary files, checkpoints, and autovacuum runs

These columns are parsed from English messages only. Logs written with another `lc_messages` keep their translated text in `message`, although severities and field labels are still recognized. Set `lc_messages = 'C'` to populate them.

### Source columns

For logs exported from a log service, the optional struct column `source` holds what the service recorded besides the log text. It is null for other logs unless [flags](#flags) set it.

| Column | Contents |
| --- | --- |
| `source.service` | `cloudwatch`, `cloud-logging`, `azure-monitor` or `cloudnativepg` |
| `source.server` | The database server: the CloudWatch log stream, the `database_id` or `instance_id` label of the Google Cloud resource, the Azure resource ID, or the CloudNativePG pod |
| `source.event_id` | The service's ID for the event |
| `source.timestamp` | The time the service gave the event |
| `source.ingestion_time` | The time the service received it |
| `source.attributes` | JSON object of the service's other fields, under their original names, such as the log group, resource labels or category |

A record made up of several events has the values of the first one. Fields that are missing or empty in the export are left out, as are page tokens. The files of a CloudWatch Logs export task hold only the timestamp; `log_file` has their path, which includes the log stream. In CloudWatch and Google Cloud API responses, fields that follow the list of events are not read.

Flags set the service, server and attributes of any input, such as plain log files:

```sh
dblog postgres --source-server orders-db --source-attribute env=prod ./logs
```

They apply to every record of the run and replace values from the input. Attributes with other keys are kept. With `--remove-source`, the replaced values are gone once the source is removed. Rerunning with other values rebuilds the output.

When a message is parsed into one of these structs, `message` is set to `NULL` by default to avoid duplicating the payload (and `detail` is also set to `NULL` when fully parsed into `statement_log.parameters` or `statement_log.prepared_sql`); pass `--keep-message` to retain them. Failed connections and `event` rows always keep `message`, as their structs do not hold all of it.

```sql
-- pgAudit DDL events
SELECT timestamp, "user", dbname, pgaudit.command, pgaudit.statement
FROM read_parquet('logs/**/*.postgres.parquet')
WHERE pgaudit.class = 'DDL';

-- Slow statements over 1s
SELECT timestamp, "user", statement_log.duration_us, statement_log.sql
FROM read_parquet('logs/**/*.postgres.parquet')
WHERE statement_log.duration_us > 1000000
ORDER BY statement_log.duration_us DESC;

-- Longest lock waits
SELECT timestamp, "user", event.lock_mode, event.lock_target, event.duration_us, statement
FROM read_parquet('logs/**/*.postgres.parquet')
WHERE event.kind = 'lock_acquired'
ORDER BY event.duration_us DESC;
```

### Flags

- `--format` — `auto` (default), `text`, `csv`, `json`, `syslog`, `cloudwatch`, `cloud-logging`, `azure-monitor`, `cloudnativepg`
- `-o`, `--out` — output directory
- `--source-service`, `--source-server` — set the `source.service` and `source.server` columns
- `--source-attribute` — set a `key=value` pair in `source.attributes`; repeat for more
- `-j`, `--jobs` — number of parallel workers (default: `GOMAXPROCS`)
- `--prefix` — custom PostgreSQL `log_line_prefix` for `text`, `syslog`, `cloudwatch`, `cloud-logging` and `azure-monitor` logs; must include `%m`, `%t`, or `%n` before any `%q`
- `--timezone` — IANA time zone (e.g. `America/Los_Angeles`) for named abbreviations; UTC and numeric offsets need no flag
- `--keep-message` — keep raw `message` (and parsed `statement_log` `detail`) when a structured struct is populated
- `--skip-invalid` — skip and count malformed records, lines over 64 MiB, and text lines with invalid timestamps; also accept files where most records do not match the `log_line_prefix`, which otherwise fail
- `--remove-source` — remove completely converted files with a rotation or compression suffix such as `.1`, `.old`, `-20260718` or `.gz`. The converter keeps symbolic links, changed inputs, and sources with skipped lines or repaired Unicode.
- `--remove-active` — with `--remove-source`, also allow removal of files without those suffixes, including `postgresql-2026-07-18.log`. A date before the extension can still name the current log.
- `--keep-replaced` — preserve outputs whose source was rotated away or rewritten (see below)
- `--force` — rebuild existing outputs
- `--dry-run` — list planned outputs and ignored files without converting

Reruns skip files whose SHA-256 digest and conversion flags match the existing Parquet footer. Before deleting a source, `--remove-source` always rebuilds the output because a matching footer cannot prove that the data pages are intact. When rebuilding a complete protected archive from the same or an extended source, the converter keeps the existing archive if the new conversion would skip records or replace malformed Unicode; choose another `--out` directory or use `--force` to replace it.

By default an output mirrors the file now at its source path, so when numbered rotation renames logs, the outputs follow. With `--keep-replaced`, `--remove-source` or stdin, an output whose source no longer starts with the bytes it was converted from is first preserved under a name that includes that source's digest, such as `postgresql.log.1.0123456789ab.postgres.parquet`. Outputs written with `--remove-source` or from stdin are preserved this way on later runs whatever their flags. If the archive path already exists, conversion stops unless it holds an identical copy. Globs like `*.postgres.parquet` include the preserved files.

In auto mode, `--remove-source` keeps JSON files if any record lacks a positive `pid` or a nonempty `error_severity`. Use `--format json` for known PostgreSQL logs to override this check.

Only remove closed logs. A writer can still append between the last file check and deletion. Parquet stores parsed fields and omits transport headers and unknown fields, so keep the originals if you need byte-for-byte archives.

Empty inputs are skipped and never overwrite existing outputs. Invalid UTF-8 bytes and unpaired JSON surrogates are replaced with U+FFFD.

### Built-in `log_line_prefix` formats

Without `--prefix`, `stderr` logs are auto-detected for upstream, Debian, RDS/Aurora, pgBadger, Cloud SQL/AlloyDB, and Azure prefixes.

```conf
log_line_prefix = '%m [%p] '
log_line_prefix = '%m [%p] %q%u@%d '
log_line_prefix = '%m:%r:%u@%d:[%p]:'
log_line_prefix = '%t:%r:%u@%d:[%p]:'
log_line_prefix = '%m:%r:%u@%d:[%p]:%l:%e:%s:%v:%x:%c:%q%a:'
log_line_prefix = '%t [%p]: [%l-1] user=%u,db=%d,app=%a,client=%h '
log_line_prefix = '%m [%p]: [%l-1] db=%d,user=%u '
log_line_prefix = '%t [%p]: user=%u,db=%d,app=%a,client=%h '
log_line_prefix = '%t [%p]: '
log_line_prefix = '%m-%c-%u-%d-%p-%l-'
```

## Go library

Import `github.com/bored-engineer/dblog/postgres`.

The parser packages have zero third-party dependencies (standard library only): `postgres` (`NewTextScanner`, `NewTextScannerWithPrefix`, `NewCSVScanner`, `NewJSONScanner`, `NewSyslogScanner`, `NewCloudWatchScanner`, `NewCloudLoggingScanner`, `NewAzureMonitorScanner`, `NewCloudNativePGScanner`) and structured subpackages `pgaudit`, `autoexplain`, `statement`, `connection`, and `event`. The `postgres/parquet` subpackage exports the Parquet row schema (`Row`) and `parquet-go` writer options used by `dblog postgres`.

```go
s := postgres.NewTextScanner(r)
for s.Scan() {
    if a, ok := pgaudit.Parse(s.Entry()); ok {
        fmt.Println(a.Command, a.Statement)
    }
}
return s.Err()
```

## Tests

```sh
go test ./...
```

Fixtures in [testdata/pg18](testdata/pg18) can be refreshed from a local PostgreSQL installation. Use Docker to refresh [testdata/versions](testdata/versions). Run these commands from the repository root.

```sh
cd postgres
testdata/pg18/generate.sh
testdata/versions/generate.sh # PostgreSQL 13 to 18, requires Docker
go run ./internal/gentranslations --locale "$(pg_config --localedir)" -o translations.go
```
