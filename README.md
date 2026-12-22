# mysqllog [![Go Reference](https://pkg.go.dev/badge/github.com/bored-engineer/mysqllog.svg)](https://pkg.go.dev/github.com/bored-engineer/mysqllog)

Convert MySQL, MariaDB, Percona, and Aurora logs to Zstandard-compressed Parquet files.

## Install

Requires Go 1.26.3 or later.

```sh
go install github.com/bored-engineer/mysqllog/cmd/mysqllog2parquet@latest
```

## Usage

```sh
mysqllog2parquet ./logs
mysqllog2parquet --format slow --timezone America/New_York ./slow.log
mysqllog2parquet --format json -o ./parquet - < error.json
```

`mysqllog2parquet` walks directories recursively, handles rotated filenames (numbered, dated, `old`, and audit logs with an embedded rotation time), and detects gzip, Zstandard, bzip2, xz, and LZ4 by content (`.gz`, `.zst`, `.bz2`, `.xz`, `.lz4`). JSON files are sniffed (in directories, or with `--format auto`) to distinguish MySQL error logs, MySQL Enterprise/Percona audit logs, and unrelated JSON files.

### Formats and outputs

Each input file writes one Parquet file beside the source (or under `--out` / `-o`, preserving relative paths) using a schema specific to the log type ([parquet/row.go](parquet/row.go)):

| Format | Recognized filenames | Output suffix |
| --- | --- | --- |
| `error` | `mysql-error.log`, `mysql_error.log`, `mysql-error-running.log`, `error.log`, `mysqld.log`, `mariadb.log`, `mariadbd.log`, `*.err` | `.mysql_error.parquet` |
| `json` | `*.json`, `*.jsonl`, `*.ndjson` (`log_sink_json`) | `.mysql_error.parquet` |
| `general` | `mysql-general.log`, `mysql_general.log`, `general.log`, `mysql.log` | `.mysql_general.parquet` |
| `slow` | `mysql-slowquery.log`, `mysql-slow.log`, `mysql_slow.log`, `slow-query.log`, `slow_query.log`, `slowquery.log`, `slow.log`, `*-slow.log` | `.mysql_slow.parquet` |
| `audit` | `server_audit.log`, `audit.log`, `mysql-audit.log`, `audit_filter.log`, `audit_log.xml`, `audit.xml`, `*.json`/`*.jsonl`/`*.ndjson` (audit events) | `.mysql_audit.parquet` |

Audit conversion supports MariaDB `server_audit` (CSV and JSON), RDS/Aurora audit CSV, MySQL Enterprise `audit_log`/`audit_log_filter` (JSON and XML), and Percona `audit_log`/`audit_log_filter` (JSON and XML) and `audit_log` CSV. `server_audit` and Percona records sent to syslog under their default identifiers are read too, one record per line; other programs' lines are ignored. `server_audit` leaves the time to syslog, so a timestamp without a year takes it from the file's modification time. Files the server is still writing, without a closing `]` or `</AUDIT>`, are accepted. For table access events, `object` is the table and `query` is the SQL text. `priv_user` (Percona) and `login_user` (MySQL Enterprise) record identities that can differ from `username`. Slow log counters without a column of their own are kept as a JSON object in `extra`. A server crash report becomes its own `ERROR` record in the error log.

Symbolic links found in directories are listed but not followed.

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
- `-o`, `--out` — output directory
- `-j`, `--jobs` — number of parallel workers (default: `GOMAXPROCS`)
- `--timezone` — zone for timestamps without an offset (IANA name, `Local`, `UTC`, or `±HH:MM`; default `UTC`). MySQL Enterprise JSON audit timestamps are always UTC
- `--keep-raw` — retain the raw record text in the `raw` column (omitted by default)
- `--skip-invalid` — skip and count malformed JSON or audit records
- `--remove-source` — remove each source file after successful conversion. Files with skipped lines or records, changed inputs, and symbolic links are kept, as are files without a rotation or compression suffix (`error.log`, `audit.log`), which a server may still be writing
- `--remove-active` — with `--remove-source`, remove those files too. Only use it once nothing is writing them
- `--keep-replaced` — preserve outputs whose source was rotated away or rewritten (see below)
- `--force` — rebuild existing outputs
- `--dry-run` — list planned outputs and ignored files without converting
- `--version` — print the version

With `--format FORMAT -`, stdin is written to `stdin.<suffix>`. Reruns skip files whose SHA-256 digest and conversion flags match the existing Parquet footer. Empty or banner-only inputs are skipped and never overwrite existing outputs.

By default an output mirrors the file now at its source path, so when numbered rotation renames logs, the outputs follow. With `--keep-replaced`, `--remove-source` or stdin, an output whose source no longer starts with the bytes it was converted from is first renamed to include that source's digest, such as `error.log.1.0123456789ab.mysql_error.parquet`. Outputs written with `--remove-source` are preserved this way on later runs whatever their flags. Globs like `*.mysql_error.parquet` include the preserved files. When querying outputs from different versions together, use DuckDB's `union_by_name=true`. Invalid UTF-8 bytes are replaced with U+FFFD.

## Go library

The parser package has zero third-party dependencies (standard library only): `NewScanner` (`ErrorLog`, `GeneralLog`, `SlowLog`, `JSONLog`) and `NewAuditScanner`. The `mysqllog/parquet` subpackage exports the Parquet row schemas (`ErrorRow`, `GeneralRow`, `SlowRow`, `AuditRow`) and `parquet-go` writer options used by `mysqllog2parquet`.

```go
s := mysqllog.NewScanner(r, mysqllog.SlowLog)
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
