# mysqllog [![Go Reference](https://pkg.go.dev/badge/github.com/bored-engineer/mysqllog.svg)](https://pkg.go.dev/github.com/bored-engineer/mysqllog)

Convert MySQL, MariaDB, Percona, and Aurora logs to Zstandard-compressed Parquet files.

## Install

Requires Go 1.24.9 or later.

```sh
go install github.com/bored-engineer/mysqllog/cmd/mysqllog2parquet@latest
```

## Usage

```sh
mysqllog2parquet ./logs
mysqllog2parquet --format slow --timezone America/New_York ./slow.log
mysqllog2parquet --format json -o ./parquet - < error.json
```

`mysqllog2parquet` walks directories recursively, handles rotated filenames, and detects gzip, Zstandard, and bzip2 by content (`.gz`, `.zst`, `.bz2`). JSON files are sniffed to distinguish MySQL error logs, MySQL Enterprise/Percona audit logs, and unrelated JSON files.

### Formats and outputs

Each input file writes one Parquet file beside the source (or under `--out` / `-o`, preserving relative paths) using a schema specific to the log type ([parquet/row.go](parquet/row.go)):

| Format | Recognized filenames | Output suffix |
| --- | --- | --- |
| `error` | `mysql-error.log`, `mysql-error-running.log`, `error.log`, `mysqld.log`, `mariadb.log`, `*.err` | `.mysql_error.parquet` |
| `json` | `*.json`, `*.jsonl`, `*.ndjson` (`log_sink_json`) | `.mysql_error.parquet` |
| `general` | `mysql-general.log`, `general.log` | `.mysql_general.parquet` |
| `slow` | `mysql-slowquery.log`, `mysql-slow.log`, `slow-query.log`, `slow.log`, `*-slow.log` | `.mysql_slow.parquet` |
| `audit` | `server_audit.log`, `audit.log`, `mysql-audit.log`, `audit_log.xml`, `audit.xml`, `*.json`/`*.jsonl`/`*.ndjson` (audit events) | `.mysql_audit.parquet` |

Audit conversion supports MariaDB `server_audit` CSV, RDS/Aurora audit CSV, MySQL Enterprise `audit_log`/`audit_log_filter` (JSON and XML), and Percona `audit_log` (JSON and XML).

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
- `--timezone` — zone for timestamps without an offset (IANA name, `Local`, `UTC`, or `±HH:MM`; default `UTC`)
- `--keep-raw` — retain the raw record text in the `raw` column (omitted by default)
- `--skip-invalid` — skip and count malformed JSON or audit records
- `--remove-source` — remove each source file after successful conversion
- `--force` — rebuild existing outputs

With `--format FORMAT -`, stdin is written to `stdin.<suffix>`. Reruns skip files whose SHA-256 digest and conversion flags match the existing Parquet footer. Empty or banner-only inputs are skipped and never overwrite existing outputs. Invalid UTF-8 bytes are replaced with U+FFFD.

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

Tests run against captured MySQL 8.4 and MariaDB 11.4 logs ([testdata/generate.sh](testdata/generate.sh)).
