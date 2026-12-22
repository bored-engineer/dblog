# mysqllog [![Go Reference](https://pkg.go.dev/badge/github.com/bored-engineer/mysqllog.svg)](https://pkg.go.dev/github.com/bored-engineer/mysqllog)

Parse MySQL and MariaDB logs in Go or convert them to Zstandard-compressed Parquet.
The parsers use only the standard library.

## Read a slow query log

```go
s := mysqllog.NewScanner(reader, mysqllog.SlowLog)
for s.Scan() {
    entry := s.Entry()
    if entry.QueryTimeUS != nil {
        fmt.Println(entry.Timestamp, *entry.QueryTimeUS)
    }
}
return s.Err()
```

Use `NewScanner` with `ErrorLog`, `GeneralLog`, `SlowLog` or `JSONLog`.
`NewAuditScanner` reads MariaDB `server_audit` CSV, RDS MySQL audit logs, Aurora MySQL Advanced Auditing logs,
and MySQL Enterprise / Percona `audit_log` (JSON array, JSON lines, and OLD/NEW XML).

- **Text** — `Raw` includes continuation lines. Startup banners and unrecognized leading lines are skipped, with unrecognized lines counted by `Skipped()`.
- **JSON** — Each nonblank line must contain one MySQL `log_sink_json` event. The scanner uses `time` or falls back to `ts` in Unix milliseconds.
- **Audit** — Auto-detects CSV, JSON (MySQL Enterprise / Percona `audit_log` and `audit_log_filter`), and XML (`OLD` and `NEW` formats). CSV keeps SQL quoting in `Object` and trailing fields in `ExtraFields`; JSON/XML also populate `Class`, `SQLCommand`, `IP`, `OSUser`, and `ProxyUser`.

Set `Location` for legacy error, slow query or audit timestamps without an offset (default UTC).
All parsed timestamps are returned in UTC.
Legacy general logs can reuse the previous timestamp within a second. Aurora records use Unix microseconds.

Lines and buffered records are limited to 64 MiB. `Line()` gives the record's first physical line, starting at 1.
Set `SkipInvalid` to skip malformed JSON or audit events and count them with `Skipped()`.

## Convert to Parquet

Install with Go 1.24.9 or later.

```sh
go install github.com/bored-engineer/mysqllog/cmd/mysqllog2parquet@latest
mysqllog2parquet ./logs
mysqllog2parquet --format slow --timezone America/New_York ./slow.log
mysqllog2parquet --format json -o ./parquet - < error.json
```

The command scans directories recursively, including rotated logs and gzip, Zstandard or bzip2 files.
It checks JSON files for MySQL error logs and MySQL Enterprise / Percona audit logs.

| Format | Filenames | Output suffix |
| --- | --- | --- |
| error | `mysql-error.log`, `mysql-error-running.log`, `error.log`, `mysqld.log`, `mariadb.log`, `*.err` | `.mysql_error.parquet` |
| json | `*.json`, `*.jsonl`, `*.ndjson` (MySQL error events) | `.mysql_error.parquet` |
| general | `mysql-general.log`, `general.log` | `.mysql_general.parquet` |
| slow | `mysql-slowquery.log`, `mysql-slow.log`, `slow-query.log`, `slow.log`, `*-slow.log` | `.mysql_slow.parquet` |
| audit | `server_audit.log`, `audit.log`, `mysql-audit.log`, `audit_log.xml`, `audit.xml`, `*.json`/`*.jsonl`/`*.ndjson` (audit events) | `.mysql_audit.parquet` |

Use `--format` to filter a directory or specify the format of a file.
`--skip-invalid` reports how many malformed JSON or audit events were dropped. Files with only invalid records fail.
The `raw` column is omitted (`NULL`) by default on Parquet outputs to avoid duplicating parsed payloads; pass `--keep-raw` to retain it.
The converter replaces invalid UTF-8 with U+FFFD and reports the affected record count.

By default, outputs sit beside the source file, with the suffix appended to its full name.
`log_file` stores the relative path or single file's basename. `log_line` counts decompressed lines, including blanks.

Use `--out DIR` (`-o DIR`) to preserve relative paths under DIR. With multiple inputs, each keeps its top-level name.
With `--format FORMAT -`, the command buffers stdin in a temporary file and names the output `stdin` plus the usual suffix.

Convert completed logs on a filesystem that supports hard links. Reruns skip outputs when
the source SHA-256, writer and settings match. Use `--force` to rebuild.
Empty inputs never overwrite existing outputs.

Run `go test ./...` to test against captured MySQL 8.4 and MariaDB 11.4 logs.
[Regenerate the fixtures](testdata/generate.sh) with Docker.
