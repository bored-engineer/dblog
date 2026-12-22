# pglog [![Go Reference](https://pkg.go.dev/badge/github.com/bored-engineer/pglog.svg)](https://pkg.go.dev/github.com/bored-engineer/pglog)

Parse PostgreSQL and pgAudit logs in Go or convert them to Zstandard-compressed Parquet.
The parsers use only the standard library.

## Read pgAudit events

Use `pglog.NewTextScanner` for stderr, `pglog.NewCSVScanner` for csvlog or `pglog.NewJSONScanner` for jsonlog.
Pass an entry from any scanner to [pgaudit.Parse](pgaudit/parse.go), [autoexplain.Parse](autoexplain/parse.go),
[statement.Parse](statement/parse.go), or [connection.Parse](connection/parse.go).

```go
s := pglog.NewTextScanner(reader)
for s.Scan() {
    if audit, ok := pgaudit.Parse(s.Entry()); ok {
        fmt.Println(audit.Command, audit.Statement)
    }
}
return s.Err()
```

Set `log_timezone = 'UTC'` or use numeric offsets such as `-03`.
For named abbreviations, set the scanner’s `Location` or pass `--timezone America/Los_Angeles` for Pacific time.

For stderr, `NewTextScanner` recognizes these `log_line_prefix` settings (upstream, Debian, RDS/Aurora, pgBadger, Cloud SQL, and Azure), or pass any custom prefix to `NewTextScannerWithPrefix` / `--prefix`:

```conf
log_line_prefix = '%m [%p] '
log_line_prefix = '%m [%p] %q%u@%d '
log_line_prefix = '%m:%r:%u@%d:[%p]:'
log_line_prefix = '%t:%r:%u@%d:[%p]:'
log_line_prefix = '%m:%r:%u@%d:[%p]:%l:%e:%s:%v:%x:%c:%q%a:'
log_line_prefix = '%t [%p]: [%l-1] user=%u,db=%d,app=%a,client=%h '
log_line_prefix = '%m [%p]: [%l-1] db=%d,user=%u '
log_line_prefix = '%m-%c-%u-%d-%p-%l-'
```

The text scanner groups continuation lines and fields such as DETAIL and STATEMENT with their message.
`Skipped()` counts unrecognized lines. Stderr's `%l` counts prefixed lines, while csvlog and jsonlog count entries.
`Line()` gives the first physical line of each record. Lines and buffered records are limited to 64 MiB. Scanners report severities in English and preserve invalid UTF-8 bytes.

## Convert to Parquet

Install with Go 1.24.9 or later.

```sh
go install github.com/bored-engineer/pglog/cmd/pglog2parquet@latest
pglog2parquet ./logs
pglog2parquet --format csv ./export
pglog2parquet --format json -o ./parquet - < db.json
```

The command scans directories recursively. It detects gzip, Zstandard and bzip2 by content
and accepts `.gz`, `.zst` and `.bz2` suffixes. Rotated files such as `db.csv.1.gz` are supported.
Use `--format` to filter a directory or override detection for an explicit file.

| Format | Recognized filenames |
| --- | --- |
| text | `*.log`, `*.txt`, `postgresql.log.*` |
| csv | `*.csv`, `*.csvlog` |
| json | `*.json`, `*.jsonlog`, `*.jsonl`, `*.ndjson` |

By default, each input writes up to two [outputs](cmd/pglog2parquet/row.go) beside the original file, in input order.

- `db.csv.gz.pgaudit.parquet` contains valid pgAudit SESSION and OBJECT events.
- `db.csv.gz.postgres.parquet` contains everything else, including malformed audit messages.

Both outputs include `log_file` (relative path) and `log_line` (one-based physical line in the decompressed input).

Use `--skip-invalid` to skip and count malformed CSV or JSON entries. JSON recovery expects one object per line.
An unterminated CSV quote can consume the rest of the file. Files with only invalid records fail.
The converter replaces invalid UTF-8 with U+FFFD and reports the affected record count.

```sql
SELECT "timestamp", "user", dbname, command, statement
FROM read_parquet('logs/**/*.pgaudit.parquet')
WHERE class = 'DDL';
```

Use `--out DIR` (`-o DIR`) to preserve relative paths under DIR. With multiple inputs, each keeps its top-level name.
With `--format FORMAT -`, the command buffers stdin in a temporary file and names the output `stdin` plus the usual suffix.

Convert completed logs on a filesystem that supports hard links. Reruns skip outputs when
the source SHA-256, writer and settings match. Missing streams are rebuilt and stale outputs
are removed when their stream becomes empty. Use `--force` to rebuild both outputs.
Empty inputs are skipped and never overwrite existing outputs.

## Tests

Run `go test ./...`. [PostgreSQL 18 fixtures](testdata/pg18) capture the same events in all three formats.
The [RDS IAM fixtures](testdata/rds-iam) cover unprefixed libcurl traces during authentication.

To refresh the PostgreSQL captures and translations from a local installation, run

```sh
testdata/pg18/generate.sh
go run ./internal/gentranslations --locale "$(pg_config --localedir)" -o translations.go
```
