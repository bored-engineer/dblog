# pglog [![Go Reference](https://pkg.go.dev/badge/github.com/bored-engineer/pglog.svg)](https://pkg.go.dev/github.com/bored-engineer/pglog)

Parse PostgreSQL and pgAudit logs in Go or convert them to Zstandard-compressed Parquet.
The parsers use only the standard library.

## Read pgAudit events

Use `pglog.NewTextScanner` for stderr, `pglog.NewCSVScanner` for csvlog or `pglog.NewJSONScanner` for jsonlog.
Pass an entry from any scanner to [pgaudit.Parse](pgaudit/parse.go).

```go
s := pglog.NewTextScanner(reader)
for s.Scan() {
    if audit, ok := pgaudit.Parse(s.Entry()); ok {
        fmt.Println(audit.Command, audit.Statement)
    }
}
return s.Error()
```

Set `log_timezone = 'UTC'` or use numeric offsets such as `-03`.
Ambiguous abbreviations such as `PST` cause an error.

For stderr, use one of these `log_line_prefix` settings.

```conf
log_line_prefix = '%m [%p] '
log_line_prefix = '%t:%r:%u@%d:[%p]:'
log_line_prefix = '%m:%r:%u@%d:[%p]:%l:%e:%s:%v:%x:%c:%q%a:'
```

The text scanner groups continuation lines and fields such as DETAIL and STATEMENT with their message.
`Skipped()` counts unrecognized lines. Stderr's `%l` counts prefixed lines, while csvlog and jsonlog count entries.
Scanners report severities in English and preserve invalid UTF-8 bytes.

## Convert to Parquet

Build with Go 1.26.3 or later.

```sh
go build ./cmd/pglog2parquet
./pglog2parquet ./logs
./pglog2parquet -format csv ./export
```

The command scans directories recursively. It detects gzip, Zstandard and bzip2 by content
and accepts `.gz`, `.zst` and `.bz2` suffixes. Pass files with other names explicitly using `-format`.

| Format | Recognized filenames |
| --- | --- |
| text | `*.log`, `*.txt`, `postgresql.log.*` |
| csv | `*.csv`, `*.csvlog` |
| json | `*.json`, `*.jsonlog`, `*.jsonl` |

Each input writes up to two [outputs](cmd/pglog2parquet/row.go) beside the original file, in input order.

- `db.csv.gz.pgaudit.parquet` contains valid pgAudit SESSION and OBJECT events.
- `db.csv.gz.postgres.parquet` contains everything else, including malformed audit messages.

The converter replaces invalid UTF-8 with U+FFFD and reports the affected record count.

```sql
SELECT "timestamp", "user", dbname, command, statement
FROM read_parquet('logs/**/*.pgaudit.parquet')
WHERE class = 'DDL';
```

Convert completed logs on a filesystem that supports hard links. Reruns skip outputs when
the source SHA-256, writer and settings match. Missing streams are rebuilt and stale outputs
are removed when their stream becomes empty. Use `-force` to rebuild both outputs.

## Tests

Run `go test ./...`. [PostgreSQL 18 fixtures](testdata/pg18) capture the same events in all three formats.
The [RDS IAM fixtures](testdata/rds-iam) cover unprefixed libcurl traces during authentication.

To refresh the PostgreSQL captures and translations from a local installation, run

```sh
testdata/pg18/generate.sh
go run ./internal/gentranslations -locale "$(pg_config --localedir)" -o translations.go
```
