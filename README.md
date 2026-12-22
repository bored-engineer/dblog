# pglog [![Go Reference](https://pkg.go.dev/badge/github.com/bored-engineer/pglog.svg)](https://pkg.go.dev/github.com/bored-engineer/pglog)

Convert PostgreSQL logs (`stderr`, `csvlog`, `jsonlog`) to Zstandard-compressed Parquet files.

## Install

Requires Go 1.24.9 or later.

```sh
go install github.com/bored-engineer/pglog/cmd/pglog2parquet@latest
```

## Usage

```sh
pglog2parquet ./logs
pglog2parquet --format csv ./export
pglog2parquet --format json -o ./parquet - < db.json
pglog2parquet --prefix '%t [%p]: [%l-1] user=%u,db=%d ' ./postgresql.log
```

`pglog2parquet` walks directories recursively, handles rotated filenames (e.g. `db.csv.1.gz`), and detects gzip, Zstandard, and bzip2 by content (`.gz`, `.zst`, `.bz2`).

| Format | Recognized filenames |
| --- | --- |
| `text` | `*.log`, `*.txt`, `postgresql.log.*` |
| `csv` | `*.csv`, `*.csvlog` |
| `json` | `*.json`, `*.jsonlog`, `*.jsonl`, `*.ndjson` |

### Output

Each input file produces `<file>.postgres.parquet` beside the source (or under `--out` / `-o`, preserving relative paths). With `--format FORMAT -`, stdin is written to `stdin.postgres.parquet`.

Every row carries `log_file`, `log_line` (1-based physical line in the decompressed input), standard PostgreSQL log columns ([parquet/row.go](parquet/row.go)), and four optional nested struct columns when the message matches:

- `pgaudit` — pgAudit `SESSION` and `OBJECT` events
- `autoexplain` — `contrib/auto_explain` plans and durations
- `statement_log` — `log_statement`, `log_duration`, `log_min_duration_statement`, and `DETAIL: parameters:`
- `connection` — `log_connections` and `log_disconnections` lifecycle events

When a message is parsed into one of these structs, `message` is set to `NULL` by default to avoid duplicating the payload; pass `--keep-message` to retain it.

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
```

### Flags

- `--format` — `auto` (default), `text`, `csv`, `json`
- `-o`, `--out` — output directory
- `-j`, `--jobs` — number of parallel workers (default: `GOMAXPROCS`)
- `--prefix` — custom PostgreSQL `log_line_prefix` for `stderr` logs
- `--timezone` — IANA time zone (e.g. `America/Los_Angeles`) for named abbreviations; UTC and numeric offsets need no flag
- `--keep-message` — keep raw `message` when a structured struct is populated
- `--skip-invalid` — skip and count malformed CSV or JSON records
- `--remove-source` — remove each source file after successful conversion
- `--force` — rebuild existing outputs

Reruns skip files whose SHA-256 digest and conversion flags match the existing Parquet footer. Empty inputs are skipped and never overwrite existing outputs. Invalid UTF-8 bytes are replaced with U+FFFD.

### Built-in `log_line_prefix` formats

Without `--prefix`, `stderr` logs are auto-detected for upstream, Debian, RDS/Aurora, pgBadger, Cloud SQL/AlloyDB, and Azure prefixes:

```conf
%m [%p] 
%m [%p] %q%u@%d 
%m:%r:%u@%d:[%p]:
%t:%r:%u@%d:[%p]:
%m:%r:%u@%d:[%p]:%l:%e:%s:%v:%x:%c:%q%a:
%t [%p]: [%l-1] user=%u,db=%d,app=%a,client=%h 
%m [%p]: [%l-1] db=%d,user=%u 
%m-%c-%u-%d-%p-%l-
```

## Go library

The parser packages have zero third-party dependencies (standard library only): `pglog` (`NewTextScanner`, `NewTextScannerWithPrefix`, `NewCSVScanner`, `NewJSONScanner`) and structured subpackages `pgaudit`, `autoexplain`, `statement`, and `connection`. The `pglog/parquet` subpackage exports the Parquet row schema (`Row`) and `parquet-go` writer options used by `pglog2parquet`.

```go
s := pglog.NewTextScanner(r)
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

Fixtures in [testdata/pg18](testdata/pg18) and [testdata/rds-iam](testdata/rds-iam) can be refreshed from a local PostgreSQL installation:

```sh
testdata/pg18/generate.sh
go run ./internal/gentranslations --locale "$(pg_config --localedir)" -o translations.go
```
