# pglog [![Go Reference](https://pkg.go.dev/badge/github.com/bored-engineer/pglog.svg)](https://pkg.go.dev/github.com/bored-engineer/pglog)

Convert PostgreSQL logs (`stderr`, `csvlog`, `jsonlog`, `syslog`, and cloud JSON exports) to Zstandard-compressed Parquet files.

## Install

Requires Go 1.26.3 or later.

```sh
go install github.com/bored-engineer/pglog/cmd/pglog2parquet@latest
```

Release archives after v0.2.1 carry build provenance, which the GitHub CLI can check:

```sh
gh attestation verify <archive> --repo bored-engineer/pglog
```

## Usage

```sh
pglog2parquet ./logs
pglog2parquet --format csv ./export
pglog2parquet --format json -o ./parquet - < db.json
pglog2parquet --prefix '%t [%p]: [%l-1] user=%u,db=%d ' ./postgresql.log
```

`pglog2parquet` walks directories recursively, handles rotated filenames (e.g. `db.csv.1.gz`, `postgresql.log-20260718`, `db.log.old`), and detects gzip, Zstandard, bzip2, xz, and LZ4 by content (`.gz`, `.zst`, `.bz2`, `.xz`, `.lz4`). Files in a directory with unrecognized names are counted and reported. The converter reports recognized log symlinks found inside directories and follows them only when you pass them explicitly. Scanners skip leading NUL padding left by log rotation before checking for a UTF-8 BOM.

| Format | Recognized filenames |
| --- | --- |
| `text` | `*.log`, `*.txt`, `postgresql.log.*` |
| `csv` | `*.csv`, `*.csvlog`, `postgresql.csv.*` |
| `json` | `*.json`, `*.jsonlog`, `*.jsonl`, `*.ndjson`, `postgresql.json.*` |
| `syslog` | same as `text`, only with `--format syslog` |
| `cloud` | same as `json`, only with `--format cloud` |

`syslog` reads files written with `log_destination = 'syslog'`. It needs `syslog_sequence_numbers = on` (the default) and a `log_line_prefix` with a timestamp. With `syslog_split_messages = off`, the daemon must escape newlines as `#012`, as rsyslog does by default. Lines of other programs are skipped. A gap or duplicate in the chunks of an open message fails conversion. The scanner waits up to 1,000 intervening lines for more chunks. If an unfinished message blocks more than 2,000 queued messages or 128 MiB of buffered text including host, process and sequence identifiers, conversion fails. With `--skip-invalid`, the whole damaged message is dropped. A missing final chunk cannot be detected from the numbering alone.

`cloud` reads CloudNativePG container logs, and Google Cloud Logging and Azure Monitor JSON exports. Objects that hold no PostgreSQL entry are skipped. A CloudNativePG record with a log time must supply a message or a pgAudit object, or a process ID and a severity if its message is empty. Malformed records fail conversion unless you pass `--skip-invalid`.

### Output

Each input file produces `<file>.postgres.parquet` beside the source (or under `--out` / `-o`, preserving relative paths). With `--format FORMAT -`, stdin is written to `stdin.postgres.parquet`.

Every row carries `log_file`, `log_line` (1-based physical line in the decompressed input), standard PostgreSQL log columns ([parquet/row.go](parquet/row.go)), and five optional nested struct columns when the message matches:

- `pgaudit` — pgAudit `SESSION` and `OBJECT` events
- `autoexplain` — `contrib/auto_explain` plans and durations
- `statement_log` — `log_statement`, `log_duration`, `log_min_duration_statement`, bound parameters in `DETAIL`, the `PREPARE` behind an `EXECUTE`, and fastpath function calls
- `connection` — `log_connections` and `log_disconnections` lifecycle events, and failed connection attempts (`event = 'failed'`), including those refused for a connection limit, a missing privilege or an unavailable database
- `event` — lock waits, `NOWAIT` lock failures (`log_lock_failures`), deadlocks, temporary files, checkpoints, and autovacuum runs

These columns are parsed from English messages only. Logs written with another `lc_messages` keep their translated text in `message`, although severities and field labels are still recognized. Set `lc_messages = 'C'` to populate them.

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

- `--format` — `auto` (default), `text`, `csv`, `json`, `syslog`, `cloud`
- `-o`, `--out` — output directory
- `-j`, `--jobs` — number of parallel workers (default: `GOMAXPROCS`)
- `--prefix` — custom PostgreSQL `log_line_prefix` for `text`, `syslog` and `cloud` logs; must include `%m`, `%t`, or `%n` before any `%q`
- `--timezone` — IANA time zone (e.g. `America/Los_Angeles`) for named abbreviations; UTC and numeric offsets need no flag
- `--keep-message` — keep raw `message` (and parsed `statement_log` `detail`) when a structured struct is populated
- `--skip-invalid` — skip and count malformed records, lines over 64 MiB, and text lines with invalid timestamps; also accept files where most records do not match the `log_line_prefix`, which otherwise fail
- `--remove-source` — remove completely converted files with a rotation or compression suffix such as `.1`, `.old`, `-20260718` or `.gz`. The converter keeps symbolic links, changed inputs, and sources with skipped lines or repaired Unicode.
- `--remove-active` — with `--remove-source`, also allow removal of files without those suffixes, including `postgresql-2026-07-18.log`. A date before the extension can still name the current log.
- `--keep-replaced` — preserve outputs whose source was rotated away or rewritten (see below)
- `--force` — rebuild existing outputs
- `--dry-run` — list planned outputs and ignored files without converting
- `--version` — print the version

Reruns skip files whose SHA-256 digest and conversion flags match the existing Parquet footer. Before deleting a source, `--remove-source` always rebuilds the output because a matching footer cannot prove that the data pages are intact. When rebuilding a complete protected archive from the same or an extended source, the converter keeps the existing archive if the new conversion would skip records or replace malformed Unicode; choose another `--out` directory or use `--force` to replace it.

By default an output mirrors the file now at its source path, so when numbered rotation renames logs, the outputs follow. With `--keep-replaced`, `--remove-source` or stdin, an output whose source no longer starts with the bytes it was converted from is first preserved under a name that includes that source's digest, such as `postgresql.log.1.0123456789ab.postgres.parquet`. Outputs written with `--remove-source` or from stdin are preserved this way on later runs whatever their flags. If the archive path already exists, conversion stops unless it holds an identical copy. Globs like `*.postgres.parquet` include the preserved files.

In auto mode, `--remove-source` keeps JSON files if any record lacks a positive `pid` or a nonempty `error_severity`. Use `--format json` for known PostgreSQL logs to override this check.

Only remove closed logs. A writer can still append between the last file check and deletion. Parquet stores parsed fields and omits transport headers and unknown fields, so keep the originals if you need byte-for-byte archives.

Empty inputs are skipped and never overwrite existing outputs. Invalid UTF-8 bytes and unpaired JSON surrogates are replaced with U+FFFD.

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
%t [%p]: user=%u,db=%d,app=%a,client=%h 
%t [%p]: 
%m-%c-%u-%d-%p-%l-
```

## Go library

The parser packages have zero third-party dependencies (standard library only): `pglog` (`NewTextScanner`, `NewTextScannerWithPrefix`, `NewCSVScanner`, `NewJSONScanner`, `NewSyslogScanner`, `NewCloudScanner`) and structured subpackages `pgaudit`, `autoexplain`, `statement`, `connection`, and `event`. The `pglog/parquet` subpackage exports the Parquet row schema (`Row`) and `parquet-go` writer options used by `pglog2parquet`.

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

Fixtures in [testdata/pg18](testdata/pg18) can be refreshed from a local PostgreSQL installation, and those in [testdata/versions](testdata/versions) with Docker:

```sh
testdata/pg18/generate.sh
testdata/versions/generate.sh # PostgreSQL 13 to 18, requires Docker
go run ./internal/gentranslations --locale "$(pg_config --localedir)" -o translations.go
```
