# pglog [![Go Reference](https://pkg.go.dev/badge/github.com/bored-engineer/pglog.svg)](https://pkg.go.dev/github.com/bored-engineer/pglog)

Convert a directory of copied PostgreSQL logs to Zstandard-compressed Parquet, or import either parser from Go. The CLI is local and needs no database connection, cloud credentials or catalog.

## Convert files

With Go 1.26.3 or newer, run the following from the repository root.

```sh
go build ./cmd/pglog2parquet
./pglog2parquet /path/to/logs
./pglog2parquet /path/to/postgresql.log.2026-07-18-03
./pglog2parquet -format csv /path/to/export
./pglog2parquet -force /path/to/logs
```

Directories are scanned recursively. Each input produces up to two adjacent files, for example `db.csv.gz.postgres.parquet` and `db.csv.gz.pgaudit.parquet`. Only nonempty streams produce files. Reruns refresh changed inputs and repair missing outputs. A successful conversion removes a previous stream if it no longer has any records. Older unsuffixed `.parquet` outputs remain untouched. Both streams finish before publication. Publication is atomic per file, so rerun after an interrupted publish. Files are written with private permissions through a temporary file in the same directory. Default publication requires hard link support. Errors are reported per file with a nonzero final exit status.

Use completed logs with `log_timezone = 'UTC'`. Numeric zone abbreviations such as `-03` are also converted, but named abbreviations such as `PST` or `CEST` produce an error, since their offsets depend on the machine reading them. The converter checks size, modification time and file identity before publishing. It cannot determine whether a database will append more records later. Empty files and files without recognized records produce an error. An unreadable file or directory is reported and the rest of the walk continues. Ctrl-C stops after removing temporary files. SQL and parameters may contain sensitive data.

| Format | Recognized filenames |
| --- | --- |
| text | `*.log`, `*.txt`, `postgresql.log.*` |
| csv | `*.csv`, `*.csvlog` |
| json | `*.json`, `*.jsonlog`, `*.jsonl` |

All formats accept an additional `.gz`, `.zst` or `.bz2` suffix. Compression is detected from the file contents, so a compressed file without a suffix is also read. Structured extensions take priority over the text prefix. Use `-format text`, `-format csv` or `-format json` to override detection. Pass files with nonstandard names explicitly. Symlinks named on the command line are followed, and outputs are written beside the link. Directories skip unrelated extensions, symlinks and Parquet outputs.

Text parsing supports the following `log_line_prefix` settings. Client addresses may be IPv6, and user names may contain `@`. DETAIL, HINT, CONTEXT, STATEMENT, QUERY and LOCATION lines are folded into the `detail`, `hint`, `context`, `statement`, `internal_query` and source location columns of the message they follow, as in csvlog and jsonlog. BACKTRACE lines, written when `backtrace_functions` matches, go to a `backtrace` column that only stderr logs fill. Severities and labels may be in any of the languages PostgreSQL 18 translates them into (`lc_messages`); severities are reported in English in every format, as jsonlog writes them. Lines may be any length. Tab-indented lines continue the previous field, without the tab. Other unrecognized lines are skipped, and the converter reports how many. Stderr output is normalized to match csvlog and jsonlog: the SQLSTATE that `log_error_verbosity = verbose` writes before a message moves to `state_code`, the `at character N` suffix moves to `cursor_position` or `internal_position`, and `[unknown]` placeholders, in any language, become null. One difference remains: `%l` counts every prefixed line, including DETAIL and STATEMENT lines, while csvlog and jsonlog count records, so `line_num` values differ between formats.

- `%m [%p] `
- `%t:%r:%u@%d:[%p]:`
- `%m:%r:%u@%d:[%p]:%l:%e:%s:%v:%x:%c:%q%a:`

The parsers are tested against real PostgreSQL 18 and pgAudit 18 output in [testdata/pg18](testdata/pg18), where each capture holds the stderr, csvlog and jsonlog output of the same events. Run `testdata/pg18/generate.sh` to regenerate it; the pgAudit captures are skipped unless pgAudit is installed for that server, and `CAPTURES='edge localized'` limits it to the named captures. The `edge` capture holds backtraces, statements with carriage returns, and Latin-1 bytes from a `SQL_ASCII` database; `localized` logs in six languages. If a PostgreSQL release changes its translations, regenerate [translations.go](translations.go) from its message catalogs:

```bash
go run ./internal/gentranslations -locale "$(pg_config --localedir)" -o translations.go
```

Values keep the bytes PostgreSQL wrote. A carriage return inside a statement is kept in all three formats, and a file written by PostgreSQL on Windows, where every line ends in CRLF, is recognized and read as if it ended lines with line feeds. A database whose encoding is not UTF-8 can log bytes that are not valid UTF-8; the parsers keep them, including in jsonlog, and the converter replaces them with U+FFFD, since Parquet strings must be UTF-8, and reports how many records it changed.

## Rerunning a conversion

Each Parquet footer records `source.sha256` as lowercase hex over the exact bytes on disk, including compression. The writer sets Parquet's `created_by` and stores `writer.name`, `writer.version` and `writer.revision` from the repository and Go build information. Missing build details fall back to `devel` and `unknown`. A dirty revision carries a `-dirty` suffix.

The first conversion hashes while reading. A rerun hashes the source before parsing and skips conversion when the digest, writer identity and conversion settings match. Both outputs record the source format and expected streams, so an absent audit file only triggers a rebuild if the original conversion produced audit records. Changed inputs are hashed again during conversion and the results must agree.

Use `-force` for a full rebuild, including migration of older outputs without a digest or recovery from unreadable footers. This is also useful after local edits that share a dirty revision. The digest identifies the source. It does not validate the Parquet data pages or authenticate the footer.

## Output

Valid pgAudit SESSION and OBJECT messages go exclusively to `*.pgaudit.parquet`. The audit schema contains top-level audit fields, connection and session context, and `line_num`, `txid` and `query_id` for correlation when available. Ordinary records and malformed audit messages go to `*.postgres.parquet`. Each stream retains input order.

```sql
SELECT "timestamp", "user", dbname, command, statement
FROM read_parquet('logs/**/*.pgaudit.parquet')
WHERE class = 'DDL';
```

The [schemas](cmd/pglog2parquet/row.go) use UTC millisecond timestamps, signed 32-bit PIDs and positions, unsigned 16-bit ports, unsigned 32-bit transaction IDs and signed 64-bit query IDs and counters. SQLSTATE stays a string to preserve leading zeros and letters. Common categorical strings use dictionary encoding. Optional PostgreSQL fields follow the parser's zero-value convention, so empty strings and optional numeric zeros become null. An explicit zero in the audit `rows` column is preserved. Missing audit row counts are null.

## Go packages

[pglog](.) provides scanners for stderr, csvlog and jsonlog. [pgaudit](pgaudit) parses the CSV embedded in PostgreSQL messages. Both packages use only the standard library and each other. Only the command imports parquet-go.

```go
import (
    "github.com/bored-engineer/pglog"
    "github.com/bored-engineer/pglog/pgaudit"
)
```

```go
s := pglog.NewTextScanner(reader)
for s.Scan() {
    entry := s.Entry()
    if audit, ok := pgaudit.Parse(entry); ok {
        // Use audit.Command, audit.Statement and audit.Rows.
        _ = audit
    }
}
if err := s.Error(); err != nil {
    return err
}
```

Run `go test ./...` to test the command and both parsers.
