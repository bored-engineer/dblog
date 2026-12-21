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

Directories are scanned recursively. Each input produces up to two adjacent files, for example `db.csv.gz.postgres.parquet` and `db.csv.gz.pgaudit.parquet`. Only nonempty streams produce files. Existing files are skipped independently, so a rerun can fill in a missing output. Use `-force` to refresh both outputs and remove a stale output if its stream is now empty. Older unsuffixed `.parquet` outputs remain untouched. Both streams finish before publication. Publication is atomic per file, so rerun after an interrupted publish. Files are written with private permissions through a temporary file in the same directory. Default publication requires hard link support. Errors are reported per file with a nonzero final exit status.

Use completed, UTC logs. The converter checks size, modification time and file identity before publishing. It cannot determine whether a database will append more records later. Empty files and files without recognized records produce an error. SQL and parameters may contain sensitive data.

| Format | Recognized filenames |
| --- | --- |
| text | `*.log`, `*.txt`, `postgresql.log.*` |
| csv | `*.csv`, `*.csvlog` |
| json | `*.json`, `*.jsonlog`, `*.jsonl` |

All formats accept an additional `.gz` suffix. Structured extensions take priority over the text prefix. Use `-format text`, `-format csv` or `-format json` to override detection. Pass files with nonstandard names explicitly. Directories skip unrelated extensions, symlinks and Parquet outputs.

Text parsing supports the following `log_line_prefix` settings. Unrecognized leading lines are skipped. Subsequent unmatched lines continue the previous message.

- `%m [%p] `
- `%t:%r:%u@%d:[%p]:`
- `%m:%r:%u@%d:[%p]:%l:%e:%s:%v:%x:%c:%q%a:`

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
    // Pass false for NewCSVScanner and NewJSONScanner.
    if audit, ok := pgaudit.Parse(entry, true); ok {
        // Use audit.Command, audit.Statement and audit.Rows.
        _ = audit
    }
}
if err := s.Error(); err != nil {
    return err
}
```

Run `go test ./...` to test the command and both parsers.
