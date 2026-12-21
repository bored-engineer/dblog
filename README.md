# mysqllog [![Go Reference](https://pkg.go.dev/badge/github.com/bored-engineer/mysqllog.svg)](https://pkg.go.dev/github.com/bored-engineer/mysqllog)

Parse MySQL file logs with a standard-library-only Go package, or convert local copies to Zstandard-compressed Parquet.

## Go package

Import `github.com/bored-engineer/mysqllog`. Use `NewScanner` with `ErrorLog`, `GeneralLog` or `SlowLog`. For the RDS MySQL MariaDB Audit Plugin and Aurora MySQL Advanced Auditing formats use `NewAuditScanner`.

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

The [text scanner](scanner.go) reads RFC 3339 timestamps (MySQL 5.7 and later) and the older offset-free forms: `2016-01-01 12:00:00` (MySQL 5.6, MariaDB) and `160101 12:00:00` (MySQL 5.5, older MariaDB) in error logs and slow log `# Time:` lines. Set `Scanner.Location` to the server's zone for the older forms; it defaults to UTC, does not affect RFC 3339 timestamps, and resolves a time repeated by a daylight saving change to its first occurrence. General logs still require RFC 3339 timestamps. A line shaped like a record but with an impossible timestamp is kept as continuation text. It preserves multiline text and headers in `Raw` with normalized newlines. A zero timestamp indicates unrecognized leading text or a server startup banner, which the general and slow logs repeat after every restart and which becomes its own record. `Matched()` tells these apart. Error logs also recognize `mysqld_safe` lines and MySQL 5.6 InnoDB lines, which have a hexadecimal thread and no severity. MySQL 5.6 and MariaDB slow logs only write `# Time:` when the second changes, so a `# User@Host:` line that does not follow one starts a record with the previous time; before the first `# Time:` the `SET timestamp` value is used. MariaDB `Thread_id`, `Schema` and `Bytes_sent` header fields are read too. Slow log records take `database` from a preceding `use` statement and an administrator command such as `Ping` as `command`. With `log_slow_extra` they also fill `errno`, `killed`, `bytes_received`, `bytes_sent`, `created_tmp_tables`, `created_tmp_disk_tables`, `start_time` and `end_time`; other extra counters stay in `raw`. Counters are pointers so explicit zero remains distinct from missing data.

The [audit scanner](audit.go) reads one event per physical line, preserves SQL quoting and interprets Aurora timestamps as Unix microseconds. `YYYYMMDD HH:MM:SS` timestamps are UTC, as RDS writes them, unless you set `AuditScanner.Location`; self-hosted MariaDB `server_audit` uses the server's local time. Fields after the return code, such as the connection type in RDS MySQL 8.4, go to `extra_fields`.

Lines and buffered records are limited to 64 MiB. Read errors and invalid records report the physical line number but never the line itself. Set `SkipInvalid` on a JSON or audit scanner to drop malformed records and count them with `Skipped()`.

## JSON error logs

Use `mysqllog.NewJSONScanner(reader)` or `mysqllog.NewScanner(reader, mysqllog.JSONLog)` for MySQL's [log_sink_json](https://dev.mysql.com/doc/refman/8.0/en/error-log-components.html) output. Each nonblank line must contain one JSON object with a message or an error identifier. Invalid events stop conversion and report the physical line number. Use UTC or offset-qualified RFC 3339 timestamps. When `time` is missing, the `ts` field (Unix milliseconds) is used. A leading UTF-8 byte order mark is ignored.

The [JSON scanner](json.go) returns the same `Entry` and `mysql-error` log type as text errors. It maps `time`, `thread`, `label` (falling back to `prio`), `err_code` (falling back to `err_symbol`), `subsystem`, `msg`, `user` and `host`. Numeric error codes use the text format, for example `MY-010068`. The `raw` column retains the original JSON line, including additional fields. This parser targets error events, not JSON audit plugins.

The shared `Entry` also exposes nullable `err_symbol`, `sql_state`, `source_file`, `source_line`, `function` and `prio` columns. MySQL's `SQL_state` stays a string. The two integers use pointers to distinguish missing values from zero. The source file and line identify the MySQL server code that emitted the event.

## Local conversion

Use Go 1.26.3 or newer. Run from the repository root.

```sh
go test ./...
go build ./cmd/mysqllog2parquet
./mysqllog2parquet /path/to/copied/logs
./mysqllog2parquet -format json /path/to/error.log
./mysqllog2parquet -format slow /path/to/custom-name
./mysqllog2parquet -timezone America/New_York /path/to/mysql56/logs
```

Directories are scanned recursively for the following names, including rotated suffixes and optional gzip compression.

| Format | Filename | Output suffix |
| --- | --- | --- |
| error | mysql-error.log, mysql-error-running.log | .mysql.parquet |
| json | *.json (including *.00.json), *.jsonl, *.ndjson | .mysql.parquet |
| general | mysql-general.log | .mysql.parquet |
| slow | mysql-slowquery.log | .mysql.parquet |
| audit | server_audit.log, audit.log | .mysql_audit.parquet |

Each output sits beside its original file with the full source name preserved. Use `-format` to select one stream in a directory or supply a format for an explicitly named file. Reruns refresh changed inputs. Creating a new output requires hard link support. Outputs are synced to disk before they are published. Use completed copies, since a file can be appended to after conversion. SQL and user information can be sensitive.

Empty files are reported and skipped. If an output already exists, empty input returns an error and retains that output. In a directory, a JSON file is converted only when its first line looks like a MySQL error event, so unrelated JSON files are skipped. A text log in which no line matches its format is an error, which catches a wrong `-format` or an unrecognized compression. Pass `-timezone` with an IANA name, `Local` or a `±HH:MM` offset when logs use the older offset-free timestamps or come from self-hosted audit plugins; the default is UTC. The zone database is built in. Pass `-skip-invalid` to drop malformed JSON and audit records instead of failing the file; the output line reports how many were skipped. An unreadable file or subdirectory is reported and the rest of the tree is still converted. Symlinked arguments are followed; symlinks inside a directory are not.

Both Parquet schemas include two inline columns added by the command. `log_file` is the slash-separated path relative to the directory argument, or the basename for a single file. `log_line` is the one-based physical line where the record starts in the decompressed input. Blank lines count. Scanner users can call `Line()` after a successful `Scan()`. Use `-force` to regenerate older files with these columns.

## Rerunning a conversion

Each Parquet footer records `source.sha256` as lowercase hex over the exact bytes on disk, including compression. The writer sets Parquet's `created_by` and stores `writer.name`, `writer.version` and `writer.revision` from the repository and Go build information. Missing build details fall back to `devel` and `unknown`. A dirty revision carries a `-dirty` suffix.

The first conversion hashes while reading. A rerun hashes the source before parsing and skips conversion when the digest, writer identity and conversion settings match. Settings include format, relative path, timezone and the invalid-record policy. Changed inputs are hashed again during conversion and the results must agree.

Use `-force` for a full rebuild, including migration of older outputs without a digest or recovery from unreadable footers. This is also useful after local edits that share a dirty revision. The digest identifies the source. It does not validate the Parquet data pages or authenticate the footer.

Only the command requires parquet-go. The companion PostgreSQL module is `github.com/bored-engineer/pglog`.
