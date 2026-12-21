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
return s.Error()
```

The [text scanner](scanner.go) expects RFC 3339 timestamps. It preserves multiline text and headers in `Raw` with normalized newlines. A zero timestamp indicates unrecognized leading text. Counters are pointers so explicit zero remains distinct from missing data. The [audit scanner](audit.go) reads one event per physical line, preserves SQL quoting and interprets RDS timestamps as UTC and Aurora timestamps as Unix microseconds.

## JSON error logs

Use `mysqllog.NewJSONScanner(reader)` or `mysqllog.NewScanner(reader, mysqllog.JSONLog)` for MySQL's [log_sink_json](https://dev.mysql.com/doc/refman/8.0/en/error-log-components.html) output. Each nonblank line must contain one JSON object with a message or an error identifier. Invalid events stop conversion and report the physical line number. Use UTC or offset-qualified RFC 3339 timestamps.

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
```

Directories are scanned recursively for the following names, including rotated suffixes and optional gzip compression.

| Format | Filename | Output suffix |
| --- | --- | --- |
| error | mysql-error.log, mysql-error-running.log | .mysql.parquet |
| json | *.json (including *.00.json), *.jsonl, *.ndjson | .mysql.parquet |
| general | mysql-general.log | .mysql.parquet |
| slow | mysql-slowquery.log | .mysql.parquet |
| audit | server_audit.log, audit.log | .mysql_audit.parquet |

Each output sits beside its original file with the full source name preserved. Use `-format` to select one stream in a directory or supply a format for an explicitly named file. Existing outputs are skipped unless you pass `-force`. The default publication method requires hard links. Use completed copies, since a file can be appended to after conversion. SQL and user information can be sensitive.

Both Parquet schemas include two inline columns added by the command. `log_file` is the slash-separated path relative to the directory argument, or the basename for a single file. `log_line` is the one-based physical line where the record starts in the decompressed input. Blank lines count. Scanner users can call `Line()` after a successful `Scan()`. Use `-force` to regenerate older files with these columns.

Only the command requires parquet-go. The companion PostgreSQL module is `github.com/bored-engineer/pglog`.
