# mysqllog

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

## Local conversion

Use Go 1.26.3 or newer. Run from the repository root.

```sh
go test ./...
go build ./cmd/mysqllog2parquet
./mysqllog2parquet /path/to/copied/logs
./mysqllog2parquet -format slow /path/to/custom-name
```

Directories are scanned recursively for the following names, including rotated suffixes and optional gzip compression.

| Format | Filename | Output suffix |
| --- | --- | --- |
| error | mysql-error.log, mysql-error-running.log | .mysql.parquet |
| general | mysql-general.log | .mysql.parquet |
| slow | mysql-slowquery.log | .mysql.parquet |
| audit | server_audit.log, audit.log | .mysql_audit.parquet |

Each output sits beside its original file with the full source name preserved. Use `-format` to select one stream in a directory or supply a format for an explicitly named file. Existing outputs are skipped unless you pass `-force`. The default publication method requires hard links. Use completed copies, since a file can be appended to after conversion. SQL and user information can be sensitive.

Only the command requires parquet-go. The companion PostgreSQL module is `github.com/bored-engineer/pglog`.
