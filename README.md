# dblog [![Go Reference](https://pkg.go.dev/badge/github.com/bored-engineer/dblog.svg)](https://pkg.go.dev/github.com/bored-engineer/dblog)

Convert PostgreSQL, MariaDB, and MySQL-family logs to Zstandard-compressed Parquet, or parse them in Go.

## CLI

### Install

Requires Go 1.26.3 or later.

```sh
go install github.com/bored-engineer/dblog@latest
```

### Usage

| Command | Supported inputs | Aliases |
| --- | --- | --- |
| [`dblog postgres`](postgres/README.md) | PostgreSQL text, CSV, JSON, syslog, and cloud exports | `postgresql`, `pg`, `aurora-postgres` |
| [`dblog mariadb`](mariadb/README.md) | Error, general, slow query, and audit logs from MariaDB, MySQL, Percona Server, and Aurora MySQL | `mysql`, `percona`, `aurora-mysql` |

```sh
dblog postgres --format csv ./postgres-logs
dblog mysql --format slow ./slow.log
dblog mariadb --format json -o ./parquet - < error.json
```

Pass files, directories, or `-` with `--format` to read standard input. By default, each converted file produces a Parquet file alongside the input. Use `-o` to choose an output directory or `--dry-run` to preview outputs. Run `dblog postgres --help` or `dblog mariadb --help` for engine-specific flags.

Build from a checkout with `go build .`. Verify release archives with `gh attestation verify <archive> --repo bored-engineer/dblog`.

## Go packages

Both parser packages read from an `io.Reader`, produce one record at a time, and depend only on the Go standard library.

- **`github.com/bored-engineer/dblog/postgres`** provides a scanner for each PostgreSQL format, such as `NewCSVScanner` and `NewCloudScanner`. Subpackages parse structured messages from pgAudit, auto_explain, statement logging, connection logging, and other server events. [PostgreSQL API reference](https://pkg.go.dev/github.com/bored-engineer/dblog/postgres)
- **`github.com/bored-engineer/dblog/mariadb`** provides `NewScanner` for error, general, slow query, and JSON error logs, plus `NewAuditScanner` for audit logs. [MariaDB API reference](https://pkg.go.dev/github.com/bored-engineer/dblog/mariadb)

Each package has a `parquet` subpackage with the row schemas and writer options used by the CLI.
