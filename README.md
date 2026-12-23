# dblog

Convert database server logs to Zstandard-compressed Parquet. The command you choose determines the input formats and output schema.

| Command | Supported inputs |
| --- | --- |
| [`dblog postgres`](pglog/README.md) | PostgreSQL text, CSV, JSON, syslog, and cloud exports |
| [`dblog mariadb`](mylog/README.md) | MariaDB, MySQL, Percona Server, and Amazon Aurora MySQL error, general, slow query, and audit logs |

`postgresql`, `pg`, and `aurora-postgres` are aliases for `postgres`. `mysql`, `percona`, and `aurora-mysql` are aliases for `mariadb`.

## Install

Requires Go 1.26.3 or later.

```sh
go install github.com/bored-engineer/dblog/cmd/dblog@latest
```

To build from a checkout, run `go build ./cmd/dblog`. To verify a GitHub release archive's build provenance, run `gh attestation verify <archive> --repo bored-engineer/dblog`.

## Usage

```sh
dblog postgres --format csv ./postgres-logs
dblog mysql --format slow --timezone America/New_York ./slow.log
dblog mariadb --format json -o ./parquet - < error.json
dblog --help
```

Both commands accept files, directories, and standard input. Run `dblog postgres --help` or `dblog mariadb --help` for engine-specific flags.

## Go libraries

The [`pglog`](https://pkg.go.dev/github.com/bored-engineer/dblog/pglog) and [`mylog`](https://pkg.go.dev/github.com/bored-engineer/dblog/mylog) packages parse logs with the Go standard library. Each has a `parquet` subpackage that exports its row schemas and writer options.

```sh
go test ./...
```
