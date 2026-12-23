# dblog [![Go Reference](https://pkg.go.dev/badge/github.com/bored-engineer/dblog.svg)](https://pkg.go.dev/github.com/bored-engineer/dblog)

Convert PostgreSQL, MariaDB, MySQL-family, and SQL Server logs to Zstandard-compressed Parquet, or parse them in Go.

## CLI

### Install

Requires Go 1.26.3 or later.

```sh
go install github.com/bored-engineer/dblog@latest
```

### Usage

| Command | Supported inputs | Aliases |
| --- | --- | --- |
| [`dblog postgres`](postgres/README.md) | PostgreSQL text, CSV, JSON and syslog, and exports from CloudWatch Logs, Google Cloud Logging, Azure Monitor, and CloudNativePG | `postgresql`, `pg`, `aurora-postgres` |
| [`dblog mariadb`](mariadb/README.md) | Error, general, slow query, and audit logs from MariaDB, MySQL, Percona Server, and Aurora MySQL, and their exports from CloudWatch Logs, Google Cloud Logging, and Azure Monitor | `mysql`, `percona`, `aurora-mysql` |
| [`dblog sqlserver`](sqlserver/README.md) | SQL Server error (`ERRORLOG`), SQL Agent (`SQLAGENT.OUT`), and audit exports (UTF-16 and UTF-8), and exports from CloudWatch Logs, Google Cloud Logging, and Azure Monitor | `mssql`, `azure-sql` |

```sh
dblog postgres --format csv ./postgres-logs
dblog mysql --format slow ./slow.log
dblog mariadb --format json -o ./parquet - < error.json
dblog mysql --cloud cloudwatch --format slow ./s3-export
dblog sqlserver ./mssql-logs
```

Pass files, directories, or `-` with `--format` to read standard input. By default, each converted file produces a Parquet file alongside the input. Use `-o` to choose an output directory or `--dry-run` to preview outputs. Run `dblog postgres --help`, `dblog mariadb --help`, or `dblog sqlserver --help` for engine-specific flags.

Build from a checkout with `go build .`. Verify release archives with `gh attestation verify <archive> --repo bored-engineer/dblog`.

## Go packages

All parser packages use only the Go standard library. They stream records from an `io.Reader` using `Scan()` and `Entry()`. Check `Err()` when the scan ends.

### PostgreSQL

Import `github.com/bored-engineer/dblog/postgres`. All scanners return a `postgres.Entry` with fields such as timestamp, severity, SQLSTATE, database, session ID, and message. [PostgreSQL API reference](https://pkg.go.dev/github.com/bored-engineer/dblog/postgres)

| Input | Scanner |
| --- | --- |
| Server text logs | `NewTextScanner` |
| `csvlog` | `NewCSVScanner` |
| `jsonlog` | `NewJSONScanner` |
| Syslog | `NewSyslogScanner` |
| Amazon CloudWatch Logs (API output, S3 exports, and subscriptions) | `NewCloudWatchScanner` |
| Google Cloud Logging (API output and Cloud Storage sinks) | `NewCloudLoggingScanner` |
| Azure Monitor (storage accounts, Event Hubs, and Log Analytics) | `NewAzureMonitorScanner` |
| CloudNativePG container logs | `NewCloudNativePGScanner` |

Text, syslog, CloudWatch, Cloud Logging, and Azure Monitor scanners also have `WithPrefix` constructors for custom `log_line_prefix` settings. Pass an entry to the `Parse` function in `pgaudit`, `autoexplain`, `statement`, `connection`, or `event` to extract typed fields from matching messages. Each returns a typed record and a boolean indicating a match.

```go
import (
    "fmt"
    "io"

    "github.com/bored-engineer/dblog/postgres"
    "github.com/bored-engineer/dblog/postgres/pgaudit"
)

func printAuditedStatements(r io.Reader) error {
    s := postgres.NewCSVScanner(r)
    for s.Scan() {
        if audit, ok := pgaudit.Parse(s.Entry()); ok {
            fmt.Println(audit.Command, audit.Statement)
        }
    }
    return s.Err()
}
```

### MariaDB and MySQL

Import `github.com/bored-engineer/dblog/mariadb` for MariaDB, MySQL, Percona Server, and Aurora MySQL logs. [MariaDB API reference](https://pkg.go.dev/github.com/bored-engineer/dblog/mariadb)

- `NewScanner` accepts `ErrorLog`, `GeneralLog`, `SlowLog`, or `JSONLog`. It returns a scanner whose `Entry()` holds a `mariadb.Entry`. Fields depend on the format and include error codes, SQL text, query duration, and row counts. Optional numeric fields are pointers.
- `NewAuditScanner` reads MariaDB `server_audit`, MySQL Enterprise, Percona, and RDS/Aurora audit formats. Its `Entry()` returns a `mariadb.AuditEntry` with fields such as user, host, connection ID, operation, object, and return code.
- `NewCloudWatchScanner` and `NewCloudLoggingScanner` read error, general, and slow logs exported from Amazon CloudWatch Logs and Google Cloud Logging. `NewAzureMonitorScanner` reads slow logs from Azure Monitor. `NewCloudWatchAuditScanner`, `NewCloudLoggingAuditScanner`, and `NewAzureMonitorAuditScanner` read audit logs.

```go
import (
    "fmt"
    "io"

    "github.com/bored-engineer/dblog/mariadb"
)

func printSlowQueries(r io.Reader) error {
    s := mariadb.NewScanner(r, mariadb.SlowLog)
    for s.Scan() {
        entry := s.Entry()
        if entry.QueryTimeUS != nil {
            fmt.Printf("%d µs %s\n", *entry.QueryTimeUS, entry.Message)
        }
    }
    return s.Err()
}
```

### SQL Server

Import `github.com/bored-engineer/dblog/sqlserver` for SQL Server and Azure SQL logs. [SQL Server API reference](https://pkg.go.dev/github.com/bored-engineer/dblog/sqlserver)

- `NewScanner` accepts `ErrorLog` or `AgentLog` (UTF-16 and UTF-8). Paired `Error: N, Severity: S, State: T.` lines in `ErrorLog` fold into the following record. Pass an entry to `Parse` in `logon`, `backup`, or `event` to extract typed fields from matching messages.
- `NewAuditScanner` reads JSON and CSV exports of `sys.fn_get_audit_file`. Its `Entry()` returns a `sqlserver.AuditEntry`.
- `NewCloudWatchScanner` and `NewCloudLoggingScanner` read error and agent logs exported from Amazon CloudWatch Logs and Google Cloud Logging. `NewAzureMonitorScanner` and `NewAzureMonitorAuditScanner` read error and `SQLSecurityAuditEvents` logs from Azure Monitor.

```go
import (
    "fmt"
    "io"

    "github.com/bored-engineer/dblog/sqlserver"
    "github.com/bored-engineer/dblog/sqlserver/logon"
)

func printFailedLogins(r io.Reader) error {
    s := sqlserver.NewScanner(r, sqlserver.ErrorLog)
    for s.Scan() {
        if auth, ok := logon.Parse(s.Entry()); ok && auth.Event == logon.EventFailed {
            fmt.Println(auth.User, auth.Client, auth.Reason)
        }
    }
    return s.Err()
}
```

### Parquet output

The `postgres/parquet` package provides `NewRow` to turn a PostgreSQL entry into a `Row`. The `mariadb/parquet` package provides separate constructors and schemas for `ErrorRow`, `GeneralRow`, `SlowRow`, and `AuditRow`. The `sqlserver/parquet` package provides `ErrorRow`, `AgentRow`, and `AuditRow`. All subpackages expose the Parquet writer options used by the CLI.
