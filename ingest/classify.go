package ingest

import (
	"path"
	"regexp"
	"strings"
)

// NormalizeEngine maps a provider-specific engine string (such as RDS's
// "aurora-postgresql", "mysql", "mariadb", "sqlserver-ee", etc.) to a
// supported dblog EngineFamily. Returns ("", false) for unsupported engines
// (e.g. Oracle, Db2).
func NormalizeEngine(engine string) (EngineFamily, bool) {
	e := strings.ToLower(strings.TrimSpace(engine))
	switch {
	case e == "postgres" || e == "postgresql" || strings.HasPrefix(e, "aurora-postgres"):
		return EnginePostgres, true
	case e == "mysql" || e == "mariadb" || strings.HasPrefix(e, "aurora-mysql") || e == "aurora":
		return EngineMariaDB, true
	case e == "sqlserver" || strings.HasPrefix(e, "sqlserver-"):
		return EngineSQLServer, true
	default:
		return "", false
	}
}

var (
	// PostgreSQL RDS/Aurora rotated log names:
	//   error/postgresql.log.2026-12-23-22
	//   error/postgresql.log.2026-12-23-2200
	//   error/postgresql.log.2026-12-23-22.csv
	//   error/postgresql.log.2026-12-23-22.json
	pgTimestampedRe = regexp.MustCompile(`^postgresql\.log\.(\d{4}-\d{2}-\d{2}-\d{2,4})(?:\.(csv|json))?$`)

	// Aurora MySQL sharded audit logs:
	//   audit/audit.log.0.2026-12-23-21-58.0
	auroraAuditRe = regexp.MustCompile(`^audit\.log\.(\d+)\.(\d{4}-\d{2}-\d{2}-\d{2}-\d{2})\.(\d+)$`)

	// RDS MySQL/MariaDB hourly rotated logs:
	//   mysql-error-running.log.2026-12-23.22
	//   mysql-general.log.2026-12-23.22
	//   mysql-slowquery.log.2026-12-23.22
	mysqlHourlyRe = regexp.MustCompile(`^(mysql-(?:error-running|error|general|slowquery)\.log)\.(\d{4}-\d{2}-\d{2}\.\d{2})$`)

	// RDS MySQL/MariaDB rolling audit logs:
	//   server_audit.log.01
	mysqlAuditRollingRe = regexp.MustCompile(`^(server_audit\.log)\.(\d+)$`)

	// SQL Server rolling error/agent logs:
	//   ERROR.1, ERRORLOG.1, SQLAGENT.1
	sqlserverRollingRe = regexp.MustCompile(`^(error|errorlog|sqlagent(?:\.out)?)\.(\d+)$`)
)

// ClassifyFile inspects a database engine family and provider log file path
// to determine whether dblog supports it, which parser format to use, and how
// its rotation behaves.
func ClassifyFile(family EngineFamily, logPath string) Classification {
	clean := strings.TrimPrefix(path.Clean("/"+logPath), "/")
	dir := path.Dir(clean)
	if dir == "." {
		dir = ""
	}
	base := path.Base(clean)
	lowerBase := strings.ToLower(base)

	switch family {
	case EnginePostgres:
		return classifyPostgres(dir, lowerBase)
	case EngineMariaDB:
		return classifyMariaDB(dir, lowerBase)
	case EngineSQLServer:
		return classifySQLServer(dir, lowerBase)
	default:
		return Classification{}
	}
}

func classifyPostgres(dir, lowerBase string) Classification {
	// Skip RDS wrapper/instance logs that are not standard PostgreSQL log streams.
	if dir == "instance" || lowerBase == "postgres.log" || lowerBase == "instance.log" {
		return Classification{}
	}
	if m := pgTimestampedRe.FindStringSubmatch(lowerBase); m != nil {
		format := "text"
		if m[2] != "" {
			format = m[2]
		}
		return Classification{
			Supported:      true,
			EngineFamily:   EnginePostgres,
			Format:         format,
			RotationStyle:  RotationTimestamped,
			StreamKey:      dir + "/postgresql.log:" + format,
			AlreadyRotated: false, // Latest timestamped file in the stream is still active.
		}
	}
	return Classification{}
}

func classifyMariaDB(dir, lowerBase string) Classification {
	// Skip internal/unsupported logs (RocksDB, mysqlUpgrade, external).
	lowerDir := strings.ToLower(dir)
	if lowerDir == "rocksdb" || lowerDir == "external" || lowerBase == "mysqlupgrade" {
		return Classification{}
	}

	// Aurora MySQL sharded audit logs: audit/audit.log.<shard>.<ts>.<seq>
	if m := auroraAuditRe.FindStringSubmatch(lowerBase); m != nil {
		return Classification{
			Supported:      true,
			EngineFamily:   EngineMariaDB,
			Format:         "audit",
			RotationStyle:  RotationTimestamped,
			StreamKey:      dir + "/audit.log." + m[1],
			AlreadyRotated: false, // Latest file per shard is active.
		}
	}

	// RDS MySQL/MariaDB rolling audit logs: audit/server_audit.log.01
	if m := mysqlAuditRollingRe.FindStringSubmatch(lowerBase); m != nil {
		return Classification{
			Supported:      true,
			EngineFamily:   EngineMariaDB,
			Format:         "audit",
			RotationStyle:  RotationRolling,
			StreamKey:      dir + "/" + m[1],
			AlreadyRotated: true,
		}
	}
	if lowerBase == "server_audit.log" {
		return Classification{
			Supported:     true,
			EngineFamily:  EngineMariaDB,
			Format:        "audit",
			RotationStyle: RotationActiveOnly,
			StreamKey:     dir + "/" + lowerBase,
		}
	}

	// Hourly rotated error/general/slow logs.
	if m := mysqlHourlyRe.FindStringSubmatch(lowerBase); m != nil {
		format := mysqlFormatFromBase(m[1])
		if format == "" {
			return Classification{}
		}
		return Classification{
			Supported:      true,
			EngineFamily:   EngineMariaDB,
			Format:         format,
			RotationStyle:  RotationTimestamped,
			StreamKey:      dir + "/" + m[1],
			AlreadyRotated: true,
		}
	}

	// Active un-suffixed error/general/slow logs (skipped until rotated).
	if format := mysqlFormatFromBase(lowerBase); format != "" {
		return Classification{
			Supported:     true,
			EngineFamily:  EngineMariaDB,
			Format:        format,
			RotationStyle: RotationActiveOnly,
			StreamKey:     dir + "/" + lowerBase,
		}
	}

	return Classification{}
}

func mysqlFormatFromBase(lowerBase string) string {
	switch lowerBase {
	case "mysql-error.log", "mysql-error-running.log", "error.log":
		return "error"
	case "mysql-general.log", "general.log":
		return "general"
	case "mysql-slowquery.log", "slow.log", "slowquery.log":
		return "slow"
	default:
		return ""
	}
}

func classifySQLServer(dir, lowerBase string) Classification {
	// Skip binary trace / Extended Events / audit binaries.
	switch path.Ext(lowerBase) {
	case ".xel", ".trc", ".sqlaudit":
		return Classification{}
	}

	if m := sqlserverRollingRe.FindStringSubmatch(lowerBase); m != nil {
		format := "error"
		stream := "error"
		if strings.HasPrefix(m[1], "sqlagent") {
			format = "agent"
			stream = "sqlagent"
		}
		return Classification{
			Supported:      true,
			EngineFamily:   EngineSQLServer,
			Format:         format,
			RotationStyle:  RotationRolling,
			StreamKey:      dir + "/" + stream,
			AlreadyRotated: true,
		}
	}

	switch lowerBase {
	case "error", "errorlog":
		return Classification{
			Supported:     true,
			EngineFamily:  EngineSQLServer,
			Format:        "error",
			RotationStyle: RotationActiveOnly,
			StreamKey:     dir + "/error",
		}
	case "sqlagent.out", "sqlagent":
		return Classification{
			Supported:     true,
			EngineFamily:  EngineSQLServer,
			Format:        "agent",
			RotationStyle: RotationActiveOnly,
			StreamKey:     dir + "/sqlagent",
		}
	}

	return Classification{}
}
