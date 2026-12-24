package ingest

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/bored-engineer/dblog/internal/buildinfo"
	"github.com/bored-engineer/dblog/mariadb"
	mysqlparquet "github.com/bored-engineer/dblog/mariadb/parquet"
	"github.com/bored-engineer/dblog/postgres"
	pgparquet "github.com/bored-engineer/dblog/postgres/parquet"
	"github.com/bored-engineer/dblog/sqlserver"
	msparquet "github.com/bored-engineer/dblog/sqlserver/parquet"
	"github.com/parquet-go/parquet-go"
)

// CloudWatchClassification describes the engine family and format inferred
// from a CloudWatch Logs RDS/Aurora log group name such as:
//   - /aws/rds/instance/<id>/postgresql
//   - /aws/rds/cluster/<id>/postgresql
//   - /aws/rds/instance/<id>/error | general | slowquery | audit
//   - /aws/rds/instance/<id>/agent | sqlaudit
type CloudWatchClassification struct {
	Supported    bool
	EngineFamily EngineFamily
	Format       string // "text", "error", "general", "slow", "audit", "agent"
	Instance     string
	LogType      string
}

// ClassifyCloudWatchLogGroup infers the RDS/Aurora engine family, log format,
// and DB instance/cluster identifier from a CloudWatch log group name.
// For ambiguous log types shared by MySQL and SQL Server (e.g. "error"),
// engineHint ("mysql", "mariadb", "sqlserver", "postgres") disambiguates;
// without a hint, "error" defaults to MariaDB/MySQL unless logStream or
// engineHint indicates SQL Server.
func ClassifyCloudWatchLogGroup(logGroup, engineHint string) CloudWatchClassification {
	g := strings.Trim(strings.TrimSpace(logGroup), "/")
	parts := strings.Split(g, "/")
	// Expected: aws/rds/(instance|cluster)/<name>/<logType>
	if len(parts) < 5 || parts[0] != "aws" || parts[1] != "rds" {
		return CloudWatchClassification{}
	}
	if parts[2] != "instance" && parts[2] != "cluster" {
		return CloudWatchClassification{}
	}
	inst := sanitizeSegment(parts[3])
	logType := strings.ToLower(parts[4])

	hintFamily, hasHint := NormalizeEngine(engineHint)

	switch logType {
	case "postgresql":
		return CloudWatchClassification{Supported: true, EngineFamily: EnginePostgres, Format: "text", Instance: inst, LogType: logType}
	case "general":
		return CloudWatchClassification{Supported: true, EngineFamily: EngineMariaDB, Format: "general", Instance: inst, LogType: logType}
	case "slowquery":
		return CloudWatchClassification{Supported: true, EngineFamily: EngineMariaDB, Format: "slow", Instance: inst, LogType: logType}
	case "audit":
		if hasHint && hintFamily == EngineSQLServer {
			return CloudWatchClassification{Supported: true, EngineFamily: EngineSQLServer, Format: "audit", Instance: inst, LogType: logType}
		}
		return CloudWatchClassification{Supported: true, EngineFamily: EngineMariaDB, Format: "audit", Instance: inst, LogType: logType}
	case "sqlaudit":
		return CloudWatchClassification{Supported: true, EngineFamily: EngineSQLServer, Format: "audit", Instance: inst, LogType: logType}
	case "agent":
		return CloudWatchClassification{Supported: true, EngineFamily: EngineSQLServer, Format: "agent", Instance: inst, LogType: logType}
	case "error":
		fam := EngineMariaDB
		if hasHint {
			fam = hintFamily
		}
		return CloudWatchClassification{Supported: true, EngineFamily: fam, Format: "error", Instance: inst, LogType: logType}
	default:
		return CloudWatchClassification{}
	}
}

// CloudWatchOptions configures streaming conversion of CloudWatch Logs JSON
// payloads (subscription filter DATA_MESSAGE, Firehose batches, or exports).
type CloudWatchOptions struct {
	EngineFamily EngineFamily
	Format       string
	LogFile      string
	Location     *time.Location
	SkipInvalid  bool
	KeepRaw      bool
}

// ConvertCloudWatch streams CloudWatch Logs JSON payloads from r and writes
// Zstd-compressed Parquet via openWriter (called lazily on the first valid row).
func ConvertCloudWatch(
	ctx context.Context,
	r io.Reader,
	opts CloudWatchOptions,
	openWriter func() (io.Writer, error),
) (ConvertResult, error) {
	if opts.Location == nil {
		opts.Location = time.UTC
	}
	hr := &hashingReader{ctx: ctx, r: r, sum: sha256.New()}
	convOpts := ConvertOptions{
		EngineFamily: opts.EngineFamily,
		Format:       opts.Format,
		LogFile:      opts.LogFile,
		Location:     opts.Location,
		SkipInvalid:  opts.SkipInvalid,
		KeepRaw:      opts.KeepRaw,
	}

	var (
		res ConvertResult
		err error
	)
	switch opts.EngineFamily {
	case EnginePostgres:
		res, err = convertCloudWatchPostgres(hr, convOpts, openWriter)
	case EngineMariaDB:
		res, err = convertCloudWatchMariaDB(hr, convOpts, openWriter)
	case EngineSQLServer:
		res, err = convertCloudWatchSQLServer(hr, convOpts, openWriter)
	default:
		return ConvertResult{}, fmt.Errorf("unsupported cloudwatch engine family %q", opts.EngineFamily)
	}
	if err != nil {
		return res, err
	}
	res.BytesRead = hr.size
	res.SHA256 = hr.digest()
	res.Empty = res.Rows == 0
	return res, nil
}

func convertCloudWatchPostgres(hr *hashingReader, opts ConvertOptions, openWriter func() (io.Writer, error)) (ConvertResult, error) {
	s := postgres.NewCloudWatchScanner(hr)
	s.Location = opts.Location
	s.SkipInvalid = opts.SkipInvalid
	rowOpts := pgparquet.Options{KeepMessage: opts.KeepRaw}

	var (
		pw    *parquet.GenericWriter[pgparquet.Row]
		buf   [1]pgparquet.Row
		start int64
		res   ConvertResult
	)
	for s.Scan() {
		row, repaired, err := pgparquet.NewRow(s.Entry(), opts.LogFile, s.Line(), rowOpts)
		if err != nil {
			if opts.SkipInvalid {
				res.Skipped++
				continue
			}
			return res, fmt.Errorf("line %d: %w", s.Line(), err)
		}
		if repaired {
			res.Repaired++
		}
		if pw == nil {
			dst, err := openWriter()
			if err != nil {
				return res, err
			}
			wopts := append([]parquet.WriterOption{parquet.CreatedBy("dblog", buildinfo.Version, buildinfo.Revision)}, pgparquet.WriterOptions()...)
			pw = parquet.NewGenericWriter[pgparquet.Row](dst, wopts...)
		}
		buf[0] = row
		if _, err := pw.Write(buf[:]); err != nil {
			return res, err
		}
		buf[0] = pgparquet.Row{}
		res.Rows++
		if res.Rows&127 == 0 && pw.Size()-start >= flushBytes {
			if err := pw.Flush(); err != nil {
				return res, err
			}
			start = pw.Size()
		}
	}
	if err := s.Err(); err != nil {
		return res, err
	}
	res.Skipped += s.Skipped()
	if pw != nil {
		stampFooter(pw, "pglog", opts, hr, res)
		pw.SetKeyValueMetadata("source.cloud", "cloudwatch")
		if err := pw.Close(); err != nil {
			return res, err
		}
	}
	return res, nil
}

func convertCloudWatchMariaDB(hr *hashingReader, opts ConvertOptions, openWriter func() (io.Writer, error)) (ConvertResult, error) {
	if opts.Format == "audit" {
		s := mariadb.NewCloudWatchAuditScanner(hr)
		s.Location = opts.Location
		s.SkipInvalid = opts.SkipInvalid
		s.KeepRaw = opts.KeepRaw
		return writeGenericCW(hr, opts, "mylog", s, openWriter, mysqlparquet.AuditWriterOptions(), func() (mysqlparquet.AuditRow, bool) {
			return mysqlparquet.NewAuditRow(s.Entry(), opts.LogFile, s.Line())
		})
	}
	var stream string
	switch opts.Format {
	case "general":
		stream = mariadb.GeneralLog
	case "slow":
		stream = mariadb.SlowLog
	default:
		stream = mariadb.ErrorLog
	}
	s := mariadb.NewCloudWatchScanner(hr, stream)
	s.Location = opts.Location
	s.SkipInvalid = opts.SkipInvalid
	rowOpts := mysqlparquet.Options{KeepRaw: opts.KeepRaw}

	switch opts.Format {
	case "general":
		return writeGenericCW(hr, opts, "mylog", s, openWriter, mysqlparquet.GeneralWriterOptions(), func() (mysqlparquet.GeneralRow, bool) {
			return mysqlparquet.NewGeneralRow(s.Entry(), opts.LogFile, s.Line(), rowOpts)
		})
	case "slow":
		return writeGenericCW(hr, opts, "mylog", s, openWriter, mysqlparquet.SlowWriterOptions(), func() (mysqlparquet.SlowRow, bool) {
			return mysqlparquet.NewSlowRow(s.Entry(), opts.LogFile, s.Line(), rowOpts)
		})
	default:
		return writeGenericCW(hr, opts, "mylog", s, openWriter, mysqlparquet.ErrorWriterOptions(), func() (mysqlparquet.ErrorRow, bool) {
			return mysqlparquet.NewErrorRow(s.Entry(), opts.LogFile, s.Line(), rowOpts)
		})
	}
}

func convertCloudWatchSQLServer(hr *hashingReader, opts ConvertOptions, openWriter func() (io.Writer, error)) (ConvertResult, error) {
	if opts.Format == "audit" {
		s := sqlserver.NewCloudWatchAuditScanner(hr)
		s.Location = opts.Location
		s.SkipInvalid = opts.SkipInvalid
		s.KeepRaw = opts.KeepRaw
		return writeGenericCW(hr, opts, "mslog", s, openWriter, msparquet.AuditWriterOptions(), func() (msparquet.AuditRow, bool) {
			return msparquet.NewAuditRow(s.Entry(), opts.LogFile, s.Line())
		})
	}
	stream := sqlserver.ErrorLog
	if opts.Format == "agent" {
		stream = sqlserver.AgentLog
	}
	s := sqlserver.NewCloudWatchScanner(hr, stream)
	s.Location = opts.Location
	rowOpts := msparquet.Options{KeepRaw: opts.KeepRaw}

	if opts.Format == "agent" {
		return writeGenericCW(hr, opts, "mslog", s, openWriter, msparquet.AgentWriterOptions(), func() (msparquet.AgentRow, bool) {
			return msparquet.NewAgentRow(s.Entry(), opts.LogFile, s.Line(), rowOpts)
		})
	}
	return writeGenericCW(hr, opts, "mslog", s, openWriter, msparquet.ErrorWriterOptions(), func() (msparquet.ErrorRow, bool) {
		return msparquet.NewErrorRow(s.Entry(), opts.LogFile, s.Line(), rowOpts)
	})
}

func writeGenericCW[T any](
	hr *hashingReader,
	opts ConvertOptions,
	writerName string,
	s baseScanner,
	openWriter func() (io.Writer, error),
	baseOpts []parquet.WriterOption,
	nextRow func() (T, bool),
) (ConvertResult, error) {
	var (
		pw    *parquet.GenericWriter[T]
		buf   [1]T
		zero  T
		start int64
		res   ConvertResult
	)
	for s.Scan() {
		row, repaired := nextRow()
		if repaired {
			res.Repaired++
		}
		if pw == nil {
			dst, err := openWriter()
			if err != nil {
				return res, err
			}
			wopts := append([]parquet.WriterOption{parquet.CreatedBy("dblog", buildinfo.Version, buildinfo.Revision)}, baseOpts...)
			pw = parquet.NewGenericWriter[T](dst, wopts...)
		}
		buf[0] = row
		if _, err := pw.Write(buf[:]); err != nil {
			return res, err
		}
		buf[0] = zero
		res.Rows++
		if res.Rows&127 == 0 && pw.Size()-start >= flushBytes {
			if err := pw.Flush(); err != nil {
				return res, err
			}
			start = pw.Size()
		}
	}
	if err := s.Err(); err != nil {
		return res, err
	}
	res.Skipped = s.Skipped()
	if pw != nil {
		stampFooter(pw, writerName, opts, hr, res)
		pw.SetKeyValueMetadata("source.cloud", "cloudwatch")
		if err := pw.Close(); err != nil {
			return res, err
		}
	}
	return res, nil
}
