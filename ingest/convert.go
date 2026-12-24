package ingest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"io"
	"strconv"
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

const flushBytes int64 = 64 << 20

// SourceMeta describes the provenance attached to each Parquet row's source
// column and file footer metadata.
type SourceMeta struct {
	Service    string            // e.g. "rds", "cloudsql", "azure"
	Server     string            // e.g. RDS DBInstanceARN or identifier
	Attributes map[string]string // e.g. account, region, instance, engine
}

// ConvertOptions configures streaming log-to-Parquet conversion.
type ConvertOptions struct {
	EngineFamily EngineFamily
	Format       string // "text", "csv", "json", "error", "general", "slow", "audit", "agent"
	LogFile      string // Original log file path (recorded in log_file column & footer)
	Source       SourceMeta
	Location     *time.Location // Timezone for timestamps without offset; defaults to UTC
	SkipInvalid  bool           // Skip malformed lines instead of aborting
	KeepRaw      bool           // Retain raw record text where supported
}

// Convert streams database log entries from r and writes Zstd-compressed
// Parquet to the writer returned by openWriter.
//
// openWriter is called lazily on the first valid row so empty or zero-record
// log files never create empty objects in object storage. When openWriter is
// called, Convert flushes and closes the Parquet writer before returning,
// stamping provenance metadata in the Parquet footer.
func Convert(ctx context.Context, r io.Reader, opts ConvertOptions, openWriter func() (io.Writer, error)) (ConvertResult, error) {
	if opts.Location == nil {
		opts.Location = time.UTC
	}
	hr := &hashingReader{ctx: ctx, r: r, sum: sha256.New()}
	attrsJSON := marshalAttributes(opts.Source.Attributes)

	var res ConvertResult
	var err error
	switch opts.EngineFamily {
	case EnginePostgres:
		res, err = convertPostgres(hr, opts, attrsJSON, openWriter)
	case EngineMariaDB:
		res, err = convertMariaDB(hr, opts, attrsJSON, openWriter)
	case EngineSQLServer:
		res, err = convertSQLServer(hr, opts, attrsJSON, openWriter)
	default:
		return ConvertResult{}, fmt.Errorf("unsupported engine family %q", opts.EngineFamily)
	}
	if err != nil {
		return res, err
	}
	res.BytesRead = hr.size
	res.SHA256 = hr.digest()
	res.Empty = res.Rows == 0
	return res, nil
}

type hashingReader struct {
	ctx  context.Context
	r    io.Reader
	sum  hash.Hash
	size int64
}

func (h *hashingReader) Read(p []byte) (int, error) {
	if err := h.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := h.r.Read(p)
	if n > 0 {
		h.sum.Write(p[:n])
		h.size += int64(n)
	}
	return n, err
}

func (h *hashingReader) digest() string {
	return hex.EncodeToString(h.sum.Sum(nil))
}

func marshalAttributes(attrs map[string]string) string {
	if len(attrs) == 0 {
		return ""
	}
	b, _ := json.Marshal(attrs)
	return string(b)
}

func stampFooter(w interface{ SetKeyValueMetadata(string, string) }, writerName string, opts ConvertOptions, hr *hashingReader, res ConvertResult) {
	w.SetKeyValueMetadata("writer.name", writerName)
	w.SetKeyValueMetadata("writer.version", buildinfo.Version)
	w.SetKeyValueMetadata("writer.revision", buildinfo.Revision)
	w.SetKeyValueMetadata("source.path", opts.LogFile)
	w.SetKeyValueMetadata("source.format", opts.Format)
	w.SetKeyValueMetadata("source.sha256", hr.digest())
	w.SetKeyValueMetadata("source.size", strconv.FormatInt(hr.size, 10))
	w.SetKeyValueMetadata("source.dropped", strconv.FormatInt(res.Skipped, 10))
	w.SetKeyValueMetadata("source.repaired", strconv.FormatInt(res.Repaired, 10))
}

func convertPostgres(hr *hashingReader, opts ConvertOptions, attrsJSON string, openWriter func() (io.Writer, error)) (ConvertResult, error) {
	var scanner postgres.Scanner
	switch opts.Format {
	case "text", "":
		ts := postgres.NewTextScanner(hr)
		ts.Location = opts.Location
		ts.SkipInvalid = opts.SkipInvalid
		scanner = ts
	case "csv":
		cs := postgres.NewCSVScanner(hr)
		cs.Location = opts.Location
		cs.SkipInvalid = opts.SkipInvalid
		scanner = cs
	case "json":
		js := postgres.NewJSONScanner(hr)
		js.Location = opts.Location
		js.SkipInvalid = opts.SkipInvalid
		scanner = js
	default:
		return ConvertResult{}, fmt.Errorf("unsupported postgres log format %q", opts.Format)
	}

	var (
		pw    *parquet.GenericWriter[pgparquet.Row]
		buf   [1]pgparquet.Row
		start int64
		res   ConvertResult
		pgSrc *postgres.Source
	)
	if opts.Source.Service != "" || opts.Source.Server != "" || attrsJSON != "" {
		pgSrc = &postgres.Source{
			Service:    opts.Source.Service,
			Server:     opts.Source.Server,
			Attributes: attrsJSON,
		}
	}
	rowOpts := pgparquet.Options{KeepMessage: opts.KeepRaw}

	for scanner.Scan() {
		e := scanner.Entry()
		if pgSrc != nil {
			e.Source = pgSrc
		}
		row, repaired, err := pgparquet.NewRow(e, opts.LogFile, scanner.Line(), rowOpts)
		if err != nil {
			if opts.SkipInvalid {
				res.Skipped++
				continue
			}
			return res, fmt.Errorf("line %d: %w", scanner.Line(), err)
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
	if err := scanner.Err(); err != nil {
		return res, err
	}
	res.Skipped += scanner.Skipped()
	if pw != nil {
		stampFooter(pw, "pglog", opts, hr, res)
		if err := pw.Close(); err != nil {
			return res, err
		}
	}
	return res, nil
}

func convertMariaDB(hr *hashingReader, opts ConvertOptions, attrsJSON string, openWriter func() (io.Writer, error)) (ConvertResult, error) {
	var mySrc *mariadb.Source
	if opts.Source.Service != "" || opts.Source.Server != "" || attrsJSON != "" {
		mySrc = &mariadb.Source{
			Service:    opts.Source.Service,
			Server:     opts.Source.Server,
			Attributes: attrsJSON,
		}
	}
	if opts.Format == "audit" {
		s := mariadb.NewAuditScanner(hr)
		s.Location = opts.Location
		s.SkipInvalid = opts.SkipInvalid
		s.KeepRaw = opts.KeepRaw
		return writeGeneric(hr, opts, "mylog", s, openWriter, mysqlparquet.AuditWriterOptions(), func() (mysqlparquet.AuditRow, bool) {
			e := s.Entry()
			if mySrc != nil {
				e.Source = mySrc
			}
			return mysqlparquet.NewAuditRow(e, opts.LogFile, s.Line())
		})
	}

	var stream string
	switch opts.Format {
	case "error":
		stream = mariadb.ErrorLog
	case "general":
		stream = mariadb.GeneralLog
	case "slow":
		stream = mariadb.SlowLog
	case "json":
		stream = mariadb.JSONLog
	default:
		return ConvertResult{}, fmt.Errorf("unsupported mariadb/mysql log format %q", opts.Format)
	}
	s := mariadb.NewScanner(hr, stream)
	s.Location = opts.Location
	s.SkipInvalid = opts.SkipInvalid
	rowOpts := mysqlparquet.Options{KeepRaw: opts.KeepRaw}

	switch opts.Format {
	case "general":
		return writeGeneric(hr, opts, "mylog", s, openWriter, mysqlparquet.GeneralWriterOptions(), func() (mysqlparquet.GeneralRow, bool) {
			e := s.Entry()
			if mySrc != nil {
				e.Source = mySrc
			}
			return mysqlparquet.NewGeneralRow(e, opts.LogFile, s.Line(), rowOpts)
		})
	case "slow":
		return writeGeneric(hr, opts, "mylog", s, openWriter, mysqlparquet.SlowWriterOptions(), func() (mysqlparquet.SlowRow, bool) {
			e := s.Entry()
			if mySrc != nil {
				e.Source = mySrc
			}
			return mysqlparquet.NewSlowRow(e, opts.LogFile, s.Line(), rowOpts)
		})
	default: // "error", "json"
		return writeGeneric(hr, opts, "mylog", s, openWriter, mysqlparquet.ErrorWriterOptions(), func() (mysqlparquet.ErrorRow, bool) {
			e := s.Entry()
			if mySrc != nil {
				e.Source = mySrc
			}
			return mysqlparquet.NewErrorRow(e, opts.LogFile, s.Line(), rowOpts)
		})
	}
}

func convertSQLServer(hr *hashingReader, opts ConvertOptions, attrsJSON string, openWriter func() (io.Writer, error)) (ConvertResult, error) {
	var msSrc *sqlserver.Source
	if opts.Source.Service != "" || opts.Source.Server != "" || attrsJSON != "" {
		msSrc = &sqlserver.Source{
			Service:    opts.Source.Service,
			Server:     opts.Source.Server,
			Attributes: attrsJSON,
		}
	}
	if opts.Format == "audit" {
		s := sqlserver.NewAuditScanner(hr)
		s.Location = opts.Location
		s.SkipInvalid = opts.SkipInvalid
		s.KeepRaw = opts.KeepRaw
		return writeGeneric(hr, opts, "mslog", s, openWriter, msparquet.AuditWriterOptions(), func() (msparquet.AuditRow, bool) {
			e := s.Entry()
			if msSrc != nil {
				e.Source = msSrc
			}
			return msparquet.NewAuditRow(e, opts.LogFile, s.Line())
		})
	}

	var stream string
	switch opts.Format {
	case "error":
		stream = sqlserver.ErrorLog
	case "agent":
		stream = sqlserver.AgentLog
	default:
		return ConvertResult{}, fmt.Errorf("unsupported sqlserver log format %q", opts.Format)
	}
	s := sqlserver.NewScanner(hr, stream)
	s.Location = opts.Location
	rowOpts := msparquet.Options{KeepRaw: opts.KeepRaw}

	if opts.Format == "agent" {
		return writeGeneric(hr, opts, "mslog", s, openWriter, msparquet.AgentWriterOptions(), func() (msparquet.AgentRow, bool) {
			e := s.Entry()
			if msSrc != nil {
				e.Source = msSrc
			}
			return msparquet.NewAgentRow(e, opts.LogFile, s.Line(), rowOpts)
		})
	}
	return writeGeneric(hr, opts, "mslog", s, openWriter, msparquet.ErrorWriterOptions(), func() (msparquet.ErrorRow, bool) {
		e := s.Entry()
		if msSrc != nil {
			e.Source = msSrc
		}
		return msparquet.NewErrorRow(e, opts.LogFile, s.Line(), rowOpts)
	})
}

type baseScanner interface {
	Scan() bool
	Err() error
	Skipped() int64
}

func writeGeneric[T any](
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
		if err := pw.Close(); err != nil {
			return res, err
		}
	}
	return res, nil
}
