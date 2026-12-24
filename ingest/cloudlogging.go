package ingest

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"path"
	"strings"
	"sync"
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

// CloudLoggingKind identifies the database log type of a Google Cloud Logging
// GCS sink object path.
type CloudLoggingKind struct {
	Supported    bool
	EngineFamily EngineFamily
	Format       string // "text", "error", "general", "slow", "agent", or "data_access" (mixed pgAudit + MySQL audit)
}

// ClassifyCloudLoggingPath inspects a Cloud Logging GCS sink object path such as
// "cloudsql.googleapis.com/postgres.log/2026/12/23/22:00:00_22:59:59_S0.json"
// and returns how dblog should parse it.
func ClassifyCloudLoggingPath(objectPath string) CloudLoggingKind {
	clean := strings.TrimPrefix(path.Clean("/"+objectPath), "/")
	lower := strings.ToLower(clean)

	// Cloud Logging GCS sinks write .json (or optionally compressed .json.gz).
	if !strings.HasSuffix(lower, ".json") && !strings.HasSuffix(lower, ".json.gz") {
		return CloudLoggingKind{}
	}

	switch {
	case strings.HasPrefix(lower, "cloudsql.googleapis.com/postgres.log/"),
		strings.HasPrefix(lower, "alloydb.googleapis.com/postgres.log/"):
		return CloudLoggingKind{Supported: true, EngineFamily: EnginePostgres, Format: "text"}
	case strings.HasPrefix(lower, "cloudsql.googleapis.com/mysql.err/"):
		return CloudLoggingKind{Supported: true, EngineFamily: EngineMariaDB, Format: "error"}
	case strings.HasPrefix(lower, "cloudsql.googleapis.com/mysql-general.log/"):
		return CloudLoggingKind{Supported: true, EngineFamily: EngineMariaDB, Format: "general"}
	case strings.HasPrefix(lower, "cloudsql.googleapis.com/mysql-slow.log/"):
		return CloudLoggingKind{Supported: true, EngineFamily: EngineMariaDB, Format: "slow"}
	case strings.HasPrefix(lower, "cloudsql.googleapis.com/sqlserver.err/"):
		return CloudLoggingKind{Supported: true, EngineFamily: EngineSQLServer, Format: "error"}
	case strings.HasPrefix(lower, "cloudsql.googleapis.com/sqlagent.out/"):
		return CloudLoggingKind{Supported: true, EngineFamily: EngineSQLServer, Format: "agent"}
	case strings.HasPrefix(lower, "cloudaudit.googleapis.com/data_access/"):
		return CloudLoggingKind{Supported: true, Format: "data_access"}
	default:
		return CloudLoggingKind{}
	}
}

// Partition identifies a single (project/account, region, instance) output
// partition for demultiplexed cloud logs.
type Partition struct {
	Project  string
	Region   string
	Instance string
}

// PartitionOutput describes one Parquet file written during demultiplexed
// conversion.
type PartitionOutput struct {
	Partition Partition
	Key       string
	Format    string
	Rows      int64
	Repaired  int64
}

// CloudLoggingOptions configures demultiplexed conversion of a Google Cloud
// Logging GCS sink object.
type CloudLoggingOptions struct {
	ObjectPath   string            // Original GCS object path
	OutputPrefix string            // Optional prefix prepended before rendered partition key
	Partition    PartitionTemplate // Optional destination partition template (defaults to project/region/instance/file)
	Org          string            // Optional org/tenant label for {org}
	Kind         CloudLoggingKind
	Location     *time.Location
	SkipInvalid  bool
	KeepRaw      bool
}

// CloudLoggingResult summarizes all Parquet files produced from one Cloud
// Logging GCS sink object.
type CloudLoggingResult struct {
	Outputs []PartitionOutput
	Skipped int64
}

// PartitionWriterFactory opens a streaming Parquet writer for a given output
// object key. The returned io.WriteCloser is closed after the Parquet footer
// is flushed; callers should abort the upload if Close is not called or if an
// error occurs.
type PartitionWriterFactory func(ctx context.Context, key string) (io.WriteCloser, error)

// ConvertCloudLogging reads a Google Cloud Logging NDJSON stream (such as an
// org-level GCS sink object containing logs from many projects/instances),
// demultiplexes entries by (project, region, instance), and streams Zstd
// Parquet files to openPartition.
func ConvertCloudLogging(
	ctx context.Context,
	r io.Reader,
	opts CloudLoggingOptions,
	openPartition PartitionWriterFactory,
) (CloudLoggingResult, error) {
	if !opts.Kind.Supported {
		return CloudLoggingResult{}, fmt.Errorf("unsupported cloud logging object %q", opts.ObjectPath)
	}
	if opts.Location == nil {
		opts.Location = time.UTC
	}

	if opts.Kind.Format == "data_access" {
		return convertCloudLoggingDataAccess(ctx, r, opts, openPartition)
	}

	switch opts.Kind.EngineFamily {
	case EnginePostgres:
		return convertCloudLoggingPostgres(ctx, r, opts, "", openPartition)
	case EngineMariaDB:
		return convertCloudLoggingMariaDB(ctx, r, opts, openPartition)
	case EngineSQLServer:
		return convertCloudLoggingSQLServer(ctx, r, opts, openPartition)
	default:
		return CloudLoggingResult{}, fmt.Errorf("unsupported cloud logging engine %q", opts.Kind.EngineFamily)
	}
}

// ExtractGCPPartition extracts (project, region, instance) from the JSON
// source.attributes and source.server populated by cloudlog.CloudLogging.
func ExtractGCPPartition(server, attributes string) Partition {
	p := Partition{
		Project:  "unknown",
		Region:   "unknown",
		Instance: "unknown",
	}
	if attributes != "" {
		var attrs struct {
			Resource struct {
				Labels map[string]string `json:"labels"`
			} `json:"resource"`
		}
		if json.Unmarshal([]byte(attributes), &attrs) == nil {
			labels := attrs.Resource.Labels
			if v := strings.TrimSpace(labels["project_id"]); v != "" {
				p.Project = sanitizeSegment(v)
			}
			if v := strings.TrimSpace(labels["region"]); v != "" {
				p.Region = sanitizeSegment(v)
			} else if v := strings.TrimSpace(labels["location"]); v != "" {
				p.Region = sanitizeSegment(v)
			}
			// Cloud SQL uses database_id = "<project>:<instance>".
			// AlloyDB uses instance_id (and cluster_id).
			if v := strings.TrimSpace(labels["database_id"]); v != "" {
				if idx := strings.IndexByte(v, ':'); idx >= 0 && idx+1 < len(v) {
					if p.Project == "unknown" && idx > 0 {
						p.Project = sanitizeSegment(v[:idx])
					}
					v = v[idx+1:]
				}
				p.Instance = sanitizeSegment(v)
			} else if v := strings.TrimSpace(labels["instance_id"]); v != "" {
				p.Instance = sanitizeSegment(v)
			} else if v := strings.TrimSpace(labels["cluster_id"]); v != "" {
				p.Instance = sanitizeSegment(v)
			}
		}
	}
	if p.Instance == "unknown" && server != "" {
		v := server
		if idx := strings.IndexByte(v, ':'); idx >= 0 && idx+1 < len(v) {
			if p.Project == "unknown" && idx > 0 {
				p.Project = sanitizeSegment(v[:idx])
			}
			v = v[idx+1:]
		}
		p.Instance = sanitizeSegment(v)
	}
	return p
}

func sanitizeSegment(s string) string {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "/", "_")
	if s == "" || s == "." || s == ".." {
		return "unknown"
	}
	return s
}

func cloudLoggingOutputKey(opts CloudLoggingOptions, p Partition, extraSuffix string) string {
	clean := strings.TrimPrefix(path.Clean("/"+opts.ObjectPath), "/")
	suffix := ".parquet"
	if extraSuffix != "" {
		suffix = "." + extraSuffix + ".parquet"
	}
	stream := opts.Kind.Format
	if extraSuffix != "" {
		stream = extraSuffix
	}
	return opts.Partition.RenderKey(KeyContext{
		Prefix:   opts.OutputPrefix,
		Cloud:    "gcp",
		Org:      opts.Org,
		Account:  p.Project,
		Region:   p.Region,
		Instance: p.Instance,
		Engine:   opts.Kind.EngineFamily,
		Stream:   stream,
		Time:     time.Now().UTC(),
		File:     clean + suffix,
	})
}

type demuxWriter[T any] struct {
	ctx        context.Context
	writerName string
	opts       CloudLoggingOptions
	extraSuf   string
	baseOpts   []parquet.WriterOption
	open       PartitionWriterFactory
	writers    map[string]*partitionState[T]
	order      []string
}

type partitionState[T any] struct {
	partition Partition
	key       string
	wc        io.WriteCloser
	pw        *parquet.GenericWriter[T]
	buf       [1]T
	start     int64
	rows      int64
	repaired  int64
}

func newDemuxWriter[T any](
	ctx context.Context,
	writerName string,
	opts CloudLoggingOptions,
	extraSuffix string,
	baseOpts []parquet.WriterOption,
	open PartitionWriterFactory,
) *demuxWriter[T] {
	return &demuxWriter[T]{
		ctx:        ctx,
		writerName: writerName,
		opts:       opts,
		extraSuf:   extraSuffix,
		baseOpts:   baseOpts,
		open:       open,
		writers:    make(map[string]*partitionState[T]),
	}
}

func (d *demuxWriter[T]) write(p Partition, row T, repaired bool) error {
	key := cloudLoggingOutputKey(d.opts, p, d.extraSuf)
	st, ok := d.writers[key]
	if !ok {
		wc, err := d.open(d.ctx, key)
		if err != nil {
			return err
		}
		wopts := append([]parquet.WriterOption{parquet.CreatedBy("dblog", buildinfo.Version, buildinfo.Revision)}, d.baseOpts...)
		st = &partitionState[T]{
			partition: p,
			key:       key,
			wc:        wc,
			pw:        parquet.NewGenericWriter[T](wc, wopts...),
		}
		d.writers[key] = st
		d.order = append(d.order, key)
	}
	var zero T
	st.buf[0] = row
	if _, err := st.pw.Write(st.buf[:]); err != nil {
		return err
	}
	st.buf[0] = zero
	st.rows++
	if repaired {
		st.repaired++
	}
	if st.rows&127 == 0 && st.pw.Size()-st.start >= flushBytes {
		if err := st.pw.Flush(); err != nil {
			return err
		}
		st.start = st.pw.Size()
	}
	return nil
}

func (d *demuxWriter[T]) abort() {
	for _, k := range d.order {
		_ = d.writers[k].wc.Close()
	}
}

func (d *demuxWriter[T]) closeAll(format string) ([]PartitionOutput, error) {
	outputs := make([]PartitionOutput, 0, len(d.order))
	for _, k := range d.order {
		st := d.writers[k]
		st.pw.SetKeyValueMetadata("writer.name", d.writerName)
		st.pw.SetKeyValueMetadata("writer.version", buildinfo.Version)
		st.pw.SetKeyValueMetadata("writer.revision", buildinfo.Revision)
		st.pw.SetKeyValueMetadata("source.path", d.opts.ObjectPath)
		st.pw.SetKeyValueMetadata("source.format", format)
		st.pw.SetKeyValueMetadata("source.cloud", "cloud-logging")
		if err := st.pw.Close(); err != nil {
			_ = st.wc.Close()
			return outputs, fmt.Errorf("close parquet writer (%s): %w", st.key, err)
		}
		if err := st.wc.Close(); err != nil {
			return outputs, fmt.Errorf("close partition sink (%s): %w", st.key, err)
		}
		outputs = append(outputs, PartitionOutput{
			Partition: st.partition,
			Key:       st.key,
			Format:    format,
			Rows:      st.rows,
			Repaired:  st.repaired,
		})
	}
	return outputs, nil
}

func convertCloudLoggingPostgres(
	ctx context.Context,
	r io.Reader,
	opts CloudLoggingOptions,
	extraSuffix string,
	openPartition PartitionWriterFactory,
) (CloudLoggingResult, error) {
	s := postgres.NewCloudLoggingScanner(r)
	s.Location = opts.Location
	s.SkipInvalid = opts.SkipInvalid
	rowOpts := pgparquet.Options{KeepMessage: opts.KeepRaw}

	dw := newDemuxWriter[pgparquet.Row](ctx, "pglog", opts, extraSuffix, pgparquet.WriterOptions(), openPartition)
	var skipped int64

	for s.Scan() {
		if err := ctx.Err(); err != nil {
			dw.abort()
			return CloudLoggingResult{}, err
		}
		e := s.Entry()
		var server, attrs string
		if e.Source != nil {
			server, attrs = e.Source.Server, e.Source.Attributes
		}
		p := ExtractGCPPartition(server, attrs)
		row, repaired, err := pgparquet.NewRow(e, opts.ObjectPath, s.Line(), rowOpts)
		if err != nil {
			if opts.SkipInvalid {
				skipped++
				continue
			}
			dw.abort()
			return CloudLoggingResult{}, fmt.Errorf("line %d: %w", s.Line(), err)
		}
		if err := dw.write(p, row, repaired); err != nil {
			dw.abort()
			return CloudLoggingResult{}, err
		}
	}
	if err := s.Err(); err != nil {
		dw.abort()
		return CloudLoggingResult{}, err
	}
	format := opts.Kind.Format
	if extraSuffix != "" {
		format = extraSuffix
	}
	outputs, err := dw.closeAll(format)
	if err != nil {
		return CloudLoggingResult{}, err
	}
	return CloudLoggingResult{Outputs: outputs, Skipped: skipped + s.Skipped()}, nil
}

func convertCloudLoggingMariaDB(
	ctx context.Context,
	r io.Reader,
	opts CloudLoggingOptions,
	openPartition PartitionWriterFactory,
) (CloudLoggingResult, error) {
	var stream string
	switch opts.Kind.Format {
	case "error":
		stream = mariadb.ErrorLog
	case "general":
		stream = mariadb.GeneralLog
	case "slow":
		stream = mariadb.SlowLog
	default:
		return CloudLoggingResult{}, fmt.Errorf("unsupported mariadb cloud logging format %q", opts.Kind.Format)
	}
	s := mariadb.NewCloudLoggingScanner(r, stream)
	s.Location = opts.Location
	s.SkipInvalid = opts.SkipInvalid
	rowOpts := mysqlparquet.Options{KeepRaw: opts.KeepRaw}

	switch opts.Kind.Format {
	case "general":
		return runMariaDemux(ctx, s, opts, mysqlparquet.GeneralWriterOptions(), func(e mariadb.Entry, line int64) (mysqlparquet.GeneralRow, bool) {
			return mysqlparquet.NewGeneralRow(e, opts.ObjectPath, line, rowOpts)
		}, openPartition)
	case "slow":
		return runMariaDemux(ctx, s, opts, mysqlparquet.SlowWriterOptions(), func(e mariadb.Entry, line int64) (mysqlparquet.SlowRow, bool) {
			return mysqlparquet.NewSlowRow(e, opts.ObjectPath, line, rowOpts)
		}, openPartition)
	default:
		return runMariaDemux(ctx, s, opts, mysqlparquet.ErrorWriterOptions(), func(e mariadb.Entry, line int64) (mysqlparquet.ErrorRow, bool) {
			return mysqlparquet.NewErrorRow(e, opts.ObjectPath, line, rowOpts)
		}, openPartition)
	}
}

func runMariaDemux[T any](
	ctx context.Context,
	s *mariadb.CloudScanner,
	opts CloudLoggingOptions,
	baseOpts []parquet.WriterOption,
	toRow func(mariadb.Entry, int64) (T, bool),
	openPartition PartitionWriterFactory,
) (CloudLoggingResult, error) {
	dw := newDemuxWriter[T](ctx, "mylog", opts, "", baseOpts, openPartition)
	for s.Scan() {
		if err := ctx.Err(); err != nil {
			dw.abort()
			return CloudLoggingResult{}, err
		}
		e := s.Entry()
		var server, attrs string
		if e.Source != nil {
			server, attrs = e.Source.Server, e.Source.Attributes
		}
		p := ExtractGCPPartition(server, attrs)
		row, repaired := toRow(e, s.Line())
		if err := dw.write(p, row, repaired); err != nil {
			dw.abort()
			return CloudLoggingResult{}, err
		}
	}
	if err := s.Err(); err != nil {
		dw.abort()
		return CloudLoggingResult{}, err
	}
	outputs, err := dw.closeAll(opts.Kind.Format)
	if err != nil {
		return CloudLoggingResult{}, err
	}
	return CloudLoggingResult{Outputs: outputs, Skipped: s.Skipped()}, nil
}

func convertCloudLoggingMariaDBAudit(
	ctx context.Context,
	r io.Reader,
	opts CloudLoggingOptions,
	openPartition PartitionWriterFactory,
) (CloudLoggingResult, error) {
	s := mariadb.NewCloudLoggingAuditScanner(r)
	s.Location = opts.Location
	s.SkipInvalid = opts.SkipInvalid
	s.KeepRaw = opts.KeepRaw

	dw := newDemuxWriter[mysqlparquet.AuditRow](ctx, "mylog", opts, "mysqlaudit", mysqlparquet.AuditWriterOptions(), openPartition)
	for s.Scan() {
		if err := ctx.Err(); err != nil {
			dw.abort()
			return CloudLoggingResult{}, err
		}
		e := s.Entry()
		var server, attrs string
		if e.Source != nil {
			server, attrs = e.Source.Server, e.Source.Attributes
		}
		p := ExtractGCPPartition(server, attrs)
		row, repaired := mysqlparquet.NewAuditRow(e, opts.ObjectPath, s.Line())
		if err := dw.write(p, row, repaired); err != nil {
			dw.abort()
			return CloudLoggingResult{}, err
		}
	}
	if err := s.Err(); err != nil {
		dw.abort()
		return CloudLoggingResult{}, err
	}
	outputs, err := dw.closeAll("audit")
	if err != nil {
		return CloudLoggingResult{}, err
	}
	return CloudLoggingResult{Outputs: outputs, Skipped: s.Skipped()}, nil
}

func convertCloudLoggingSQLServer(
	ctx context.Context,
	r io.Reader,
	opts CloudLoggingOptions,
	openPartition PartitionWriterFactory,
) (CloudLoggingResult, error) {
	stream := sqlserver.ErrorLog
	if opts.Kind.Format == "agent" {
		stream = sqlserver.AgentLog
	}
	s := sqlserver.NewCloudLoggingScanner(r, stream)
	s.Location = opts.Location
	rowOpts := msparquet.Options{KeepRaw: opts.KeepRaw}

	if opts.Kind.Format == "agent" {
		dw := newDemuxWriter[msparquet.AgentRow](ctx, "mslog", opts, "", msparquet.AgentWriterOptions(), openPartition)
		for s.Scan() {
			if err := ctx.Err(); err != nil {
				dw.abort()
				return CloudLoggingResult{}, err
			}
			e := s.Entry()
			var server, attrs string
			if e.Source != nil {
				server, attrs = e.Source.Server, e.Source.Attributes
			}
			p := ExtractGCPPartition(server, attrs)
			row, repaired := msparquet.NewAgentRow(e, opts.ObjectPath, s.Line(), rowOpts)
			if err := dw.write(p, row, repaired); err != nil {
				dw.abort()
				return CloudLoggingResult{}, err
			}
		}
		if err := s.Err(); err != nil {
			dw.abort()
			return CloudLoggingResult{}, err
		}
		outputs, err := dw.closeAll("agent")
		if err != nil {
			return CloudLoggingResult{}, err
		}
		return CloudLoggingResult{Outputs: outputs, Skipped: s.Skipped()}, nil
	}

	dw := newDemuxWriter[msparquet.ErrorRow](ctx, "mslog", opts, "", msparquet.ErrorWriterOptions(), openPartition)
	for s.Scan() {
		if err := ctx.Err(); err != nil {
			dw.abort()
			return CloudLoggingResult{}, err
		}
		e := s.Entry()
		var server, attrs string
		if e.Source != nil {
			server, attrs = e.Source.Server, e.Source.Attributes
		}
		p := ExtractGCPPartition(server, attrs)
		row, repaired := msparquet.NewErrorRow(e, opts.ObjectPath, s.Line(), rowOpts)
		if err := dw.write(p, row, repaired); err != nil {
			dw.abort()
			return CloudLoggingResult{}, err
		}
	}
	if err := s.Err(); err != nil {
		dw.abort()
		return CloudLoggingResult{}, err
	}
	outputs, err := dw.closeAll("error")
	if err != nil {
		return CloudLoggingResult{}, err
	}
	return CloudLoggingResult{Outputs: outputs, Skipped: s.Skipped()}, nil
}

// convertCloudLoggingDataAccess streams a single cloudaudit.googleapis.com/data_access
// NDJSON file in one pass, routing PgAuditEntry lines to the PostgreSQL scanner
// and MysqlAuditEntry lines to the MariaDB audit scanner while dropping non-DB
// Data Access audit logs.
func convertCloudLoggingDataAccess(
	ctx context.Context,
	r io.Reader,
	opts CloudLoggingOptions,
	openPartition PartitionWriterFactory,
) (CloudLoggingResult, error) {
	pgPR, pgPW := io.Pipe()
	myPR, myPW := io.Pipe()

	var (
		wg            sync.WaitGroup
		pgRes, myRes  CloudLoggingResult
		pgErr, myErr  error
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		pgRes, pgErr = convertCloudLoggingPostgres(ctx, pgPR, opts, "pgaudit", openPartition)
		_ = pgPR.CloseWithError(pgErr)
	}()
	go func() {
		defer wg.Done()
		myRes, myErr = convertCloudLoggingMariaDBAudit(ctx, myPR, opts, openPartition)
		_ = myPR.CloseWithError(myErr)
	}()

	br := bufio.NewReaderSize(r, 256<<10)
	var readErr error
	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			if bytes.Contains(line, []byte("PgAuditEntry")) {
				if _, werr := pgPW.Write(line); werr != nil {
					readErr = werr
					break
				}
			} else if bytes.Contains(line, []byte("MysqlAuditEntry")) {
				if _, werr := myPW.Write(line); werr != nil {
					readErr = werr
					break
				}
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			readErr = err
			break
		}
	}

	if readErr != nil {
		_ = pgPW.CloseWithError(readErr)
		_ = myPW.CloseWithError(readErr)
	} else {
		_ = pgPW.Close()
		_ = myPW.Close()
	}
	wg.Wait()

	if readErr != nil {
		return CloudLoggingResult{}, readErr
	}
	if pgErr != nil {
		return CloudLoggingResult{}, pgErr
	}
	if myErr != nil {
		return CloudLoggingResult{}, myErr
	}

	out := CloudLoggingResult{
		Outputs: append(pgRes.Outputs, myRes.Outputs...),
		Skipped: pgRes.Skipped + myRes.Skipped,
	}
	return out, nil
}
