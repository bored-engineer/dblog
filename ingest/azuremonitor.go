package ingest

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"path"
	"regexp"
	"strconv"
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

// AzureMonitorContainers lists the Azure Storage containers created by Azure
// Monitor Diagnostic Settings for supported database engines.
var AzureMonitorContainers = []string{
	"insights-logs-postgresqllogs",
	"insights-logs-mysqlslowlogs",
	"insights-logs-mysqlauditlogs",
	"insights-logs-errors",
	"insights-logs-sqlsecurityauditevents",
	"insights-logs-devopsoperationsaudit",
}

// AzureMonitorBlob describes a classified Azure Monitor PT1H.json diagnostic
// blob in an Azure Storage Account.
type AzureMonitorBlob struct {
	Supported     bool
	EngineFamily  EngineFamily
	Format        string // "text", "slow", "audit", "error"
	Container     string
	BlobPath      string
	Subscription  string
	ResourceGroup string
	Instance      string
	HourStart     time.Time
	HourEnd       time.Time
}

// IsComplete reports whether the blob's hourly window has elapsed plus grace.
func (b AzureMonitorBlob) IsComplete(now time.Time, grace time.Duration) bool {
	if b.HourEnd.IsZero() {
		return true
	}
	return !now.UTC().Before(b.HourEnd.Add(grace))
}

var (
	azureResourceIDRe = regexp.MustCompile(`(?i)resourceId=/SUBSCRIPTIONS/([^/]+)/RESOURCEGROUPS/([^/]+)/PROVIDERS/[^/]+/[^/]+/([^/]+)(?:/DATABASES/([^/]+))?/`)
	azureHourRe       = regexp.MustCompile(`(?i)/y=(\d{4})/m=(\d{2})/d=(\d{2})/h=(\d{2})/m=(\d{2})/PT1H\.json$`)
)

// ClassifyAzureMonitorBlob classifies an Azure Monitor diagnostic blob from
// its container name and blob path.
func ClassifyAzureMonitorBlob(container, blobPath string) AzureMonitorBlob {
	c := strings.ToLower(strings.TrimSpace(container))
	cleanBlob := strings.TrimPrefix(path.Clean("/"+blobPath), "/")

	var family EngineFamily
	var format string
	switch c {
	case "insights-logs-postgresqllogs":
		family, format = EnginePostgres, "text"
	case "insights-logs-mysqlslowlogs":
		family, format = EngineMariaDB, "slow"
	case "insights-logs-mysqlauditlogs":
		family, format = EngineMariaDB, "audit"
	case "insights-logs-errors":
		family, format = EngineSQLServer, "error"
	case "insights-logs-sqlsecurityauditevents", "insights-logs-devopsoperationsaudit":
		family, format = EngineSQLServer, "audit"
	default:
		return AzureMonitorBlob{}
	}

	if !strings.HasSuffix(strings.ToLower(cleanBlob), ".json") {
		return AzureMonitorBlob{}
	}

	b := AzureMonitorBlob{
		Supported:     true,
		EngineFamily:  family,
		Format:        format,
		Container:     c,
		BlobPath:      cleanBlob,
		Subscription:  "unknown",
		ResourceGroup: "unknown",
		Instance:      "unknown",
	}

	if m := azureResourceIDRe.FindStringSubmatch(cleanBlob); m != nil {
		b.Subscription = sanitizeSegment(strings.ToLower(m[1]))
		b.ResourceGroup = sanitizeSegment(strings.ToLower(m[2]))
		inst := strings.ToLower(m[3])
		if m[4] != "" {
			inst = inst + "_" + strings.ToLower(m[4])
		}
		b.Instance = sanitizeSegment(inst)
	}

	if m := azureHourRe.FindStringSubmatch("/" + cleanBlob); m != nil {
		year, _ := strconv.Atoi(m[1])
		month, _ := strconv.Atoi(m[2])
		day, _ := strconv.Atoi(m[3])
		hour, _ := strconv.Atoi(m[4])
		minute, _ := strconv.Atoi(m[5])
		b.HourStart = time.Date(year, time.Month(month), day, hour, minute, 0, 0, time.UTC)
		b.HourEnd = b.HourStart.Add(time.Hour)
	}

	return b
}

// AzureMonitorOutputKey returns the default partitioned destination blob key:
//
//	[prefix/]<subscription>/<resource-group>/<instance>/<container>/<blobPath>.parquet
func AzureMonitorOutputKey(prefix string, b AzureMonitorBlob) string {
	return AzureMonitorOutputKeyWithTemplate(PartitionTemplate{}, prefix, "", b)
}

// AzureMonitorOutputKeyWithTemplate renders the destination key for an
// AzureMonitorBlob using tmpl (or DefaultPartitionTemplate when zero).
func AzureMonitorOutputKeyWithTemplate(tmpl PartitionTemplate, prefix, org string, b AzureMonitorBlob) string {
	ts := b.HourStart
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	return tmpl.RenderKey(KeyContext{
		Prefix:   prefix,
		Cloud:    "azure",
		Org:      org,
		Account:  b.Subscription,
		Region:   b.ResourceGroup,
		Instance: b.Instance,
		Engine:   b.EngineFamily,
		Stream:   b.Container,
		Time:     ts,
		File:     b.Container + "/" + b.BlobPath + ".parquet",
	})
}

// AzureMonitorOptions configures streaming conversion of an Azure Monitor
// diagnostic PT1H.json blob.
type AzureMonitorOptions struct {
	Blob        AzureMonitorBlob
	Location    *time.Location
	SkipInvalid bool
	KeepRaw     bool
}

// ConvertAzureMonitor streams an Azure Monitor PT1H.json blob to Zstd Parquet
// via openWriter (called lazily on the first valid row).
func ConvertAzureMonitor(
	ctx context.Context,
	r io.Reader,
	opts AzureMonitorOptions,
	openWriter func() (io.Writer, error),
) (ConvertResult, error) {
	if !opts.Blob.Supported {
		return ConvertResult{}, fmt.Errorf("unsupported azure monitor blob %s/%s", opts.Blob.Container, opts.Blob.BlobPath)
	}
	if opts.Location == nil {
		opts.Location = time.UTC
	}

	hr := &hashingReader{ctx: ctx, r: r, sum: sha256.New()}
	logFile := opts.Blob.Container + "/" + opts.Blob.BlobPath
	convOpts := ConvertOptions{
		EngineFamily: opts.Blob.EngineFamily,
		Format:       opts.Blob.Format,
		LogFile:      logFile,
		Location:     opts.Location,
		SkipInvalid:  opts.SkipInvalid,
		KeepRaw:      opts.KeepRaw,
	}

	var res ConvertResult
	var err error
	switch opts.Blob.EngineFamily {
	case EnginePostgres:
		res, err = convertAzurePostgres(hr, convOpts, openWriter)
	case EngineMariaDB:
		res, err = convertAzureMariaDB(hr, convOpts, openWriter)
	case EngineSQLServer:
		res, err = convertAzureSQLServer(hr, convOpts, openWriter)
	default:
		return ConvertResult{}, fmt.Errorf("unsupported azure engine family %q", opts.Blob.EngineFamily)
	}
	if err != nil {
		return res, err
	}
	res.BytesRead = hr.size
	res.SHA256 = hr.digest()
	res.Empty = res.Rows == 0
	return res, nil
}

func convertAzurePostgres(hr *hashingReader, opts ConvertOptions, openWriter func() (io.Writer, error)) (ConvertResult, error) {
	s := postgres.NewAzureMonitorScanner(hr)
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
		pw.SetKeyValueMetadata("source.cloud", "azure-monitor")
		if err := pw.Close(); err != nil {
			return res, err
		}
	}
	return res, nil
}

func convertAzureMariaDB(hr *hashingReader, opts ConvertOptions, openWriter func() (io.Writer, error)) (ConvertResult, error) {
	if opts.Format == "audit" {
		s := mariadb.NewAzureMonitorAuditScanner(hr)
		s.Location = opts.Location
		s.SkipInvalid = opts.SkipInvalid
		s.KeepRaw = opts.KeepRaw
		return writeGenericAzure(hr, opts, "mylog", s, openWriter, mysqlparquet.AuditWriterOptions(), func() (mysqlparquet.AuditRow, bool) {
			return mysqlparquet.NewAuditRow(s.Entry(), opts.LogFile, s.Line())
		})
	}
	s := mariadb.NewAzureMonitorScanner(hr)
	s.Location = opts.Location
	s.SkipInvalid = opts.SkipInvalid
	rowOpts := mysqlparquet.Options{KeepRaw: opts.KeepRaw}
	return writeGenericAzure(hr, opts, "mylog", s, openWriter, mysqlparquet.SlowWriterOptions(), func() (mysqlparquet.SlowRow, bool) {
		return mysqlparquet.NewSlowRow(s.Entry(), opts.LogFile, s.Line(), rowOpts)
	})
}

func convertAzureSQLServer(hr *hashingReader, opts ConvertOptions, openWriter func() (io.Writer, error)) (ConvertResult, error) {
	if opts.Format == "audit" {
		s := sqlserver.NewAzureMonitorAuditScanner(hr)
		s.Location = opts.Location
		s.SkipInvalid = opts.SkipInvalid
		s.KeepRaw = opts.KeepRaw
		return writeGenericAzure(hr, opts, "mslog", s, openWriter, msparquet.AuditWriterOptions(), func() (msparquet.AuditRow, bool) {
			return msparquet.NewAuditRow(s.Entry(), opts.LogFile, s.Line())
		})
	}
	s := sqlserver.NewAzureMonitorScanner(hr)
	s.Location = opts.Location
	rowOpts := msparquet.Options{KeepRaw: opts.KeepRaw}
	return writeGenericAzure(hr, opts, "mslog", s, openWriter, msparquet.ErrorWriterOptions(), func() (msparquet.ErrorRow, bool) {
		return msparquet.NewErrorRow(s.Entry(), opts.LogFile, s.Line(), rowOpts)
	})
}

func writeGenericAzure[T any](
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
		pw.SetKeyValueMetadata("source.cloud", "azure-monitor")
		if err := pw.Close(); err != nil {
			return res, err
		}
	}
	return res, nil
}
