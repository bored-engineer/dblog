// Package parquet defines the Parquet row schemas and writer options for MariaDB and MySQL logs.
package parquet

import (
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/bored-engineer/dblog/mariadb"
	goparquet "github.com/parquet-go/parquet-go"
	"github.com/parquet-go/parquet-go/compress/zstd"
)

// ErrorRow is the Parquet schema for .mysql_error.parquet files.
type ErrorRow struct {
	Timestamp  time.Time `parquet:"timestamp,optional,timestamp(microsecond:utc),delta"`
	ThreadID   string    `parquet:"thread_id,optional,dict"`
	Severity   string    `parquet:"severity,optional,dict"`
	Code       string    `parquet:"error_code,optional,dict"`
	Component  string    `parquet:"component,optional,dict"`
	UserHost   string    `parquet:"user_host,optional,dict"`
	Message    string    `parquet:"message,optional"`
	Raw        string    `parquet:"raw,optional"`
	ErrSymbol  string    `parquet:"err_symbol,optional,dict"`
	SQLState   string    `parquet:"sql_state,optional,dict"`
	SourceFile string    `parquet:"source_file,optional,dict"`
	SourceLine *int32    `parquet:"source_line,dict"`
	Function   string    `parquet:"function,optional,dict"`
	Priority   *int32    `parquet:"prio,dict"`
	File       string    `parquet:"log_file,dict"`
	Line       int64     `parquet:"log_line,delta"`
	Source     *Source   `parquet:"source,optional"`
}

// GeneralRow is the Parquet schema for .mysql_general.parquet files.
type GeneralRow struct {
	Timestamp time.Time `parquet:"timestamp,optional,timestamp(microsecond:utc),delta"`
	ThreadID  *int64    `parquet:"thread_id,dict"`
	Command   string    `parquet:"command,optional,dict"`
	Message   string    `parquet:"message,optional"`
	Raw       string    `parquet:"raw,optional"`
	File      string    `parquet:"log_file,dict"`
	Line      int64     `parquet:"log_line,delta"`
	Source    *Source   `parquet:"source,optional"`
}

// SlowRow is the Parquet schema for .mysql_slow.parquet files.
type SlowRow struct {
	Timestamp            time.Time `parquet:"timestamp,optional,timestamp(microsecond:utc),delta"`
	ThreadID             *int64    `parquet:"thread_id,dict"`
	Command              string    `parquet:"command,optional,dict"`
	UserHost             string    `parquet:"user_host,optional,dict"`
	QueryTimeUS          *int64    `parquet:"query_time_us"`
	LockTimeUS           *int64    `parquet:"lock_time_us"`
	RowsSent             *int64    `parquet:"rows_sent"`
	RowsExamined         *int64    `parquet:"rows_examined"`
	Database             string    `parquet:"database,optional,dict"`
	Errno                *int32    `parquet:"errno,dict"`
	Killed               *int32    `parquet:"killed,dict"`
	BytesReceived        *int64    `parquet:"bytes_received"`
	BytesSent            *int64    `parquet:"bytes_sent"`
	CreatedTmpTables     *int64    `parquet:"created_tmp_tables,dict"`
	CreatedTmpDiskTables *int64    `parquet:"created_tmp_disk_tables,dict"`
	RowsAffected         *int64    `parquet:"rows_affected"`
	QCHit                *bool     `parquet:"qc_hit"`
	FullScan             *bool     `parquet:"full_scan"`
	FullJoin             *bool     `parquet:"full_join"`
	Filesort             *bool     `parquet:"filesort"`
	FilesortOnDisk       *bool     `parquet:"filesort_on_disk"`
	StartTime            time.Time `parquet:"start_time,optional,timestamp(microsecond:utc),delta"`
	EndTime              time.Time `parquet:"end_time,optional,timestamp(microsecond:utc),delta"`
	Extra                string    `parquet:"extra,optional"`
	Message              string    `parquet:"message,optional"`
	Raw                  string    `parquet:"raw,optional"`
	File                 string    `parquet:"log_file,dict"`
	Line                 int64     `parquet:"log_line,delta"`
	Source               *Source   `parquet:"source,optional"`
}

// AuditRow is the Parquet schema for .mysql_audit.parquet files.
type AuditRow struct {
	Timestamp            time.Time `parquet:"timestamp,optional,timestamp(microsecond:utc),delta"`
	ServerHost           string    `parquet:"server_host,optional,dict"`
	Username             string    `parquet:"username,optional,dict"`
	Host                 string    `parquet:"host,optional,dict"`
	ConnectionID         int64     `parquet:"connection_id,dict"`
	QueryID              int64     `parquet:"query_id,delta"`
	Operation            string    `parquet:"operation,dict"`
	Database             string    `parquet:"database,optional,dict"`
	Object               string    `parquet:"object,optional"`
	ExtraFields          string    `parquet:"extra_fields,optional,dict"`
	ReturnCode           int32     `parquet:"return_code,dict"`
	Class                string    `parquet:"class,optional,dict"`
	SQLCommand           string    `parquet:"sql_command,optional,dict"`
	IP                   string    `parquet:"ip,optional,dict"`
	OSUser               string    `parquet:"os_user,optional,dict"`
	ProxyUser            string    `parquet:"proxy_user,optional,dict"`
	PrivUser             string    `parquet:"priv_user,optional,dict"`
	LoginUser            string    `parquet:"login_user,optional,dict"`
	Query                string    `parquet:"query,optional"`
	QueryTimeUS          *int64    `parquet:"query_time_us"`
	BytesSent            *int64    `parquet:"bytes_sent"`
	BytesReceived        *int64    `parquet:"bytes_received"`
	RowsSent             *int64    `parquet:"rows_sent"`
	RowsExamined         *int64    `parquet:"rows_examined"`
	ConnectionAttributes string    `parquet:"connection_attributes,optional,dict"`
	ServerID             *int64    `parquet:"server_id,dict"`
	ServerVersion        string    `parquet:"server_version,optional,dict"`
	OSVersion            string    `parquet:"os_version,optional,dict"`
	Raw                  string    `parquet:"raw,optional"`
	File                 string    `parquet:"log_file,dict"`
	Line                 int64     `parquet:"log_line,delta"`
	Source               *Source   `parquet:"source,optional"`
}

// Source describes where a record came from, as recorded by a log service. It is
// null for entries without a Source, such as those of plain log files.
type Source struct {
	Service       string    `parquet:"service,optional,dict"`
	Server        string    `parquet:"server,optional,dict"`
	EventID       string    `parquet:"event_id,optional"`
	Timestamp     time.Time `parquet:"timestamp,optional,timestamp(microsecond:utc),delta"`
	IngestionTime time.Time `parquet:"ingestion_time,optional,timestamp(microsecond:utc),delta"`
	// Attributes is a JSON object.
	Attributes string `parquet:"attributes,optional,dict"`
}

// Options controls conversion from mariadb.Entry to Parquet rows.
type Options struct {
	// KeepRaw retains the raw record text in the Raw column.
	KeepRaw bool
}

// ErrorBloomFilters returns the Split Block Bloom filter configuration for ErrorRow writers.
func ErrorBloomFilters() goparquet.WriterOption {
	return goparquet.BloomFilters(
		goparquet.SplitBlockFilter(10, "thread_id"),
		goparquet.SplitBlockFilter(10, "error_code"),
		goparquet.SplitBlockFilter(10, "err_symbol"),
		goparquet.SplitBlockFilter(10, "user_host"),
	)
}

// GeneralBloomFilters returns the Split Block Bloom filter configuration for GeneralRow writers.
func GeneralBloomFilters() goparquet.WriterOption {
	return goparquet.BloomFilters(
		goparquet.SplitBlockFilter(10, "thread_id"),
	)
}

// SlowBloomFilters returns the Split Block Bloom filter configuration for SlowRow writers.
func SlowBloomFilters() goparquet.WriterOption {
	return goparquet.BloomFilters(
		goparquet.SplitBlockFilter(10, "thread_id"),
		goparquet.SplitBlockFilter(10, "user_host"),
		goparquet.SplitBlockFilter(10, "database"),
	)
}

// AuditBloomFilters returns the Split Block Bloom filter configuration for AuditRow writers.
func AuditBloomFilters() goparquet.WriterOption {
	return goparquet.BloomFilters(
		goparquet.SplitBlockFilter(10, "username"),
		goparquet.SplitBlockFilter(10, "host"),
		goparquet.SplitBlockFilter(10, "ip"),
		goparquet.SplitBlockFilter(10, "connection_id"),
		goparquet.SplitBlockFilter(10, "database"),
	)
}

// Long strings otherwise get copied uncompressed into page headers and
// footer bounds. Keep statistics on the other columns for filtering.
func baseWriterOptions(filters goparquet.WriterOption, longText ...string) []goparquet.WriterOption {
	opts := []goparquet.WriterOption{
		goparquet.Compression(&zstd.Codec{}),
		goparquet.PageBufferSize(1 << 20),
		goparquet.DictionaryMaxBytes(1 << 20),
		goparquet.MaxRowsPerRowGroup(128 * 1024),
		filters,
	}
	opts = append(opts, goparquet.SkipPageStatistics("source", "attributes"), goparquet.SkipPageBounds("source", "attributes"))
	for _, name := range longText {
		opts = append(opts, goparquet.SkipPageStatistics(name), goparquet.SkipPageBounds(name))
	}
	return opts
}

// ErrorWriterOptions returns the standard parquet-go writer options for ErrorRow.
func ErrorWriterOptions() []goparquet.WriterOption {
	return baseWriterOptions(ErrorBloomFilters(), "message", "raw")
}

// GeneralWriterOptions returns the standard parquet-go writer options for GeneralRow.
func GeneralWriterOptions() []goparquet.WriterOption {
	return baseWriterOptions(GeneralBloomFilters(), "message", "raw")
}

// SlowWriterOptions returns the standard parquet-go writer options for SlowRow.
func SlowWriterOptions() []goparquet.WriterOption {
	return baseWriterOptions(SlowBloomFilters(), "message", "extra", "raw")
}

// AuditWriterOptions returns the standard parquet-go writer options for AuditRow.
func AuditWriterOptions() []goparquet.WriterOption {
	return baseWriterOptions(AuditBloomFilters(), "object", "query", "extra_fields", "connection_attributes", "raw")
}

// NewErrorRow converts a MySQL error or JSON error entry into an ErrorRow,
// replacing invalid UTF-8 bytes with U+FFFD. The boolean reports whether any
// characters were replaced during decoding or conversion.
func NewErrorRow(e mariadb.Entry, file string, line int64, opts Options) (ErrorRow, bool) {
	if !opts.KeepRaw {
		e.Raw = ""
	}
	repaired := repairUTF8(
		&file, &e.ThreadID, &e.Severity, &e.Code, &e.Component, &e.UserHost, &e.Message, &e.Raw,
		&e.ErrSymbol, &e.SQLState, &e.SourceFile, &e.Function) || e.Repaired
	source := newSource(e.Source, &repaired)
	return ErrorRow{
		Timestamp:  e.Timestamp,
		ThreadID:   e.ThreadID,
		Severity:   e.Severity,
		Code:       e.Code,
		Component:  e.Component,
		UserHost:   e.UserHost,
		Message:    e.Message,
		Raw:        e.Raw,
		ErrSymbol:  e.ErrSymbol,
		SQLState:   e.SQLState,
		SourceFile: e.SourceFile,
		SourceLine: e.SourceLine,
		Function:   e.Function,
		Priority:   e.Priority,
		File:       file,
		Line:       line,
		Source:     source,
	}, repaired
}

// NewGeneralRow converts a MySQL general log entry into a GeneralRow,
// replacing invalid UTF-8 bytes with U+FFFD. The boolean reports whether any
// invalid UTF-8 bytes were replaced.
func NewGeneralRow(e mariadb.Entry, file string, line int64, opts Options) (GeneralRow, bool) {
	if !opts.KeepRaw {
		e.Raw = ""
	}
	repaired := repairUTF8(&file, &e.Command, &e.Message, &e.Raw)
	source := newSource(e.Source, &repaired)
	return GeneralRow{
		Timestamp: e.Timestamp,
		ThreadID:  parseThreadID(e.ThreadID),
		Command:   e.Command,
		Message:   e.Message,
		Raw:       e.Raw,
		File:      file,
		Line:      line,
		Source:    source,
	}, repaired
}

// NewSlowRow converts a MySQL slow query log entry into a SlowRow,
// replacing invalid UTF-8 bytes with U+FFFD. The boolean reports whether any
// invalid UTF-8 bytes were replaced.
func NewSlowRow(e mariadb.Entry, file string, line int64, opts Options) (SlowRow, bool) {
	if !opts.KeepRaw {
		e.Raw = ""
	}
	repaired := repairUTF8(&file, &e.Command, &e.UserHost, &e.Database, &e.Extra, &e.Message, &e.Raw)
	source := newSource(e.Source, &repaired)
	return SlowRow{
		Timestamp:            e.Timestamp,
		ThreadID:             parseThreadID(e.ThreadID),
		Command:              e.Command,
		UserHost:             e.UserHost,
		QueryTimeUS:          e.QueryTimeUS,
		LockTimeUS:           e.LockTimeUS,
		RowsSent:             e.RowsSent,
		RowsExamined:         e.RowsExamined,
		Database:             e.Database,
		Errno:                e.Errno,
		Killed:               e.Killed,
		BytesReceived:        e.BytesReceived,
		BytesSent:            e.BytesSent,
		CreatedTmpTables:     e.CreatedTmpTables,
		CreatedTmpDiskTables: e.CreatedTmpDiskTables,
		RowsAffected:         e.RowsAffected,
		QCHit:                e.QCHit,
		FullScan:             e.FullScan,
		FullJoin:             e.FullJoin,
		Filesort:             e.Filesort,
		FilesortOnDisk:       e.FilesortOnDisk,
		StartTime:            e.StartTime,
		EndTime:              e.EndTime,
		Extra:                e.Extra,
		Message:              e.Message,
		Raw:                  e.Raw,
		File:                 file,
		Line:                 line,
		Source:               source,
	}, repaired
}

// NewAuditRow converts a MySQL audit entry into an AuditRow, replacing invalid
// UTF-8 bytes with U+FFFD. The boolean reports whether any invalid UTF-8 bytes
// or malformed JSON or XML characters were replaced during decoding or conversion.
func NewAuditRow(e mariadb.AuditEntry, file string, line int64) (AuditRow, bool) {
	repaired := repairUTF8(
		&file, &e.ServerHost, &e.Username, &e.Host, &e.Operation, &e.Database, &e.Object, &e.ExtraFields,
		&e.Class, &e.SQLCommand, &e.IP, &e.OSUser, &e.ProxyUser, &e.PrivUser, &e.LoginUser, &e.Query,
		&e.ConnectionAttributes, &e.ServerVersion, &e.OSVersion, &e.Raw) || e.Repaired
	source := newSource(e.Source, &repaired)
	return AuditRow{
		Timestamp:            e.Timestamp,
		ServerHost:           e.ServerHost,
		Username:             e.Username,
		Host:                 e.Host,
		ConnectionID:         e.ConnectionID,
		QueryID:              e.QueryID,
		Operation:            e.Operation,
		Database:             e.Database,
		Object:               e.Object,
		ExtraFields:          e.ExtraFields,
		ReturnCode:           e.ReturnCode,
		Class:                e.Class,
		SQLCommand:           e.SQLCommand,
		IP:                   e.IP,
		OSUser:               e.OSUser,
		ProxyUser:            e.ProxyUser,
		PrivUser:             e.PrivUser,
		LoginUser:            e.LoginUser,
		Query:                e.Query,
		QueryTimeUS:          e.QueryTimeUS,
		BytesSent:            e.BytesSent,
		BytesReceived:        e.BytesReceived,
		RowsSent:             e.RowsSent,
		RowsExamined:         e.RowsExamined,
		ConnectionAttributes: e.ConnectionAttributes,
		ServerID:             e.ServerID,
		ServerVersion:        e.ServerVersion,
		OSVersion:            e.OSVersion,
		Raw:                  e.Raw,
		File:                 file,
		Line:                 line,
		Source:               source,
	}, repaired
}

// newSource copies s, as it can be shared between entries.
func newSource(s *mariadb.Source, repaired *bool) *Source {
	if s == nil {
		return nil
	}
	c := *s
	if repairUTF8(&c.Service, &c.Server, &c.EventID, &c.Attributes) {
		*repaired = true
	}
	return (*Source)(&c)
}

func parseThreadID(s string) *int64 {
	if s == "" {
		return nil
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return nil
	}
	return &n
}

func repairUTF8(fields ...*string) bool {
	repaired := false
	for _, field := range fields {
		if !utf8.ValidString(*field) {
			*field = strings.ToValidUTF8(*field, "\uFFFD")
			repaired = true
		}
	}
	return repaired
}
