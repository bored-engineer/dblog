// Package parquet defines the Parquet row schemas and writer options for SQL Server logs.
package parquet

import (
	"strings"
	"time"
	"unicode/utf8"

	"github.com/bored-engineer/dblog/sqlserver"
	"github.com/bored-engineer/dblog/sqlserver/backup"
	"github.com/bored-engineer/dblog/sqlserver/event"
	"github.com/bored-engineer/dblog/sqlserver/logon"
	goparquet "github.com/parquet-go/parquet-go"
	"github.com/parquet-go/parquet-go/compress/zstd"
)

// ErrorRow is the Parquet schema for .sqlserver_error.parquet files.
type ErrorRow struct {
	Timestamp   time.Time `parquet:"timestamp,optional,timestamp(microsecond:utc),delta"`
	ProcessInfo string    `parquet:"process_info,optional,dict"`
	SPID        *int32    `parquet:"spid,dict"`
	ErrorNumber *int32    `parquet:"error_number,dict"`
	Severity    *int32    `parquet:"severity,dict"`
	State       *int32    `parquet:"state,dict"`
	Database    string    `parquet:"database,optional,dict"`
	Message     string    `parquet:"message,optional"`
	Raw         string    `parquet:"raw,optional"`
	File        string    `parquet:"log_file,dict"`
	Line        int64     `parquet:"log_line,delta"`
	Source      *Source   `parquet:"source,optional"`
	Logon       *Logon    `parquet:"logon,optional"`
	Backup      *Backup   `parquet:"backup,optional"`
	Event       *Event    `parquet:"event,optional"`
}

// Logon holds parsed authentication and handshake details nested under ErrorRow.Logon.
type Logon struct {
	Event      string `parquet:"event,dict"`
	User       string `parquet:"user,optional,dict"`
	AuthMethod string `parquet:"auth_method,optional,dict"`
	Database   string `parquet:"database,optional,dict"`
	Reason     string `parquet:"reason,optional"`
	OSCode     string `parquet:"os_code,optional,dict"`
	Client     string `parquet:"client,optional,dict"`
}

// Backup holds parsed backup and restore details nested under ErrorRow.Backup.
type Backup struct {
	Kind           string   `parquet:"kind,dict"`
	BackupType     string   `parquet:"backup_type,optional,dict"`
	Database       string   `parquet:"database,optional,dict"`
	Pages          *int64   `parquet:"pages"`
	DurationUS     *int64   `parquet:"duration_us"`
	ThroughputMBps *float64 `parquet:"throughput_mbps"`
	FirstLSN       string   `parquet:"first_lsn,optional"`
	LastLSN        string   `parquet:"last_lsn,optional"`
	FullBackupLSN  string   `parquet:"full_backup_lsn,optional"`
	DeviceCount    *int32   `parquet:"device_count,dict"`
	DeviceType     string   `parquet:"device_type,optional,dict"`
	DevicePath     string   `parquet:"device_path,optional"`
}

// Event holds parsed I/O, deadlock, recovery, CHECKDB, and configuration
// details nested under ErrorRow.Event.
type Event struct {
	Kind           string `parquet:"kind,dict"`
	Database       string `parquet:"database,optional,dict"`
	DatabaseID     *int32 `parquet:"database_id,dict"`
	DurationUS     *int64 `parquet:"duration_us"`
	Occurrences    *int64 `parquet:"occurrences"`
	ThresholdUS    *int64 `parquet:"threshold_us"`
	FilePath       string `parquet:"file_path,optional"`
	Offset         string `parquet:"offset,optional"`
	OSError        string `parquet:"os_error,optional"`
	VictimSPID     *int32 `parquet:"victim_spid,dict"`
	VictimProcess  string `parquet:"victim_process,optional,dict"`
	Resource       string `parquet:"resource,optional,dict"`
	AnalysisTimeUS *int64 `parquet:"analysis_time_us"`
	RedoTimeUS     *int64 `parquet:"redo_time_us"`
	UndoTimeUS     *int64 `parquet:"undo_time_us"`
	OptionName     string `parquet:"option_name,optional,dict"`
	OptionValue    string `parquet:"option_value,optional,dict"`
	OldValue       string `parquet:"old_value,optional,dict"`
	User           string `parquet:"user,optional,dict"`
	ErrorsFound    *int64 `parquet:"errors_found"`
	ErrorsRepaired *int64 `parquet:"errors_repaired"`
}

// AgentRow is the Parquet schema for .sqlserver_agent.parquet files.
type AgentRow struct {
	Timestamp   time.Time `parquet:"timestamp,optional,timestamp(microsecond:utc),delta"`
	Severity    string    `parquet:"severity,optional,dict"`
	MessageID   *int32    `parquet:"message_id,dict"`
	ErrorNumber *int32    `parquet:"error_number,dict"`
	SQLState    string    `parquet:"sql_state,optional,dict"`
	Message     string    `parquet:"message,optional"`
	Raw         string    `parquet:"raw,optional"`
	File        string    `parquet:"log_file,dict"`
	Line        int64     `parquet:"log_line,delta"`
	Source      *Source   `parquet:"source,optional"`
}

// AuditRow is the Parquet schema for .sqlserver_audit.parquet files.
type AuditRow struct {
	Timestamp                   time.Time `parquet:"timestamp,optional,timestamp(microsecond:utc),delta"`
	SequenceNumber              *int32    `parquet:"sequence_number,dict"`
	ActionID                    string    `parquet:"action_id,optional,dict"`
	ActionName                  string    `parquet:"action_name,optional,dict"`
	Succeeded                   *bool     `parquet:"succeeded"`
	ClassType                   string    `parquet:"class_type,optional,dict"`
	ClassTypeDescription        string    `parquet:"class_type_description,optional,dict"`
	SessionID                   *int32    `parquet:"session_id,dict"`
	ServerPrincipalName         string    `parquet:"server_principal_name,optional,dict"`
	DatabasePrincipalName       string    `parquet:"database_principal_name,optional,dict"`
	TargetServerPrincipalName   string    `parquet:"target_server_principal_name,optional,dict"`
	TargetDatabasePrincipalName string    `parquet:"target_database_principal_name,optional,dict"`
	SessionServerPrincipalName  string    `parquet:"session_server_principal_name,optional,dict"`
	ServerInstanceName          string    `parquet:"server_instance_name,optional,dict"`
	DatabaseName                string    `parquet:"database_name,optional,dict"`
	SchemaName                  string    `parquet:"schema_name,optional,dict"`
	ObjectName                  string    `parquet:"object_name,optional,dict"`
	ObjectID                    *int64    `parquet:"object_id,dict"`
	Statement                   string    `parquet:"statement,optional"`
	AdditionalInformation       string    `parquet:"additional_information,optional"`
	DataSensitivityInformation  string    `parquet:"data_sensitivity_information,optional"`
	ClientIP                    string    `parquet:"client_ip,optional,dict"`
	ApplicationName             string    `parquet:"application_name,optional,dict"`
	HostName                    string    `parquet:"host_name,optional,dict"`
	DurationUS                  *int64    `parquet:"duration_us"`
	ResponseRows                *int64    `parquet:"response_rows"`
	AffectedRows                *int64    `parquet:"affected_rows"`
	ConnectionID                string    `parquet:"connection_id,optional,dict"`
	TransactionID               *int64    `parquet:"transaction_id"`
	Raw                         string    `parquet:"raw,optional"`
	File                        string    `parquet:"log_file,dict"`
	Line                        int64     `parquet:"log_line,delta"`
	Source                      *Source   `parquet:"source,optional"`
}

// Source holds what a log service recorded about a record. It is null for
// records that were not read from a cloud export.
type Source struct {
	Service       string    `parquet:"service,optional,dict"`
	Server        string    `parquet:"server,optional,dict"`
	EventID       string    `parquet:"event_id,optional"`
	Timestamp     time.Time `parquet:"timestamp,optional,timestamp(microsecond:utc),delta"`
	IngestionTime time.Time `parquet:"ingestion_time,optional,timestamp(microsecond:utc),delta"`
	// Attributes is a JSON object.
	Attributes string `parquet:"attributes,optional,dict"`
}

// Options controls conversion from sqlserver.Entry to Parquet rows.
type Options struct {
	// KeepRaw retains the raw record text in the Raw column.
	KeepRaw bool
}

// ErrorBloomFilters returns the Split Block Bloom filter configuration for ErrorRow writers.
func ErrorBloomFilters() goparquet.WriterOption {
	return goparquet.BloomFilters(
		goparquet.SplitBlockFilter(10, "spid"),
		goparquet.SplitBlockFilter(10, "error_number"),
		goparquet.SplitBlockFilter(10, "process_info"),
		goparquet.SplitBlockFilter(10, "logon", "user"),
		goparquet.SplitBlockFilter(10, "logon", "client"),
		goparquet.SplitBlockFilter(10, "backup", "database"),
		goparquet.SplitBlockFilter(10, "event", "database"),
	)
}

// AgentBloomFilters returns the Split Block Bloom filter configuration for AgentRow writers.
func AgentBloomFilters() goparquet.WriterOption {
	return goparquet.BloomFilters(
		goparquet.SplitBlockFilter(10, "message_id"),
		goparquet.SplitBlockFilter(10, "error_number"),
		goparquet.SplitBlockFilter(10, "sql_state"),
	)
}

// AuditBloomFilters returns the Split Block Bloom filter configuration for AuditRow writers.
func AuditBloomFilters() goparquet.WriterOption {
	return goparquet.BloomFilters(
		goparquet.SplitBlockFilter(10, "session_id"),
		goparquet.SplitBlockFilter(10, "action_id"),
		goparquet.SplitBlockFilter(10, "server_principal_name"),
		goparquet.SplitBlockFilter(10, "database_principal_name"),
		goparquet.SplitBlockFilter(10, "client_ip"),
		goparquet.SplitBlockFilter(10, "database_name"),
		goparquet.SplitBlockFilter(10, "object_name"),
	)
}

func baseWriterOptions(filters goparquet.WriterOption, longText ...[]string) []goparquet.WriterOption {
	opts := []goparquet.WriterOption{
		goparquet.Compression(&zstd.Codec{}),
		goparquet.PageBufferSize(1 << 20),
		goparquet.DictionaryMaxBytes(1 << 20),
		goparquet.MaxRowsPerRowGroup(128 * 1024),
		filters,
		goparquet.SkipPageStatistics("source", "attributes"),
		goparquet.SkipPageBounds("source", "attributes"),
	}
	for _, path := range longText {
		opts = append(opts, goparquet.SkipPageStatistics(path...), goparquet.SkipPageBounds(path...))
	}
	return opts
}

// ErrorWriterOptions returns the standard parquet-go writer options for ErrorRow.
func ErrorWriterOptions() []goparquet.WriterOption {
	return baseWriterOptions(
		ErrorBloomFilters(),
		[]string{"message"},
		[]string{"raw"},
		[]string{"logon", "reason"},
		[]string{"backup", "device_path"},
		[]string{"event", "file_path"},
		[]string{"event", "os_error"},
	)
}

// AgentWriterOptions returns the standard parquet-go writer options for AgentRow.
func AgentWriterOptions() []goparquet.WriterOption {
	return baseWriterOptions(
		AgentBloomFilters(),
		[]string{"message"},
		[]string{"raw"},
	)
}

// AuditWriterOptions returns the standard parquet-go writer options for AuditRow.
func AuditWriterOptions() []goparquet.WriterOption {
	return baseWriterOptions(
		AuditBloomFilters(),
		[]string{"statement"},
		[]string{"additional_information"},
		[]string{"data_sensitivity_information"},
		[]string{"raw"},
	)
}

// NewErrorRow converts a SQL Server error log entry into an ErrorRow,
// replacing invalid UTF-8 bytes with U+FFFD and attaching any matching
// structured logon, backup, or server event sub-record.
func NewErrorRow(e sqlserver.Entry, file string, line int64, opts Options) (ErrorRow, bool) {
	if !opts.KeepRaw {
		e.Raw = ""
	}
	repaired := repairUTF8(&file, &e.ProcessInfo, &e.Database, &e.Message, &e.Raw) || e.Repaired
	source := newSource(e.Source, &repaired)
	r := ErrorRow{
		Timestamp:   e.Timestamp,
		ProcessInfo: e.ProcessInfo,
		SPID:        e.SPID,
		ErrorNumber: e.ErrorNumber,
		Severity:    e.Severity,
		State:       e.State,
		Database:    e.Database,
		Message:     e.Message,
		Raw:         e.Raw,
		File:        file,
		Line:        line,
		Source:      source,
	}
	attachParsed(&r, e)
	return r, repaired
}

func attachParsed(r *ErrorRow, e sqlserver.Entry) {
	if l, ok := logon.Parse(e); ok {
		r.Logon = &Logon{
			Event:      l.Event,
			User:       l.User,
			AuthMethod: l.AuthMethod,
			Database:   l.Database,
			Reason:     l.Reason,
			OSCode:     l.OSCode,
			Client:     l.Client,
		}
		if r.Database == "" && l.Database != "" {
			r.Database = l.Database
		}
	} else if b, ok := backup.Parse(e); ok {
		r.Backup = &Backup{
			Kind:           b.Kind,
			BackupType:     b.BackupType,
			Database:       b.Database,
			Pages:          b.Pages,
			DurationUS:     durationMicros(b.Duration),
			ThroughputMBps: b.ThroughputMBps,
			FirstLSN:       b.FirstLSN,
			LastLSN:        b.LastLSN,
			FullBackupLSN:  b.FullBackupLSN,
			DeviceCount:    b.DeviceCount,
			DeviceType:     b.DeviceType,
			DevicePath:     b.DevicePath,
		}
		if r.Database == "" && b.Database != "" {
			r.Database = b.Database
		}
	} else if ev, ok := event.Parse(e); ok {
		r.Event = &Event{
			Kind:           ev.Kind,
			Database:       ev.Database,
			DatabaseID:     ev.DatabaseID,
			DurationUS:     durationMicros(ev.Duration),
			Occurrences:    ev.Occurrences,
			ThresholdUS:    durationMicros(ev.Threshold),
			FilePath:       ev.FilePath,
			Offset:         ev.Offset,
			OSError:        ev.OSError,
			VictimSPID:     ev.VictimSPID,
			VictimProcess:  ev.VictimProcess,
			Resource:       ev.Resource,
			AnalysisTimeUS: durationMicros(ev.AnalysisTime),
			RedoTimeUS:     durationMicros(ev.RedoTime),
			UndoTimeUS:     durationMicros(ev.UndoTime),
			OptionName:     ev.OptionName,
			OptionValue:    ev.OptionValue,
			OldValue:       ev.OldValue,
			User:           ev.User,
			ErrorsFound:    ev.ErrorsFound,
			ErrorsRepaired: ev.ErrorsRepaired,
		}
		if r.Database == "" && ev.Database != "" {
			r.Database = ev.Database
		}
	}
}

// NewAgentRow converts a SQL Server Agent log entry into an AgentRow,
// replacing invalid UTF-8 bytes with U+FFFD.
func NewAgentRow(e sqlserver.Entry, file string, line int64, opts Options) (AgentRow, bool) {
	if !opts.KeepRaw {
		e.Raw = ""
	}
	repaired := repairUTF8(&file, &e.Level, &e.SQLState, &e.Message, &e.Raw) || e.Repaired
	source := newSource(e.Source, &repaired)
	return AgentRow{
		Timestamp:   e.Timestamp,
		Severity:    e.Level,
		MessageID:   e.MessageID,
		ErrorNumber: e.ErrorNumber,
		SQLState:    e.SQLState,
		Message:     e.Message,
		Raw:         e.Raw,
		File:        file,
		Line:        line,
		Source:      source,
	}, repaired
}

// NewAuditRow converts a SQL Server audit entry into an AuditRow, replacing
// invalid UTF-8 bytes with U+FFFD.
func NewAuditRow(e sqlserver.AuditEntry, file string, line int64) (AuditRow, bool) {
	repaired := repairUTF8(
		&file, &e.ActionID, &e.ActionName, &e.ClassType, &e.ClassTypeDescription,
		&e.ServerPrincipalName, &e.DatabasePrincipalName, &e.TargetServerPrincipalName,
		&e.TargetDatabasePrincipalName, &e.SessionServerPrincipalName, &e.ServerInstanceName,
		&e.DatabaseName, &e.SchemaName, &e.ObjectName, &e.Statement, &e.AdditionalInformation,
		&e.DataSensitivityInformation, &e.ClientIP, &e.ApplicationName, &e.HostName,
		&e.ConnectionID, &e.Raw) || e.Repaired
	source := newSource(e.Source, &repaired)
	return AuditRow{
		Timestamp:                   e.Timestamp,
		SequenceNumber:              e.SequenceNumber,
		ActionID:                    e.ActionID,
		ActionName:                  e.ActionName,
		Succeeded:                   e.Succeeded,
		ClassType:                   e.ClassType,
		ClassTypeDescription:        e.ClassTypeDescription,
		SessionID:                   e.SessionID,
		ServerPrincipalName:         e.ServerPrincipalName,
		DatabasePrincipalName:       e.DatabasePrincipalName,
		TargetServerPrincipalName:   e.TargetServerPrincipalName,
		TargetDatabasePrincipalName: e.TargetDatabasePrincipalName,
		SessionServerPrincipalName:  e.SessionServerPrincipalName,
		ServerInstanceName:          e.ServerInstanceName,
		DatabaseName:                e.DatabaseName,
		SchemaName:                  e.SchemaName,
		ObjectName:                  e.ObjectName,
		ObjectID:                    e.ObjectID,
		Statement:                   e.Statement,
		AdditionalInformation:       e.AdditionalInformation,
		DataSensitivityInformation:  e.DataSensitivityInformation,
		ClientIP:                    e.ClientIP,
		ApplicationName:             e.ApplicationName,
		HostName:                    e.HostName,
		DurationUS:                  e.DurationUS,
		ResponseRows:                e.ResponseRows,
		AffectedRows:                e.AffectedRows,
		ConnectionID:                e.ConnectionID,
		TransactionID:               e.TransactionID,
		Raw:                         e.Raw,
		File:                        file,
		Line:                        line,
		Source:                      source,
	}, repaired
}

func newSource(s *sqlserver.Source, repaired *bool) *Source {
	if s == nil {
		return nil
	}
	c := *s
	if repairUTF8(&c.Service, &c.Server, &c.EventID, &c.Attributes) {
		*repaired = true
	}
	return (*Source)(&c)
}

func durationMicros(d *time.Duration) *int64 {
	if d == nil {
		return nil
	}
	us := d.Microseconds()
	return &us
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
