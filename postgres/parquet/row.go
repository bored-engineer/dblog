// Package parquet defines the Parquet row schemas and writer options for PostgreSQL logs.
package parquet

import (
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/bored-engineer/dblog/postgres"
	"github.com/bored-engineer/dblog/postgres/autoexplain"
	"github.com/bored-engineer/dblog/postgres/connection"
	"github.com/bored-engineer/dblog/postgres/event"
	"github.com/bored-engineer/dblog/postgres/pgaudit"
	"github.com/bored-engineer/dblog/postgres/statement"
	goparquet "github.com/parquet-go/parquet-go"
	"github.com/parquet-go/parquet-go/compress/zstd"
)

// Row is the Parquet schema for .postgres.parquet files.
type Row struct {
	LogFile          string        `parquet:"log_file,dict"`
	LogLine          int64         `parquet:"log_line,delta"`
	Timestamp        time.Time     `parquet:"timestamp,timestamp(millisecond:utc),delta"`
	User             string        `parquet:"user,optional,dict"`
	Dbname           string        `parquet:"dbname,optional,dict"`
	PID              int32         `parquet:"pid,optional,dict"`
	RemoteHost       string        `parquet:"remote_host,optional,dict"`
	RemotePort       uint16        `parquet:"remote_port,optional"`
	SessionID        string        `parquet:"session_id,optional,dict"`
	LineNum          int64         `parquet:"line_num,optional,delta"`
	PS               string        `parquet:"ps,optional,dict"`
	SessionStart     *time.Time    `parquet:"session_start,timestamp(millisecond:utc),dict"`
	VXID             string        `parquet:"vxid,optional"`
	TXID             uint32        `parquet:"txid,optional,delta"`
	ErrorSeverity    string        `parquet:"error_severity,optional,dict"`
	StateCode        string        `parquet:"state_code,optional,dict"`
	Message          string        `parquet:"message,optional"`
	Detail           string        `parquet:"detail,optional"`
	Hint             string        `parquet:"hint,optional"`
	InternalQuery    string        `parquet:"internal_query,optional"`
	InternalPosition int32         `parquet:"internal_position,optional"`
	Context          string        `parquet:"context,optional"`
	Statement        string        `parquet:"statement,optional"`
	CursorPosition   int32         `parquet:"cursor_position,optional"`
	FuncName         string        `parquet:"func_name,optional,dict"`
	FileName         string        `parquet:"file_name,optional,dict"`
	FileLineNum      int32         `parquet:"file_line_num,optional"`
	ApplicationName  string        `parquet:"application_name,optional,dict"`
	BackendType      string        `parquet:"backend_type,optional,dict"`
	LeaderPID        int32         `parquet:"leader_pid,optional,dict"`
	QueryID          int64         `parquet:"query_id,optional,dict"`
	Backtrace        string        `parquet:"backtrace,optional"`
	LocalHost        string        `parquet:"local_host,optional,dict"`
	PGAudit          *PGAudit      `parquet:"pgaudit,optional"`
	AutoExplain      *AutoExplain  `parquet:"autoexplain,optional"`
	StatementLog     *StatementLog `parquet:"statement_log,optional"`
	Connection       *Connection   `parquet:"connection,optional"`
	Event            *Event        `parquet:"event,optional"`
	Source           *Source       `parquet:"source,optional"`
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

// PGAudit holds parsed pgAudit fields nested under Row.PGAudit.
type PGAudit struct {
	AuditType      string `parquet:"audit_type,dict"`
	StatementID    int64  `parquet:"statement_id,delta"`
	SubstatementID int64  `parquet:"substatement_id,delta"`
	Class          string `parquet:"class,dict"`
	Command        string `parquet:"command,dict"`
	ObjectType     string `parquet:"object_type,optional,dict"`
	ObjectName     string `parquet:"object_name,optional,dict"`
	Statement      string `parquet:"statement,dict"`
	Parameter      string `parquet:"parameter"`
	Rows           *int64 `parquet:"rows"`
}

// AutoExplain holds parsed contrib/auto_explain fields nested under Row.AutoExplain.
type AutoExplain struct {
	DurationUS      int64  `parquet:"duration_us"`
	Format          string `parquet:"format,dict"`
	QueryText       string `parquet:"query_text,optional"`
	QueryParameters string `parquet:"query_parameters,optional"`
	Plan            string `parquet:"plan"`
}

// StatementParam is one bound parameter inside StatementLog.Parameters.
type StatementParam struct {
	Name      string `parquet:"name,dict"`
	Value     string `parquet:"value,optional"`
	Null      bool   `parquet:"is_null"`
	Truncated bool   `parquet:"truncated"`
}

// StatementLog holds parsed log_statement/log_duration fields nested under Row.StatementLog.
type StatementLog struct {
	Kind          string           `parquet:"kind,dict"`
	DurationUS    *int64           `parquet:"duration_us"`
	StatementName string           `parquet:"statement_name,optional,dict"`
	PortalName    string           `parquet:"portal_name,optional,dict"`
	SQL           string           `parquet:"sql,optional,dict"`
	Parameters    []StatementParam `parquet:"parameters,list,optional"`
	FunctionName  string           `parquet:"function_name,optional,dict"`
	FunctionOID   uint32           `parquet:"function_oid,optional"`
	PreparedSQL   string           `parquet:"prepared_sql,optional,dict"`
}

// Connection holds parsed log_connections/log_disconnections fields nested under Row.Connection.
type Connection struct {
	Event            string `parquet:"event,dict"`
	User             string `parquet:"user,optional,dict"`
	Dbname           string `parquet:"dbname,optional,dict"`
	RemoteHost       string `parquet:"remote_host,optional,dict"`
	RemotePort       uint16 `parquet:"remote_port,optional"`
	ApplicationName  string `parquet:"application_name,optional,dict"`
	Identity         string `parquet:"identity,optional,dict"`
	AuthMethod       string `parquet:"auth_method,optional,dict"`
	HBAFile          string `parquet:"hba_file,optional,dict"`
	HBALine          int32  `parquet:"hba_line,optional,dict"`
	SSL              *bool  `parquet:"ssl"`
	SSLProtocol      string `parquet:"ssl_protocol,optional,dict"`
	SSLCipher        string `parquet:"ssl_cipher,optional,dict"`
	SSLBits          uint16 `parquet:"ssl_bits,optional,dict"`
	GSS              *bool  `parquet:"gss"`
	GSSAuthenticated *bool  `parquet:"gss_authenticated"`
	GSSEncrypted     *bool  `parquet:"gss_encrypted"`
	GSSDelegated     *bool  `parquet:"gss_delegated"`
	GSSPrincipal     string `parquet:"gss_principal,optional,dict"`
	SessionTimeUS    *int64 `parquet:"session_time_us"`
	SetupTotalUS     *int64 `parquet:"setup_total_us"`
	ForkTimeUS       *int64 `parquet:"fork_time_us"`
	AuthTimeUS       *int64 `parquet:"auth_time_us"`
	FailureReason    string `parquet:"failure_reason,optional,dict"`
}

// LockWait is one edge of a deadlock inside Event.Waits.
type LockWait struct {
	ProcessID  int32  `parquet:"process_id"`
	LockMode   string `parquet:"lock_mode,dict"`
	LockTarget string `parquet:"lock_target"`
	BlockedBy  int32  `parquet:"blocked_by"`
}

// Event holds parsed lock, deadlock, temporary file, checkpoint and autovacuum
// fields nested under Row.Event. See the event package for their meaning.
type Event struct {
	Kind           string     `parquet:"kind,dict"`
	DurationUS     *int64     `parquet:"duration_us"`
	ProcessID      int32      `parquet:"process_id,optional"`
	LockMode       string     `parquet:"lock_mode,optional,dict"`
	LockTarget     string     `parquet:"lock_target,optional"`
	Holders        []int32    `parquet:"holders,list,optional"`
	WaitQueue      []int32    `parquet:"wait_queue,list,optional"`
	Waits          []LockWait `parquet:"waits,list,optional"`
	Path           string     `parquet:"path,optional"`
	SizeBytes      *int64     `parquet:"size_bytes"`
	Reason         string     `parquet:"reason,optional,dict"`
	BuffersWritten *int64     `parquet:"buffers_written"`
	WALAdded       *int64     `parquet:"wal_added"`
	WALRemoved     *int64     `parquet:"wal_removed"`
	WALRecycled    *int64     `parquet:"wal_recycled"`
	WriteTimeUS    *int64     `parquet:"write_time_us"`
	SyncTimeUS     *int64     `parquet:"sync_time_us"`
	DistanceKB     *int64     `parquet:"distance_kb"`
	EstimateKB     *int64     `parquet:"estimate_kb"`
	Table          string     `parquet:"table,optional,dict"`
	Aggressive     bool       `parquet:"aggressive,optional"`
	Wraparound     bool       `parquet:"wraparound,optional"`
	IndexScans     *int64     `parquet:"index_scans"`
	PagesRemoved   *int64     `parquet:"pages_removed"`
	PagesRemain    *int64     `parquet:"pages_remain"`
	TuplesRemoved  *int64     `parquet:"tuples_removed"`
	TuplesRemain   *int64     `parquet:"tuples_remain"`
	TuplesDead     *int64     `parquet:"tuples_dead"`
	BufferHits     *int64     `parquet:"buffer_hits"`
	BufferReads    *int64     `parquet:"buffer_reads"`
	BufferDirtied  *int64     `parquet:"buffer_dirtied"`
	WALBytes       *int64     `parquet:"wal_bytes"`
}

// Options controls conversion from postgres.Entry to Row.
type Options struct {
	// KeepMessage retains Row.Message (and Row.Detail when fully parsed into
	// Row.StatementLog) when a structured sub-record is populated. Message is
	// always retained for events and failed connections, whose sub-records do
	// not hold all of it.
	KeepMessage bool
}

// BloomFilters returns the Split Block Bloom filter configuration for Row writers.
func BloomFilters() goparquet.WriterOption {
	return goparquet.BloomFilters(
		goparquet.SplitBlockFilter(10, "session_id"),
		goparquet.SplitBlockFilter(10, "user"),
		goparquet.SplitBlockFilter(10, "remote_host"),
		goparquet.SplitBlockFilter(10, "pid"),
		goparquet.SplitBlockFilter(10, "query_id"),
		goparquet.SplitBlockFilter(10, "pgaudit", "object_name"),
	)
}

// longTextColumns holds the Parquet leaf paths of free-text columns whose
// values can be arbitrarily long (messages, details, SQL text, parameters,
// plans, backtraces). Omitting page statistics and footer min/max bounds for
// these columns avoids writing uncompressed copies of long values into page
// headers and the file footer.
var longTextColumns = [][]string{
	{"message"},
	{"detail"},
	{"hint"},
	{"internal_query"},
	{"context"},
	{"statement"},
	{"backtrace"},
	{"pgaudit", "statement"},
	{"pgaudit", "parameter"},
	{"autoexplain", "query_text"},
	{"autoexplain", "query_parameters"},
	{"autoexplain", "plan"},
	{"statement_log", "statement_name"},
	{"statement_log", "portal_name"},
	{"statement_log", "sql"},
	{"statement_log", "parameters", "list", "element", "value"},
	{"statement_log", "prepared_sql"},
	{"source", "attributes"},
}

// WriterOptions returns the standard parquet-go writer options for Row.
func WriterOptions() []goparquet.WriterOption {
	opts := make([]goparquet.WriterOption, 0, 5+2*len(longTextColumns))
	opts = append(opts,
		goparquet.Compression(&zstd.Codec{}),
		goparquet.PageBufferSize(1<<20),
		goparquet.DictionaryMaxBytes(1<<20),
		goparquet.MaxRowsPerRowGroup(128*1024),
		BloomFilters(),
	)
	for _, path := range longTextColumns {
		opts = append(opts,
			goparquet.SkipPageStatistics(path...),
			goparquet.SkipPageBounds(path...),
		)
	}
	return opts
}

// NewRow converts a PostgreSQL log entry into a Parquet Row, replacing invalid
// UTF-8 bytes with U+FFFD and attaching any matching structured sub-record.
// The boolean result reports whether decoding or conversion replaced malformed Unicode.
func NewRow(e postgres.Entry, file string, line int64, opts Options) (Row, bool, error) {
	repaired := repairUTF8(&e) || e.Repaired
	if !utf8.ValidString(file) {
		file = strings.ToValidUTF8(file, "\uFFFD")
		repaired = true
	}
	if e.Timestamp.IsZero() {
		return Row{}, repaired, fmt.Errorf("missing log timestamp")
	}
	if e.LineNum < 0 {
		return Row{}, repaired, fmt.Errorf("line_num %d must not be negative", e.LineNum)
	}
	for _, f := range []struct {
		name  string
		value int32
	}{
		{"pid", e.Pid},
		{"leader_pid", e.LeaderPid},
		{"cursor_position", e.CursorPosition},
		{"internal_position", e.InternalPosition},
		{"file_line_num", e.FileLineNum},
	} {
		if f.value < 0 {
			return Row{}, repaired, fmt.Errorf("%s %d must not be negative", f.name, f.value)
		}
	}
	r := Row{
		LogFile:          file,
		LogLine:          line,
		Timestamp:        e.Timestamp,
		User:             e.User,
		Dbname:           e.Dbname,
		PID:              e.Pid,
		RemoteHost:       e.RemoteHost,
		RemotePort:       e.RemotePort,
		SessionID:        e.SessionID,
		LineNum:          e.LineNum,
		PS:               e.PS,
		VXID:             e.VXID,
		TXID:             e.TXID,
		ErrorSeverity:    e.ErrorSeverity,
		StateCode:        e.StateCode,
		Message:          e.Message,
		Detail:           e.Detail,
		Hint:             e.Hint,
		InternalQuery:    e.InternalQuery,
		InternalPosition: e.InternalPosition,
		Context:          e.Context,
		Statement:        e.Statement,
		CursorPosition:   e.CursorPosition,
		FuncName:         e.FuncName,
		FileName:         e.FileName,
		FileLineNum:      e.FileLineNum,
		ApplicationName:  e.ApplicationName,
		BackendType:      e.BackendType,
		LeaderPID:        e.LeaderPid,
		QueryID:          e.QueryID,
		Backtrace:        e.Backtrace,
		LocalHost:        e.LocalHost,
	}
	if !e.SessionStart.IsZero() {
		t := e.SessionStart
		r.SessionStart = &t
	}
	if e.Source != nil {
		r.Source = (*Source)(e.Source)
	}
	attachParsed(&r, e, opts.KeepMessage)
	return r, repaired, nil
}

func attachParsed(r *Row, e postgres.Entry, keepMessage bool) {
	parsed := false
	if a, ok := pgaudit.Parse(e); ok {
		r.PGAudit = &PGAudit{
			AuditType:      a.AuditType,
			StatementID:    a.StatementID,
			SubstatementID: a.SubstatementID,
			Class:          a.Class,
			Command:        a.Command,
			ObjectType:     a.ObjectType,
			ObjectName:     a.ObjectName,
			Statement:      a.Statement,
			Parameter:      a.Parameter,
			Rows:           a.Rows,
		}
		parsed = true
	} else if ax, ok := autoexplain.Parse(e); ok {
		r.AutoExplain = &AutoExplain{
			DurationUS:      ax.Duration.Microseconds(),
			Format:          ax.Format,
			QueryText:       ax.QueryText,
			QueryParameters: ax.QueryParameters,
			Plan:            ax.Plan,
		}
		parsed = true
	} else if st, ok := statement.Parse(e); ok {
		sr := &StatementLog{
			Kind:          st.Kind,
			DurationUS:    durationMicros(st.Duration),
			StatementName: st.StatementName,
			PortalName:    st.PortalName,
			SQL:           st.SQL,
			FunctionName:  st.FunctionName,
			FunctionOID:   st.FunctionOID,
			PreparedSQL:   st.PreparedSQL,
		}
		if len(st.Parameters) > 0 {
			sr.Parameters = make([]StatementParam, len(st.Parameters))
			for i, p := range st.Parameters {
				sr.Parameters[i] = StatementParam{
					Name:      p.Name,
					Value:     p.Value,
					Null:      p.Null,
					Truncated: p.Truncated,
				}
			}
		}
		r.StatementLog = sr
		parsed = true
		if st.DetailParsed && !keepMessage {
			r.Detail = ""
		}
	} else if c, ok := connection.Parse(e); ok {
		cr := &Connection{
			Event:           c.Event,
			User:            c.User,
			Dbname:          c.Dbname,
			RemoteHost:      c.RemoteHost,
			RemotePort:      c.RemotePort,
			ApplicationName: c.ApplicationName,
			Identity:        c.Identity,
			AuthMethod:      c.AuthMethod,
			HBAFile:         c.HBAFile,
			SSLProtocol:     c.SSLProtocol,
			SSLCipher:       c.SSLCipher,
			SSLBits:         c.SSLBits,
			GSSPrincipal:    c.GSSPrincipal,
			SessionTimeUS:   durationMicros(c.SessionTime),
			SetupTotalUS:    durationMicros(c.SetupTotal),
			ForkTimeUS:      durationMicros(c.ForkTime),
			AuthTimeUS:      durationMicros(c.AuthTime),
			FailureReason:   c.FailureReason,
		}
		if c.Event == connection.EventAuthorized || c.Event == connection.EventReplicationAuthorized {
			ssl := c.SSL
			gss := c.GSS
			cr.SSL = &ssl
			cr.GSS = &gss
			if c.GSS {
				auth := c.GSSAuthenticated
				enc := c.GSSEncrypted

				cr.GSSAuthenticated = &auth
				cr.GSSEncrypted = &enc
				cr.GSSDelegated = c.GSSDelegated
			}
		}
		if c.HBALine > 0 {
			cr.HBALine = c.HBALine
		}
		r.Connection = cr
		parsed = c.Event != connection.EventFailed
	} else if ev, ok := event.Parse(e); ok {
		r.Event = newEvent(ev)
	}
	if parsed && !keepMessage {
		r.Message = ""
	}
}

func newEvent(ev event.Entry) *Event {
	out := &Event{
		Kind:           ev.Kind,
		DurationUS:     durationMicros(ev.Duration),
		ProcessID:      ev.ProcessID,
		LockMode:       ev.LockMode,
		LockTarget:     ev.LockTarget,
		Holders:        ev.Holders,
		WaitQueue:      ev.WaitQueue,
		Path:           ev.Path,
		SizeBytes:      ev.Size,
		Reason:         ev.Reason,
		BuffersWritten: ev.BuffersWritten,
		WALAdded:       ev.WALAdded,
		WALRemoved:     ev.WALRemoved,
		WALRecycled:    ev.WALRecycled,
		WriteTimeUS:    durationMicros(ev.WriteTime),
		SyncTimeUS:     durationMicros(ev.SyncTime),
		DistanceKB:     ev.DistanceKB,
		EstimateKB:     ev.EstimateKB,
		Table:          ev.Table,
		Aggressive:     ev.Aggressive,
		Wraparound:     ev.Wraparound,
		IndexScans:     ev.IndexScans,
		PagesRemoved:   ev.PagesRemoved,
		PagesRemain:    ev.PagesRemain,
		TuplesRemoved:  ev.TuplesRemoved,
		TuplesRemain:   ev.TuplesRemain,
		TuplesDead:     ev.TuplesDead,
		BufferHits:     ev.BufferHits,
		BufferReads:    ev.BufferReads,
		BufferDirtied:  ev.BufferDirtied,
		WALBytes:       ev.WALBytes,
	}
	for _, w := range ev.Waits {
		out.Waits = append(out.Waits, LockWait(w))
	}
	return out
}

func durationMicros(d *time.Duration) *int64 {
	if d == nil {
		return nil
	}
	us := d.Microseconds()
	return &us
}

func repairUTF8(e *postgres.Entry) bool {
	repaired := false
	var source postgres.Source
	if e.Source != nil {
		// The caller keeps the original.
		source = *e.Source
		e.Source = &source
	}
	for _, f := range []*string{
		&source.Service, &source.Server, &source.EventID, &source.Attributes,
		&e.User, &e.Dbname, &e.RemoteHost, &e.SessionID, &e.PS, &e.VXID,
		&e.ErrorSeverity, &e.StateCode, &e.Message, &e.Detail, &e.Hint,
		&e.InternalQuery, &e.Context, &e.Statement, &e.FuncName, &e.FileName,
		&e.ApplicationName, &e.BackendType, &e.Backtrace, &e.LocalHost,
	} {
		if !utf8.ValidString(*f) {
			*f = strings.ToValidUTF8(*f, "\uFFFD")
			repaired = true
		}
	}
	return repaired
}
