package mariadb

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/bored-engineer/dblog/internal/nulskip"
)

// AuditLog identifies MySQL, MariaDB, Percona, and Aurora audit events.
const AuditLog = "mysql-audit"

// AuditEntry is one audit event. Object keeps the SQL text with its original
// quoting and escapes for CSV logs, or the decoded SQL/object text for JSON
// and XML audit logs. Timestamps are converted to UTC.
type AuditEntry struct {
	Timestamp    time.Time
	ServerHost   string
	Username     string
	Host         string
	ConnectionID int64
	QueryID      int64
	Operation    string
	Database     string
	Object       string
	// ExtraFields holds comma-separated fields after the return code (such as
	// the connection type that RDS MySQL 8.4 appends) or connection_type/command
	// from MySQL Enterprise and Percona audit logs.
	ExtraFields string
	ReturnCode  int32
	// MySQL Enterprise and Percona audit_log fields.
	Class      string
	SQLCommand string
	IP         string
	OSUser     string
	ProxyUser  string
	// PrivUser is the account whose privileges applied (Percona). LoginUser is
	// the name the client logged in with (MySQL Enterprise). Either can differ
	// from Username with proxy, wildcard or anonymous accounts.
	PrivUser  string
	LoginUser string
	// Query is the SQL text of table access events, whose Object is the table.
	Query string
	// Query statistics are optional in MySQL Enterprise JSON logs.
	QueryTimeUS   *int64
	BytesSent     *int64
	BytesReceived *int64
	RowsSent      *int64
	RowsExamined  *int64
	// ConnectionAttributes is a JSON object of client connection attributes.
	ConnectionAttributes string
	// Server fields are set on startup and shutdown events. Object holds the
	// startup arguments.
	ServerID      *int64
	ServerVersion string
	OSVersion     string
	// Raw is the original record text, set only with AuditScanner.KeepRaw.
	Raw string
	// Repaired reports invalid UTF-8, unpaired JSON surrogates or forbidden XML characters in the
	// source, even when KeepRaw is disabled.
	Repaired bool
	// AmbiguousJSON marks JSON events missing the audit identifiers that
	// distinguish them from application logs.
	AmbiguousJSON bool
	// Source is set by [CloudAuditScanner].
	Source *Source
}

// AuditScanner reads MariaDB server_audit CSV, RDS/Aurora audit CSV,
// MySQL Enterprise audit_log (JSON and XML), and Percona audit_log (JSON and XML).
type AuditScanner struct {
	// SkipInvalid counts and skips malformed records instead of stopping.
	SkipInvalid bool
	// KeepRaw retains the original record text in AuditEntry.Raw.
	KeepRaw bool
	// Location defaults to UTC. Set it to the server zone for timestamps
	// without an offset. Aurora timestamps are absolute Unix microseconds and
	// MySQL Enterprise JSON timestamps are always UTC.
	Location *time.Location
	// Reference dates syslog timestamps, which lack a year: each resolves to
	// the latest such date no later than a day after Reference. It defaults to
	// the current time.
	Reference time.Time

	usedReference bool
	unrelated     int64
	br            *bufio.Reader
	csvBuffer     bufio.Reader
	format        auditFormat
	lines         *bufio.Scanner
	pos           int64  // physical line of the next JSON or XML byte
	buf           []byte // current JSON or XML record
	held          byte   // byte pushed back by the JSON and XML readers, or 0
	entry         AuditEntry
	line          int64
	skipped       int64
	err           error
}

// NewAuditScanner reads MariaDB, RDS, Aurora, MySQL Enterprise, and Percona audit logs.
func NewAuditScanner(r io.Reader) *AuditScanner {
	s := new(AuditScanner)
	s.Reset(r)
	return s
}

// Reset discards buffered data and starts reading from r.
func (s *AuditScanner) Reset(r io.Reader) {
	s.usedReference = false
	s.unrelated = 0
	s.br = bufio.NewReaderSize(&auditReader{r: nulskip.NewReader(r)}, 64<<10)
	s.format = auditFormatAuto
	s.lines = nil
	s.pos = 0
	s.buf = nil
	s.held = 0
	s.entry = AuditEntry{}
	s.line = 0
	s.skipped = 0
	s.err = nil
}

// Entry returns the event read by the last successful Scan.
func (s *AuditScanner) Entry() AuditEntry { return s.entry }

// Err returns the first error that stopped scanning, or nil at end of input.
func (s *AuditScanner) Err() error { return s.err }

// Line returns the one-based physical line of the current audit record.
func (s *AuditScanner) Line() int64 { return s.line }

// UsedReference reports whether a yearless syslog timestamp needed Reference.
func (s *AuditScanner) UsedReference() bool { return s.usedReference }

// Unrelated returns the number of skipped lines from other syslog programs.
func (s *AuditScanner) Unrelated() int64 { return s.unrelated }

// Skipped counts malformed records dropped by SkipInvalid and unrelated syslog lines.
func (s *AuditScanner) Skipped() int64 { return s.skipped }

// Scan advances to the next event and reports whether one was read.
func (s *AuditScanner) Scan() bool {
	if s.err != nil {
		return false
	}
	if s.format == auditFormatAuto {
		format, skipped, err := detectAuditFormat(s.br)
		if err == io.EOF {
			return false
		}
		if err != nil {
			s.err = err
			return false
		}
		s.format = format
		s.pos = skipped + 1
		s.line = skipped
	}
	switch s.format {
	case auditFormatJSON:
		return s.scanFramed("JSON", s.nextJSON, parseEnterpriseAuditJSON)
	case auditFormatXML:
		return s.scanFramed("XML", s.nextXML, parseAuditXML)
	case auditFormatPerconaCSV:
		return s.scanFramed("CSV", s.nextPerconaCSV, s.parsePerconaCSV)
	}
	if s.lines == nil {
		s.lines = newLineScanner(s.br)
	}
	for s.lines.Scan() {
		s.line++
		raw := s.lines.Bytes()
		if len(bytes.TrimSpace(raw)) == 0 {
			continue
		}
		line := string(raw)
		if s.format == auditFormatSyslog && !isSyslogAudit(line) {
			s.unrelated++
			s.skipped++ // Shared syslog files must survive --remove-source.
			continue
		}
		e, ok := s.parseLine(line)
		if ok {
			e.Repaired = e.Repaired || !utf8.Valid(raw)
			if s.KeepRaw {
				e.Raw = line
			}
			s.entry = e
			return true
		}
		if s.SkipInvalid {
			s.skipped++
			continue
		}
		// Log lines may contain credentials.
		s.err = fmt.Errorf("invalid MySQL audit record at line %d", s.line)
		return false
	}
	s.err = lineError(s.lines.Err(), s.line+1)
	return false
}

// The server writes no quotes or escapes around user and database names, so the
// fields after the username are found by their shape: a host, the numeric
// connection and query IDs, and the operation. A username can imitate that run of
// fields, as any client can with a failed login.
var (
	auditAnchor = regexp.MustCompile(`,([^,']*),([0-9]+),([0-9]+),([A-Z][A-Z_]*),`)
	// A connection event ends with a database, an empty object, the return code
	// and, on RDS MySQL, the connection type. The database name has no quotes,
	// so the strict form, without commas, is tried first.
	auditPlainConnection = regexp.MustCompile(`^([^,]*),,-?[0-9]+(?:,[A-Za-z/_]*){0,2}$`)
	auditConnection      = regexp.MustCompile(`^(.*),,-?[0-9]+(?:,[A-Za-z/_]*){0,2}$`)
)

func isConnectionEvent(operation string) bool {
	switch operation {
	case "CONNECT", "DISCONNECT", "FAILED_CONNECT":
		return true
	}
	return false
}

// maxAuditUsername is above the longest username that either server accepts and
// below the length at which Aurora truncates SQL text.
const maxAuditUsername = 512

// findAuditAnchor returns the submatch indexes of the fields that follow the
// username in s, or nil.
func findAuditAnchor(s string) []int {
	// The last run of fields is the server's own. SQL text cannot end a line
	// as a connection event does, as its closing quote precedes the return code.
	var connections [][]int
	for offset := 0; ; {
		m := auditAnchor.FindStringSubmatchIndex(s[offset:])
		if m == nil || offset+m[0] > maxAuditUsername {
			break
		}
		for i := range m {
			m[i] += offset
		}
		if isConnectionEvent(s[m[8]:m[9]]) {
			connections = append(connections, m)
		}
		offset = m[0] + 1
	}
	for _, end := range []*regexp.Regexp{auditPlainConnection, auditConnection} {
		for _, m := range slices.Backward(connections) {
			if end.MatchString(s[m[1]:]) {
				return m
			}
		}
	}
	// Otherwise SQL text follows the first statement or table event, and can
	// itself look like these fields.
	var last []int
	for offset := 0; ; {
		m := auditAnchor.FindStringSubmatchIndex(s[offset:])
		if m == nil {
			return last
		}
		for i := range m {
			m[i] += offset
		}
		if !isConnectionEvent(s[m[8]:m[9]]) {
			return m
		}
		last, offset = m, m[0]+1
	}
}

// The query field can contain arbitrary commas and MySQL quoting.
func parseAudit(line string, loc *time.Location) (AuditEntry, bool) {
	var e AuditEntry
	stamp, rest, _ := strings.Cut(line, ",")
	server, rest, ok := strings.Cut(rest, ",")
	if !ok {
		return e, false
	}
	m := findAuditAnchor(rest)
	if m == nil {
		return e, false
	}
	username, host := rest[:m[0]], rest[m[2]:m[3]]
	connectionID, queryID, operation := rest[m[4]:m[5]], rest[m[6]:m[7]], rest[m[8]:m[9]]
	// The anchor can stop short of the end of the line.
	tail := rest[m[1]:]
	database, object, ok := strings.Cut(tail, ",")
	if !ok {
		return e, false
	}
	// Database names are unquoted and can hold commas. A statement is quoted,
	// and a connection event's object is empty.
	if isConnectionEvent(operation) {
		if g := auditConnection.FindStringSubmatchIndex(tail); g != nil {
			database, object = tail[:g[3]], tail[g[3]+1:]
		}
	} else if strings.HasPrefix(operation, "QUERY") && !strings.HasPrefix(object, "'") {
		if i := strings.Index(tail, ",'"); i >= 0 {
			database, object = tail[:i], tail[i+1:]
		}
	}
	rds := strings.Contains(stamp, " ")
	end := strings.LastIndexByte(object, ',')
	// MariaDB ends table events with a comma and no return code, so everything
	// before it belongs to the table name.
	noCode := isTableEvent(operation) && strings.HasSuffix(object, ",")
	switch {
	case noCode:
		end = len(object) - 1
	case strings.HasPrefix(object, "'"):
		// A quoted object ends at its last closing quote, so fields appended
		// after the return code (RDS MySQL 8.4) are preserved.
		if q := strings.LastIndex(object, "',"); q > 0 && !escapedQuote(object, q) {
			end = q + 1
		} else if rds && !isTableEvent(operation) {
			// Aurora may truncate long queries inside the quotes before ",0",
			// so only reject unclosed quotes for RDS/MariaDB records.
			return e, false
		}
	case strings.HasPrefix(object, ","):
		end = 0
	case operation != "QUERY" && !strings.HasPrefix(operation, "QUERY_"):
		end = strings.IndexByte(object, ',')
	}
	if end < 0 {
		return e, false
	}
	rc, extra, _ := strings.Cut(object[end+1:], ",")
	var code int64
	var err error
	if !noCode {
		if code, err = strconv.ParseInt(rc, 10, 32); err != nil {
			return e, false
		}
	}
	e.ExtraFields = extra
	e.ReturnCode = int32(code)
	if rds {
		if loc == nil {
			loc = time.UTC
		}
		var ts time.Time
		ts, err = parseLocal("20060102 15:04:05", stamp, loc)
		e.Timestamp = ts.UTC()
	} else {
		var us int64
		us, err = strconv.ParseInt(stamp, 10, 64)
		e.Timestamp = time.UnixMicro(us).UTC()
	}
	if err != nil || e.Timestamp.Year() < 2000 || e.Timestamp.Year() > 9999 {
		return e, false
	}
	e.ServerHost, e.Username, e.Host = server, username, host
	e.ConnectionID, err = strconv.ParseInt(connectionID, 10, 64)
	if err != nil {
		return e, false
	}
	e.QueryID, err = strconv.ParseInt(queryID, 10, 64)
	if err != nil {
		return e, false
	}
	// RDS MySQL can quote the database name as an identifier.
	if len(database) > 1 && database[0] == '`' && database[len(database)-1] == '`' {
		database = strings.ReplaceAll(database[1:len(database)-1], "``", "`")
	}
	e.Operation, e.Database, e.Object = operation, database, object[:end]
	return e, true
}

// A quote after an odd run of backslashes belongs to the SQL text.
func escapedQuote(s string, at int) bool {
	i := at
	for i > 0 && s[i-1] == '\\' {
		i--
	}
	return (at-i)%2 != 0
}

func isTableEvent(operation string) bool {
	switch operation {
	case "READ", "WRITE", "CREATE", "ALTER", "DROP", "RENAME":
		return true
	}
	return false
}

// The server formats a user as "priv_user[user] @ host [ip]" for some events.
var auditUserHost = regexp.MustCompile(`(?s)^(.*)\[(.*)\] @ (.*) \[(.*)\]$`)

// splitUserHost gives Username the same form in every event. Percona writes
// only the user in connection events, but the combined form in query events.
func (e *AuditEntry) splitUserHost() {
	switch e.Operation {
	case "Connect", "Quit", "Change user", "Change User", "Disconnect":
		return
	}
	m := auditUserHost.FindStringSubmatch(e.Username)
	if m == nil {
		return
	}
	e.Username = m[2]
	if e.Username == "" {
		e.Username = m[1]
	}
	for _, f := range []struct {
		field *string
		value string
	}{{&e.PrivUser, m[1]}, {&e.Host, m[3]}, {&e.IP, m[4]}} {
		if *f.field == "" {
			*f.field = f.value
		}
	}
}

// Format detection and framing use Peek for optional lookahead. A short
// Peek consumes bufio's pending error. Replay it after the buffered bytes
// so even a one-shot read failure reaches Scan.
type auditReader struct {
	r   io.Reader
	err error
}

func (r *auditReader) Read(p []byte) (int, error) {
	if r.err != nil {
		return 0, r.err
	}
	n, err := r.r.Read(p)
	r.err = err
	return n, err
}
