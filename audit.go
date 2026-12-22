package mysqllog

import (
	"bufio"
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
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
}

// AuditScanner reads MariaDB server_audit CSV, RDS/Aurora audit CSV,
// MySQL Enterprise audit_log (JSON and XML), and Percona audit_log (JSON and XML).
type AuditScanner struct {
	// SkipInvalid counts and skips malformed records instead of stopping.
	SkipInvalid bool
	// Location defaults to UTC. Set it to the server zone for timestamps
	// without an offset. Aurora timestamps are absolute Unix microseconds.
	Location *time.Location

	br         *bufio.Reader
	format     auditFormat
	lineOffset int64
	lines      *bufio.Scanner
	jsonDec    *json.Decoder
	jsonBuf    limitedTee
	jsonLine   int64
	jsonOff    int64
	xmlDec     *xml.Decoder
	entry      AuditEntry
	line       int64
	skipped    int64
	err        error
}

// NewAuditScanner reads MariaDB, RDS, Aurora, MySQL Enterprise, and Percona audit logs.
func NewAuditScanner(r io.Reader) *AuditScanner {
	s := new(AuditScanner)
	s.Reset(r)
	return s
}

// Reset discards buffered data and starts reading from r.
func (s *AuditScanner) Reset(r io.Reader) {
	s.br = bufio.NewReaderSize(r, 64<<10)
	s.format = auditFormatAuto
	s.lineOffset = 0
	s.lines = nil
	s.jsonDec = nil
	s.jsonBuf.Reset()
	s.jsonLine = 0
	s.jsonOff = 0
	s.xmlDec = nil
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

// Skipped returns how many malformed lines SkipInvalid has dropped.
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
		s.lineOffset = skipped
		s.line = skipped
	}
	switch s.format {
	case auditFormatJSONArray:
		return s.scanJSONArray()
	case auditFormatJSONLines:
		return s.scanJSONLines()
	case auditFormatXML:
		return s.scanXML()
	}
	if s.lines == nil {
		s.lines = newLineScanner(s.br)
	}
	for s.lines.Scan() {
		s.line++
		raw := s.lines.Bytes()
		if s.line == 1 {
			raw = bytes.TrimPrefix(raw, utf8BOM)
		}
		if len(bytes.TrimSpace(raw)) == 0 {
			continue
		}
		e, ok := parseAudit(string(raw), s.Location)
		if ok {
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

// The query field can contain arbitrary commas and MySQL quoting.
func parseAudit(line string, loc *time.Location) (AuditEntry, bool) {
	var e AuditEntry
	f := strings.SplitN(line, ",", 9)
	if len(f) != 9 {
		return e, false
	}
	rds := strings.Contains(f[0], " ")
	end := strings.LastIndexByte(f[8], ',')
	switch {
	case strings.HasPrefix(f[8], "'"):
		// A quoted object ends at its last closing quote, so fields appended
		// after the return code (RDS MySQL 8.4) are preserved.
		if q := strings.LastIndex(f[8], "',"); q >= 0 {
			end = q + 1
		} else if rds {
			return e, false
		}
	case strings.HasPrefix(f[8], ","):
		end = 0
	case f[6] != "QUERY" && !strings.HasPrefix(f[6], "QUERY_"):
		end = strings.IndexByte(f[8], ',')
	}
	if end < 0 {
		return e, false
	}
	rc, extra, _ := strings.Cut(f[8][end+1:], ",")
	e.ExtraFields = extra
	code, err := strconv.ParseInt(rc, 10, 32)
	if err != nil {
		return e, false
	}
	e.ReturnCode = int32(code)
	if rds {
		if loc == nil {
			loc = time.UTC
		}
		var ts time.Time
		ts, err = time.ParseInLocation("20060102 15:04:05", f[0], loc)
		e.Timestamp = ts.UTC()
	} else {
		var us int64
		us, err = strconv.ParseInt(f[0], 10, 64)
		e.Timestamp = time.UnixMicro(us).UTC()
	}
	if err != nil || e.Timestamp.Year() < 2000 || e.Timestamp.Year() > 9999 {
		return e, false
	}
	e.ServerHost, e.Username, e.Host = f[1], f[2], f[3]
	e.ConnectionID, err = strconv.ParseInt(f[4], 10, 64)
	if err != nil {
		return e, false
	}
	e.QueryID, err = strconv.ParseInt(f[5], 10, 64)
	if err != nil {
		return e, false
	}
	e.Operation, e.Database, e.Object = f[6], f[7], f[8][:end]
	return e, e.Operation != ""
}
