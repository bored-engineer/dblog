package mysqllog

import (
	"bufio"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// AuditLog names the RDS MariaDB Audit Plugin and Aurora MySQL Advanced
// Auditing stream.
const AuditLog = "mysql-audit"

// AuditEntry is one audit event. Object keeps the SQL text with its original
// quoting and escapes.
type AuditEntry struct {
	Timestamp    time.Time `parquet:"timestamp,timestamp(microsecond:utc)"`
	ServerHost   string    `parquet:"server_host,dict"`
	Username     string    `parquet:"username,dict"`
	Host         string    `parquet:"host,dict"`
	ConnectionID int64     `parquet:"connection_id"`
	QueryID      int64     `parquet:"query_id"`
	Operation    string    `parquet:"operation,dict"`
	Database     string    `parquet:"database,dict"`
	Object       string    `parquet:"object"`
	// ExtraFields holds comma-separated fields after the return code, such as
	// the connection type that RDS MySQL 8.4 appends.
	ExtraFields string `parquet:"extra_fields,optional"`
	ReturnCode  int32  `parquet:"return_code"`
}

// AuditScanner reads one audit event per physical line.
type AuditScanner struct {
	// SkipInvalid counts and skips malformed lines instead of stopping.
	SkipInvalid bool
	// Location interprets "YYYYMMDD HH:MM:SS" timestamps. Nil means UTC,
	// which is correct for RDS; self-hosted MariaDB server_audit writes
	// server local time. Aurora's Unix microseconds are unaffected.
	Location *time.Location

	lines   *bufio.Scanner
	entry   AuditEntry
	line    int64
	skipped int64
	err     error
}

// NewAuditScanner returns a scanner for RDS or MariaDB server_audit
// (YYYYMMDD HH:MM:SS) and Aurora (Unix microseconds) audit logs.
func NewAuditScanner(r io.Reader) *AuditScanner {
	return &AuditScanner{lines: newLineScanner(r)}
}

// Entry returns the event read by the last successful Scan.
func (s *AuditScanner) Entry() AuditEntry { return s.entry }

// Err returns the first error that stopped scanning, or nil at end of input.
func (s *AuditScanner) Err() error { return s.err }

// Error returns the same value as Err.
//
// Deprecated: Use Err, which matches bufio.Scanner.
func (s *AuditScanner) Error() error { return s.err }

// Line returns the one-based physical line of the current audit record.
func (s *AuditScanner) Line() int64 { return s.line }

// Skipped returns how many malformed lines SkipInvalid has dropped.
func (s *AuditScanner) Skipped() int64 { return s.skipped }

// Scan advances to the next event and reports whether one was read.
func (s *AuditScanner) Scan() bool {
	if s.err != nil {
		return false
	}
	for s.lines.Scan() {
		s.line++
		if len(s.lines.Bytes()) == 0 {
			continue
		}
		e, ok := parseAudit(s.lines.Text(), s.Location)
		if ok {
			s.entry = e
			return true
		}
		if s.SkipInvalid {
			s.skipped++
			continue
		}
		// The line itself is not quoted: it can contain SQL and credentials.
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
	case rds && f[6] != "QUERY":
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
		e.Timestamp, err = time.ParseInLocation("20060102 15:04:05", f[0], loc)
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
