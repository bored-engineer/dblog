package mysqllog

import (
	"bufio"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

const AuditLog = "mysql-audit"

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
	ExtraFields  string    `parquet:"extra_fields,optional"`
	ReturnCode   int32     `parquet:"return_code"`
}

type AuditScanner struct {
	lines *bufio.Scanner
	entry AuditEntry
	line  int64
	err   error
}

func NewAuditScanner(r io.Reader) *AuditScanner {
	lines := bufio.NewScanner(r)
	lines.Buffer(make([]byte, 64<<10), 64<<20)
	return &AuditScanner{lines: lines}
}
func (s *AuditScanner) Entry() AuditEntry { return s.entry }
func (s *AuditScanner) Error() error      { return s.err }

// Line returns the one-based physical line of the current audit record.
func (s *AuditScanner) Line() int64 { return s.line }

func (s *AuditScanner) Scan() bool {
	if s.err != nil {
		return false
	}
	for s.lines.Scan() {
		s.line++
		if len(s.lines.Bytes()) == 0 {
			continue
		}
		var ok bool
		s.entry, ok = parseAudit(s.lines.Text())
		if !ok {
			s.err = fmt.Errorf("invalid MySQL audit record at line %d", s.line)
		}
		return ok
	}
	s.err = s.lines.Err()
	return false
}

// The query field can contain arbitrary commas and MySQL quoting.
func parseAudit(line string) (AuditEntry, bool) {
	var e AuditEntry
	f := strings.SplitN(line, ",", 9)
	if len(f) != 9 {
		return e, false
	}
	end := strings.LastIndexByte(f[8], ',')
	// RDS MySQL 8.4 appends fields such as the connection transport after
	// the return code. Preserve their comma-delimited representation.
	if strings.Contains(f[0], " ") {
		if strings.HasPrefix(f[8], "'") {
			end = strings.LastIndex(f[8], "',")
			if end < 0 {
				return e, false
			}
			end++
		} else if f[6] != "QUERY" {
			end = strings.IndexByte(f[8], ',')
		}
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
	if strings.Contains(f[0], " ") {
		e.Timestamp, err = time.Parse("20060102 15:04:05", f[0])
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
