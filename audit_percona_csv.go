package mysqllog

import (
	"bytes"
	"encoding/csv"
	"io"
	"regexp"
	"strconv"
	"time"
)

// Percona audit_log_format=CSV quotes text, doubles embedded quotes and writes
// newlines literally, so a record can span lines. No quoted field can hold the
// match of perconaCSVStart, which therefore always begins a record.
var perconaCSVStart = regexp.MustCompile(`^"[A-Za-z][A-Za-z ]*","\d+_\d{4}-`)

// atPerconaCSVRecord looks ahead only within the next physical line.
// A fixed-size Peek can block on a live file after a short final field.
func (s *AuditScanner) atPerconaCSVRecord() bool {
	for n := 1; ; {
		head, err := s.br.Peek(n)
		if len(head) == 0 || head[0] != '"' {
			return false
		}
		head, _ = s.br.Peek(min(64, s.br.Buffered()))
		if err != nil || len(head) == 64 || bytes.IndexByte(head, '\n') >= 0 {
			return perconaCSVStart.Match(head)
		}
		n = len(head) + 1
	}
}

// nextPerconaCSV reads one record.
func (s *AuditScanner) nextPerconaCSV() (int64, error) {
	b, err := s.readByte()
	for ; err == nil && isSpace(b); b, err = s.readByte() {
	}
	if err != nil {
		return s.pos, err
	}
	line := s.pos
	if b != '"' {
		return line, s.skipPerconaCSV()
	}
	s.buf = append(s.buf, b)
	quoted := true
	for {
		b, err := s.readByte()
		if err == io.EOF {
			if quoted {
				return line, errAuditRecord
			}
			return line, nil
		}
		if err != nil {
			return line, err
		}
		if b == '\n' {
			if !quoted {
				return line, nil
			}
			// A record that was cut short must not absorb the next one.
			if s.atPerconaCSVRecord() {
				return line, errAuditRecord
			}
		}
		if b == '"' {
			quoted = !quoted
		}
		if len(s.buf) >= maxRecord {
			return line, errAuditSize
		}
		s.buf = append(s.buf, b)
	}
}

// skipPerconaCSV discards input up to the next line that starts a record.
func (s *AuditScanner) skipPerconaCSV() error {
	for {
		b, err := s.readByte()
		if err == io.EOF {
			return errAuditRecord
		}
		if err != nil {
			return err
		}
		if b == '\n' {
			if s.atPerconaCSVRecord() {
				return errAuditRecord
			}
		}
	}
}

// parsePerconaCSV decodes the columns Percona writes without a header. Startup
// and shutdown records have six, connection and query records twelve each.
func (s *AuditScanner) parsePerconaCSV(raw []byte, loc *time.Location) (AuditEntry, bool) {
	// FieldsPerRecord checks only after encoding/csv has allocated the
	// entire record. Bound field count before decoding comma-heavy input.
	quoted, fields := false, 1
	for _, b := range raw {
		switch b {
		case '"':
			quoted = !quoted
		case ',':
			if !quoted {
				fields++
				if fields > 12 {
					return AuditEntry{}, false
				}
			}
		}
	}
	// nextPerconaCSV consumes the final LF. A trailing CR marks a
	// Windows record, where encoding/csv's CRLF conversion is wanted.
	// Otherwise protect CRs inside quoted SQL from that conversion.
	if bytes.HasSuffix(raw, []byte("\r")) {
		raw = raw[:len(raw)-1]
	} else if bytes.Contains(raw, []byte("\r\n")) {
		raw = bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\r\r\n"))
	}
	// Reuse the 4 KiB input buffer between records. Release the backing
	// record after decoding so an unusually large query is not retained.
	s.csvBuffer.Reset(bytes.NewReader(raw))
	defer s.csvBuffer.Reset(nil)
	r := csv.NewReader(&s.csvBuffer)
	r.FieldsPerRecord = -1
	f, err := r.Read()
	if err != nil || len(f) < 4 || f[0] == "" {
		return AuditEntry{}, false
	}
	if _, err := r.Read(); err != io.EOF {
		return AuditEntry{}, false
	}
	ts, err := parseAuditTimestamp(f[2], loc)
	if err != nil {
		return AuditEntry{}, false
	}
	e := AuditEntry{Timestamp: ts, Operation: f[0], QueryID: parseRecordSeq(f[1])}
	number := func(v string, bits int) int64 {
		n, perr := strconv.ParseInt(v, 10, bits)
		if perr != nil {
			err = perr
		}
		return n
	}
	switch {
	// A query cut off after connection_id or status can also have
	// four or six complete fields. Only lifecycle events use short rows.
	case len(f) == 4 && (f[0] == "Shutdown" || f[0] == "NoAudit"):
		e.ServerID = new(int64)
		*e.ServerID = number(f[3], 64)
	case len(f) == 6 && (f[0] == "Audit" || f[0] == "NoAudit"):
		e.ServerVersion, e.Object, e.OSVersion = f[3], f[4], f[5]
	case len(f) != 12:
		return AuditEntry{}, false
	case isDigits(f[3]): // connection_id, status, ...
		e.ConnectionID = number(f[3], 64)
		e.ReturnCode = int32(number(f[4], 32))
		e.Username, e.PrivUser, e.OSUser, e.ProxyUser = f[5], f[6], f[7], f[8]
		e.Host, e.IP, e.Database = f[9], f[10], f[11]
		if e.Username == "" {
			e.Username = e.PrivUser
		}
	default: // command_class, connection_id, status, sqltext, ...
		e.SQLCommand = f[3]
		e.ConnectionID = number(f[4], 64)
		e.ReturnCode = int32(number(f[5], 32))
		e.Object, e.Username, e.Host = f[6], f[7], f[8]
		e.OSUser, e.IP, e.Database = f[9], f[10], f[11]
		e.splitUserHost()
	}
	return e, err == nil
}

func isDigits(v string) bool {
	for i := range len(v) {
		if v[i] < '0' || v[i] > '9' {
			return false
		}
	}
	return v != ""
}
