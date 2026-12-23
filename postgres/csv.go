package postgres

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/bored-engineer/dblog/postgres/internal/pgcsv"
)

// csvColumns is the number of columns in the csvlog format, in order.
//
// See: https://www.postgresql.org/docs/18/runtime-config-logging.html#RUNTIME-CONFIG-LOGGING-CSVLOG
const (
	csvLogTime = iota
	csvUserName
	csvDatabaseName
	csvProcessID
	csvConnectionFrom
	csvSessionID
	csvSessionLineNum
	csvCommandTag
	csvSessionStartTime
	csvVirtualTransactionID
	csvTransactionID
	csvErrorSeverity
	csvSQLStateCode
	csvMessage
	csvDetail
	csvHint
	csvInternalQuery
	csvInternalQueryPos
	csvContext
	csvQuery
	csvQueryPos
	csvLocation
	csvApplicationName
	csvBackendType
	csvLeaderPID
	csvQueryID
	csvNumColumns
)

// CSVScanner reads csvlog records and translates severities to English.
type CSVScanner struct {
	// Location resolves named zone abbreviations.
	Location *time.Location
	// SkipInvalid skips and counts malformed CSV records instead of stopping.
	// After a quoting error it resumes at the next physical line.
	SkipInvalid        bool
	skipped, startLine int64
	columns            int  // in the last record that ended with a newline
	crlf               bool // line ending of the last terminated record
	reader             *pgcsv.Reader
	entry              Entry
	err                error
}

var _ Scanner = (*CSVScanner)(nil)

// NewCSVScanner returns a [CSVScanner] reading from r.
func NewCSVScanner(r io.Reader) *CSVScanner {
	s := new(CSVScanner)
	s.Reset(r)
	return s
}

// Reset discards buffered data and starts reading from r.
func (s *CSVScanner) Reset(r io.Reader) {
	s.reader = pgcsv.NewReader(stripPreamble(r))
	s.reader.MaxRecordSize = maxRecord
	// Leave room for future csvlog columns without allocating a string per
	// separator in arbitrary input.
	s.reader.MaxFields = 128
	s.entry = Entry{}
	s.err = nil
	s.skipped = 0
	s.startLine = 0
	s.columns = 0
	s.crlf = false
}

// Scan advances to the next record and reports whether one was read.
func (s *CSVScanner) Scan() bool {
	if s.err != nil {
		return false
	}
	s.reader.KeepRecord = s.SkipInvalid
	for {
		record, err := s.reader.Read()
		if err == io.EOF {
			return false
		} else if err != nil {
			if s.SkipInvalid && (errors.Is(err, pgcsv.ErrQuote) || errors.Is(err, pgcsv.ErrUnterminated) || errors.Is(err, pgcsv.ErrRecordTooLong)) {
				s.skipped++
				if err := s.reader.Rewind(); err != nil {
					s.err = err
					return false
				}
				continue
			}
			s.err = fmt.Errorf("failed to read CSV record: %w", err)
			return false
		}

		// Windows text mode adds a CR to every LF, including those in
		// quoted fields. Only the separator outside quotes identifies
		// the record's line ending reliably.
		if !s.reader.AtEOF() {
			s.crlf = s.reader.CRLF()
		}
		if s.crlf {
			for i, field := range record {
				record[i] = strings.ReplaceAll(field, "\r\n", "\n")
			}
		}
		var entry *Entry
		if s.reader.AtEOF() && s.cutOff(len(record)) {
			err = fmt.Errorf("csvlog record is cut off after %d columns", len(record))
		} else {
			entry, err = parseCSVRecord(record, s.Location)
		}
		if err != nil {
			if s.SkipInvalid {
				s.skipped++
				continue
			}
			s.err = fmt.Errorf("line %d: %w", s.reader.Line(), err)
			return false
		}
		s.columns = len(record)
		s.startLine = s.reader.Line()
		s.entry = *entry
		return true
	}
}

// cutOff reports whether a last record without a newline is incomplete, which
// shows in it being shorter than the one before it or, if it is the only one,
// than any server version writes.
func (s *CSVScanner) cutOff(columns int) bool {
	if s.columns > 0 {
		return columns < s.columns
	}
	switch columns {
	case csvApplicationName, csvBackendType, csvLeaderPID: // up to 8.4, 12 and 13
		return false
	}
	return columns < csvNumColumns
}

// Entry returns the record read by the last successful Scan.
func (s *CSVScanner) Entry() Entry {
	return s.entry
}

// Err returns the first error that stopped scanning, or nil at end of input.
func (s *CSVScanner) Err() error {
	return s.err
}

func field(record []string, idx int) string {
	if idx >= len(record) {
		return ""
	}
	return record[idx]
}

// csvMinColumns is the number of columns up to and including the message,
// which every csvlog version writes.
const csvMinColumns = csvMessage + 1

func parseCSVRecord(record []string, loc *time.Location) (*Entry, error) {
	if len(record) < csvMinColumns {
		return nil, fmt.Errorf("csvlog record has %d columns, want at least %d", len(record), csvMinColumns)
	}
	if record[csvLogTime] == "" {
		return nil, fmt.Errorf("csvlog record has no log_time")
	}
	timestamp, err := timestampIn(record[csvLogTime], loc)
	if err != nil {
		return nil, fmt.Errorf("failed to parse log_time: %w", err)
	}
	sessionStart, err := timestampIn(field(record, csvSessionStartTime), loc)
	if err != nil {
		return nil, fmt.Errorf("failed to parse session_start_time: %w", err)
	}

	pid, err := parseNonNegInt32Field(field(record, csvProcessID))
	if err != nil {
		return nil, fmt.Errorf("failed to parse process_id: %w", err)
	}
	lineNum, err := parseNonNegInt64Field(field(record, csvSessionLineNum))
	if err != nil {
		return nil, fmt.Errorf("failed to parse session_line_num: %w", err)
	}
	txid, err := parseUint32Field(field(record, csvTransactionID))
	if err != nil {
		return nil, fmt.Errorf("failed to parse transaction_id: %w", err)
	}
	internalPos, err := parseNonNegInt32Field(field(record, csvInternalQueryPos))
	if err != nil {
		return nil, fmt.Errorf("failed to parse internal_query_pos: %w", err)
	}
	queryPos, err := parseNonNegInt32Field(field(record, csvQueryPos))
	if err != nil {
		return nil, fmt.Errorf("failed to parse query_pos: %w", err)
	}
	leaderPid, err := parseNonNegInt32Field(field(record, csvLeaderPID))
	if err != nil {
		return nil, fmt.Errorf("failed to parse leader_pid: %w", err)
	}
	queryID, err := parseInt64Field(field(record, csvQueryID))
	if err != nil {
		return nil, fmt.Errorf("failed to parse query_id: %w", err)
	}

	remoteHost, remotePort := parseCSVConnectionFrom(field(record, csvConnectionFrom))
	funcName, fileName, fileLineNum := parseLocation(field(record, csvLocation))

	return &Entry{
		Timestamp:        timestamp,
		User:             field(record, csvUserName),
		Dbname:           field(record, csvDatabaseName),
		Pid:              pid,
		RemoteHost:       remoteHost,
		RemotePort:       remotePort,
		SessionID:        field(record, csvSessionID),
		LineNum:          lineNum,
		PS:               field(record, csvCommandTag),
		SessionStart:     sessionStart,
		VXID:             field(record, csvVirtualTransactionID),
		TXID:             txid,
		ErrorSeverity:    csvSeverity(field(record, csvErrorSeverity)),
		StateCode:        field(record, csvSQLStateCode),
		Message:          field(record, csvMessage),
		Detail:           field(record, csvDetail),
		Hint:             field(record, csvHint),
		InternalQuery:    field(record, csvInternalQuery),
		InternalPosition: internalPos,
		Context:          field(record, csvContext),
		Statement:        field(record, csvQuery),
		CursorPosition:   queryPos,
		FuncName:         funcName,
		FileName:         fileName,
		FileLineNum:      fileLineNum,
		ApplicationName:  field(record, csvApplicationName),
		BackendType:      field(record, csvBackendType),
		LeaderPid:        leaderPid,
		QueryID:          queryID,
	}, nil
}

func csvSeverity(s string) string {
	if name, ok := severityWords[s]; ok {
		return name
	}
	return s
}

func parseNonNegInt32Field(s string) (int32, error) {
	if s == "" {
		return 0, nil
	}
	v, err := strconv.ParseInt(s, 10, 32)
	if err != nil || v < 0 {
		return 0, errors.New("invalid integer")
	}
	return int32(v), nil
}

func parseUint32Field(s string) (uint32, error) {
	if s == "" {
		return 0, nil
	}
	v, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0, errors.New("invalid integer")
	}
	return uint32(v), nil
}

func parseNonNegInt64Field(s string) (int64, error) {
	if s == "" {
		return 0, nil
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v < 0 {
		return 0, errors.New("invalid integer")
	}
	return v, nil
}

func parseInt64Field(s string) (int64, error) {
	if s == "" {
		return 0, nil
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, errors.New("invalid integer")
	}
	return v, nil
}

// The %r escape uses host(port).
func parseConnectionFrom(s string) (host string, port uint16) {
	if strings.HasSuffix(s, ")") {
		// A port has at most five digits, so look no further back.
		base := max(0, len(s)-len("(65535)"))
		if i := base + strings.LastIndexByte(s[base:], '('); i >= base && i+1 < len(s)-1 {
			if p, err := strconv.ParseUint(s[i+1:len(s)-1], 10, 16); err == nil && s[i+1] != '+' {
				return s[:i], uint16(p)
			}
		}
	}
	return s, 0
}

// csvlog uses host:port, even for unbracketed IPv6 addresses, or bare host
// when remote_port is absent.
func parseCSVConnectionFrom(s string) (host string, port uint16) {
	if strings.HasSuffix(s, ")") {
		// Also accept the "%r" form.
		return parseConnectionFrom(s)
	}
	if i := strings.LastIndexByte(s, ':'); i > 0 && i < len(s)-1 {
		if p, err := strconv.ParseUint(s[i+1:], 10, 16); err == nil && s[i+1] != '+' {
			h := s[:i]
			if strings.ContainsRune(h, ':') {
				if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
					h = h[1 : len(h)-1]
				}
				if _, err := netip.ParseAddr(h); err != nil {
					return s, 0
				}
			}
			return h, uint16(p)
		}
	}
	return s, 0
}

// Locations have the form "[function, ]file:line".
func parseLocation(s string) (funcName, fileName string, fileLineNum int32) {
	i := strings.LastIndexByte(s, ':')
	if i < 0 {
		return "", s, 0
	}
	line, err := strconv.ParseInt(s[i+1:], 10, 32)
	if err != nil || line < 0 {
		return "", s, 0
	}
	rest := s[:i]
	if j := strings.Index(rest, ", "); j >= 0 {
		return rest[:j], rest[j+2:], int32(line)
	}
	return "", rest, int32(line)
}

// Line returns the one-based first physical line of the current entry.
func (s *CSVScanner) Line() int64 { return s.startLine }

// Skipped returns how many malformed records SkipInvalid has dropped.
func (s *CSVScanner) Skipped() int64 { return s.skipped }
