package pglog

import (
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/bored-engineer/pglog/internal/pgcsv"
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
	Location           *time.Location
	SkipInvalid        bool
	skipped, startLine int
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

func (s *CSVScanner) Reset(r io.Reader) {
	s.reader = pgcsv.NewReader(pgcsv.NormalizeNewlines(r))
	s.entry = Entry{}
	s.err = nil
	s.skipped = 0
	s.startLine = 0
}

func (s *CSVScanner) Scan() bool {
	if s.err != nil {
		return false
	}
	for {
		record, err := s.reader.Read()
		if err == io.EOF {
			return false
		} else if err != nil {
			if s.SkipInvalid && (errors.Is(err, pgcsv.ErrQuote) || errors.Is(err, pgcsv.ErrUnterminated)) {
				s.skipped++
				if err := s.reader.DiscardLine(); err != nil {
					s.err = err
					return false
				}
				continue
			}
			s.err = fmt.Errorf("failed to read CSV record: %w", err)
			return false
		}

		entry, err := parseCSVRecord(record, s.Location)
		if err != nil {
			if s.SkipInvalid {
				s.skipped++
				continue
			}
			s.err = fmt.Errorf("line %d: %w", s.reader.Line(), err)
			return false
		}
		s.startLine = s.reader.Line()
		s.entry = *entry
		return true
	}
}

func (s *CSVScanner) Entry() Entry {
	return s.entry
}

func (s *CSVScanner) Error() error {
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

	pid, err := parseIntField(field(record, csvProcessID))
	if err != nil {
		return nil, fmt.Errorf("failed to parse process_id: %w", err)
	}
	lineNum, err := parseInt64Field(field(record, csvSessionLineNum))
	if err != nil {
		return nil, fmt.Errorf("failed to parse session_line_num: %w", err)
	}
	txid, err := parseInt64Field(field(record, csvTransactionID))
	if err != nil {
		return nil, fmt.Errorf("failed to parse transaction_id: %w", err)
	}
	internalPos, err := parseIntField(field(record, csvInternalQueryPos))
	if err != nil {
		return nil, fmt.Errorf("failed to parse internal_query_pos: %w", err)
	}
	queryPos, err := parseIntField(field(record, csvQueryPos))
	if err != nil {
		return nil, fmt.Errorf("failed to parse query_pos: %w", err)
	}
	leaderPid, err := parseIntField(field(record, csvLeaderPID))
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

func parseIntField(s string) (int, error) {
	if s == "" {
		return 0, nil
	}
	return strconv.Atoi(s)
}

func parseInt64Field(s string) (int64, error) {
	if s == "" {
		return 0, nil
	}
	return strconv.ParseInt(s, 10, 64)
}

// The %r escape uses host(port).
func parseConnectionFrom(s string) (host string, port int) {
	if strings.HasSuffix(s, ")") {
		if i := strings.LastIndexByte(s, '('); i >= 0 {
			if p, err := strconv.Atoi(s[i+1 : len(s)-1]); err == nil {
				return s[:i], p
			}
		}
	}
	return s, 0
}

// csvlog uses host:port, even for unbracketed IPv6 addresses.
func parseCSVConnectionFrom(s string) (host string, port int) {
	if strings.HasSuffix(s, ")") {
		// Also accept the "%r" form.
		return parseConnectionFrom(s)
	}
	if i := strings.LastIndexByte(s, ':'); i > 0 && i < len(s)-1 {
		if p, err := strconv.Atoi(s[i+1:]); err == nil && p >= 0 && s[i+1] != '+' && s[i+1] != '-' {
			return s[:i], p
		}
	}
	return s, 0
}

// Locations have the form "[function, ]file:line".
func parseLocation(s string) (funcName, fileName string, fileLineNum int) {
	i := strings.LastIndexByte(s, ':')
	if i < 0 {
		return "", s, 0
	}
	line, err := strconv.Atoi(s[i+1:])
	if err != nil {
		return "", s, 0
	}
	rest := s[:i]
	if j := strings.Index(rest, ", "); j >= 0 {
		return rest[:j], rest[j+2:], line
	}
	return "", rest, line
}

func (s *CSVScanner) Line() int    { return s.startLine }
func (s *CSVScanner) Skipped() int { return s.skipped }
