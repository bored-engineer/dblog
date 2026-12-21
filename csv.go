package pglog

import (
	"fmt"
	"io"
	"strconv"
	"strings"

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

// CSVScanner is a [Scanner] that reads PostgreSQL logs in the "csvlog"
// log_destination format.
//
// Quoted fields keep any carriage returns they hold. A file written by
// PostgreSQL on Windows, where every line feed becomes CRLF, is recognized
// from its first 64 KiB and read as if it ended lines with line feeds. A
// severity written in another language, as csvlog does when lc_messages
// is set, is given in English, as in jsonlog.
//
// See: https://www.postgresql.org/docs/18/runtime-config-logging.html#RUNTIME-CONFIG-LOGGING-CSVLOG
type CSVScanner struct {
	reader *pgcsv.Reader
	entry  Entry
	err    error
}

var _ Scanner = (*CSVScanner)(nil)

// NewCSVScanner returns a [CSVScanner] reading from r.
func NewCSVScanner(r io.Reader) *CSVScanner {
	s := new(CSVScanner)
	s.Reset(r)
	return s
}

// Reset implements [Scanner].
func (s *CSVScanner) Reset(r io.Reader) {
	s.reader = pgcsv.NewReader(pgcsv.NormalizeNewlines(r))
	s.entry = Entry{}
	s.err = nil
}

// Scan implements [Scanner].
func (s *CSVScanner) Scan() bool {
	if s.err != nil {
		return false
	}
	record, err := s.reader.Read()
	if err == io.EOF {
		return false
	} else if err != nil {
		s.err = fmt.Errorf("failed to read CSV record: %w", err)
		return false
	}

	entry, err := parseCSVRecord(record)
	if err != nil {
		s.err = fmt.Errorf("line %d: %w", s.reader.Line(), err)
		return false
	}
	s.entry = *entry
	return true
}

// Entry implements [Scanner].
func (s *CSVScanner) Entry() Entry {
	return s.entry
}

// Error implements [Scanner].
func (s *CSVScanner) Error() error {
	return s.err
}

// field returns the record's value at idx, or "" if the record is too short.
func field(record []string, idx int) string {
	if idx >= len(record) {
		return ""
	}
	return record[idx]
}

// csvMinColumns is the number of columns up to and including the message,
// which every csvlog version writes.
const csvMinColumns = csvMessage + 1

func parseCSVRecord(record []string) (*Entry, error) {
	if len(record) < csvMinColumns {
		return nil, fmt.Errorf("csvlog record has %d columns, want at least %d", len(record), csvMinColumns)
	}
	if record[csvLogTime] == "" {
		return nil, fmt.Errorf("csvlog record has no log_time")
	}
	timestamp, err := parseTimestamp(record[csvLogTime])
	if err != nil {
		return nil, fmt.Errorf("failed to parse log_time: %w", err)
	}
	sessionStart, err := parseTimestamp(field(record, csvSessionStartTime))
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

// csvSeverity returns the English name of a csvlog error_severity, which
// PostgreSQL translates into the lc_messages language.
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

// parseConnectionFrom splits the "%r" log_line_prefix escape, e.g.
// "127.0.0.1(54321)", into its host and port parts. Values with no
// parenthesized port, such as "[local]", are returned as the host verbatim.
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

// parseCSVConnectionFrom splits the csvlog connection_from column, which
// PostgreSQL writes as "host:port" (e.g. "127.0.0.1:54321" or
// "::1:54321"), unlike the "%r" escape's "host(port)". Values with no port, such as
// "[local]", are returned as the host verbatim.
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

// parseLocation splits the csvlog "location" column, e.g.
// "CopyFrom, copy.c:123" or just "copy.c:123", into its function name (if
// present), file name, and line number.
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
