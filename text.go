package pglog

import (
	"bufio"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// TextScanner is a [Scanner] that reads PostgreSQL logs written to stderr
// using '%m [%p] ', '%t:%r:%u@%d:[%p]:' or
// '%m:%r:%u@%d:[%p]:%l:%e:%s:%v:%x:%c:%q%a:' log_line_prefix formats. Lines
// that do not match a supported prefix are treated as a continuation of the
// previous entry's message, as PostgreSQL emits for multi-line
// DETAIL/STATEMENT/CONTEXT output; such an entry is only returned by Scan
// once the next entry begins or the input is exhausted.
//
// See: https://www.postgresql.org/docs/18/runtime-config-logging.html#RUNTIME-CONFIG-LOGGING-WHERE-TO-LOG
type TextScanner struct {
	scanner *bufio.Scanner
	pending *Entry
	entry   Entry
	err     error
	eof     bool
}

var _ Scanner = (*TextScanner)(nil)

// NewTextScanner returns a [TextScanner] reading from r.
func NewTextScanner(r io.Reader) *TextScanner {
	s := new(TextScanner)
	s.Reset(r)
	return s
}

// Reset implements [Scanner].
func (s *TextScanner) Reset(r io.Reader) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	s.scanner = scanner
	s.pending = nil
	s.entry = Entry{}
	s.err = nil
	s.eof = false
}

// Scan implements [Scanner].
func (s *TextScanner) Scan() bool {
	if s.err != nil {
		return false
	}

	// A single log message can contain thousands of physical lines.
	var message strings.Builder
	for !s.eof {
		if !s.scanner.Scan() {
			s.eof = true
			if err := s.scanner.Err(); err != nil {
				s.err = fmt.Errorf("failed to scan text log: %w", err)
			}
			break
		}
		line := s.scanner.Text()

		entry, err := parseTextLine(line)
		if err != nil {
			s.err = err
			break
		}
		if entry != nil {
			prev := s.pending
			s.pending = entry
			if prev != nil {
				s.entry = *prev
				return true
			}
			continue
		}

		if s.pending != nil {
			if message.Len() == 0 {
				message.WriteString(s.pending.Message)
			}
			message.WriteByte('\n')
			message.WriteString(line)
			s.pending.Message = message.String()
		}
	}

	if s.pending != nil {
		s.entry = *s.pending
		s.pending = nil
		return true
	}
	return false
}

// Entry implements [Scanner].
func (s *TextScanner) Entry() Entry {
	return s.entry
}

// Error implements [Scanner].
func (s *TextScanner) Error() error {
	return s.err
}

// isSeverity reports whether s is one of the error severity levels
// PostgreSQL may emit at the start of the message portion of a log line.
func isSeverity(s string) bool {
	switch s {
	case "LOG", "ERROR", "FATAL", "PANIC", "WARNING", "NOTICE", "INFO", "STATEMENT",
		"DEBUG", "DEBUG1", "DEBUG2", "DEBUG3", "DEBUG4", "DEBUG5":
		return true
	}
	return false
}

// scanTimestamp parses the fixed-width timestamp emitted by the '%t' and
// '%m' log_line_prefix escapes ("2006-01-02 15:04:05 MST" or
// "2006-01-02 15:04:05.000 MST") starting at the beginning of s. It returns
// the parsed time and the offset of the byte immediately following it
// (a colon or space, depending on the prefix).
func scanTimestamp(s string) (t time.Time, end int, ok bool) {
	const datePrefix = len("2006-01-02 15:04:05")
	if len(s) < datePrefix {
		return time.Time{}, 0, false
	}
	for _, i := range [14]int{0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18} {
		if s[i] < '0' || s[i] > '9' {
			return time.Time{}, 0, false
		}
	}
	if s[4] != '-' || s[7] != '-' || s[10] != ' ' || s[13] != ':' || s[16] != ':' {
		return time.Time{}, 0, false
	}

	i := datePrefix
	layout := timestampLayoutNoMS
	if i < len(s) && s[i] == '.' {
		if len(s) < i+4 || s[i+1] < '0' || s[i+1] > '9' || s[i+2] < '0' || s[i+2] > '9' || s[i+3] < '0' || s[i+3] > '9' {
			return time.Time{}, 0, false
		}
		i += 4
		layout = timestampLayout
	}
	if i >= len(s) || s[i] != ' ' {
		return time.Time{}, 0, false
	}
	i++

	zoneStart := i
	for i < len(s) && s[i] != ':' && s[i] != ' ' {
		i++
	}
	if i == zoneStart || i >= len(s) {
		return time.Time{}, 0, false
	}

	parsed, err := time.Parse(layout, s[:i])
	if err != nil {
		return time.Time{}, 0, false
	}
	return parsed, i, true
}

// prefixHead holds the fields common to both log_line_prefix formats, i.e.
// everything between the timestamp and the severity level.
type prefixHead struct {
	remoteHost string
	remotePort int
	user       string
	database   string
	pid        int
	tail       string
}

// scanPrefixHead parses the '%r:%u@%d:[%p]:' portion of a log_line_prefix,
// which is common to both supported formats, from the start of s. tail is
// left holding everything after the closing "]:".
func scanPrefixHead(s string) (h prefixHead, ok bool) {
	i := strings.IndexByte(s, ':')
	if i < 0 {
		return prefixHead{}, false
	}
	remoteHost, remotePort := parseConnectionFrom(s[:i])
	s = s[i+1:]

	i = strings.IndexByte(s, ':')
	if i < 0 {
		return prefixHead{}, false
	}
	userDB := s[:i]
	s = s[i+1:]
	at := strings.IndexByte(userDB, '@')
	if at < 0 {
		return prefixHead{}, false
	}

	if len(s) == 0 || s[0] != '[' {
		return prefixHead{}, false
	}
	end := strings.IndexByte(s, ']')
	if end < 0 {
		return prefixHead{}, false
	}
	pid, err := strconv.Atoi(s[1:end])
	if err != nil {
		return prefixHead{}, false
	}
	if end+1 >= len(s) || s[end+1] != ':' {
		return prefixHead{}, false
	}

	return prefixHead{
		remoteHost: remoteHost,
		remotePort: remotePort,
		user:       userDB[:at],
		database:   userDB[at+1:],
		pid:        pid,
		tail:       s[end+2:],
	}, true
}

// parseTextLine parses a single line, returning a nil Entry (and nil error)
// if it does not match a supported log_line_prefix format.
func parseTextLine(line string) (*Entry, error) {
	timestamp, end, ok := scanTimestamp(line)
	if !ok {
		return nil, nil
	}
	if line[end] == ' ' {
		rest, ok := strings.CutPrefix(line[end:], " [")
		if !ok {
			return nil, nil
		}
		id, tail, ok := strings.Cut(rest, "] ")
		if !ok {
			return nil, nil
		}
		pid, err := strconv.Atoi(id)
		if err != nil {
			return nil, nil
		}
		return parseSimpleTail(timestamp, prefixHead{pid: pid, tail: tail})
	}
	hasMillis := strings.IndexByte(line[:end], '.') >= 0
	head, ok := scanPrefixHead(line[end+1:])
	if !ok {
		return nil, nil
	}

	if hasMillis {
		return parseVerboseTail(timestamp, head)
	}
	return parseSimpleTail(timestamp, head)
}

// parseSimpleTail parses the "severity:  message" remainder of the
// '%t:%r:%u@%d:[%p]:' log_line_prefix format.
func parseSimpleTail(timestamp time.Time, head prefixHead) (*Entry, error) {
	i := strings.IndexByte(head.tail, ':')
	if i < 0 {
		return nil, nil
	}
	severity := head.tail[:i]
	if !isSeverity(severity) {
		return nil, nil
	}

	return &Entry{
		Timestamp:     timestamp,
		RemoteHost:    head.remoteHost,
		RemotePort:    head.remotePort,
		User:          head.user,
		Dbname:        head.database,
		Pid:           head.pid,
		ErrorSeverity: severity,
		Message:       strings.TrimPrefix(head.tail[i+1:], " "),
	}, nil
}

// parseVerboseTail parses the
// "%l:%e:%s:%v:%x:%c:%q%a:severity:  message" remainder of the
// '%m:%r:%u@%d:[%p]:%l:%e:%s:%v:%x:%c:%q%a:' log_line_prefix format. The
// application_name field is optional since '%q' suppresses it (and the
// preceding literal ':') for processes without a session, such as the
// checkpointer or autovacuum launcher.
func parseVerboseTail(timestamp time.Time, head prefixHead) (*Entry, error) {
	tail := head.tail

	i := strings.IndexByte(tail, ':')
	if i < 0 {
		return nil, nil
	}
	var lineNum int64
	if lineNumStr := tail[:i]; lineNumStr != "" {
		v, err := strconv.ParseInt(lineNumStr, 10, 64)
		if err != nil {
			return nil, nil
		}
		lineNum = v
	}
	tail = tail[i+1:]

	i = strings.IndexByte(tail, ':')
	if i < 0 {
		return nil, nil
	}
	sqlstate := tail[:i]
	tail = tail[i+1:]

	var sessionStart time.Time
	if len(tail) > 0 && tail[0] == ':' {
		tail = tail[1:]
	} else {
		st, end, ok := scanTimestamp(tail)
		if !ok || end >= len(tail) || tail[end] != ':' {
			return nil, nil
		}
		sessionStart = st
		tail = tail[end+1:]
	}

	i = strings.IndexByte(tail, ':')
	if i < 0 {
		return nil, nil
	}
	vxid := tail[:i]
	tail = tail[i+1:]

	i = strings.IndexByte(tail, ':')
	if i < 0 {
		return nil, nil
	}
	var txid int64
	if txidStr := tail[:i]; txidStr != "" {
		v, err := strconv.ParseInt(txidStr, 10, 64)
		if err != nil {
			return nil, nil
		}
		txid = v
	}
	tail = tail[i+1:]

	i = strings.IndexByte(tail, ':')
	if i < 0 {
		return nil, nil
	}
	sessionID := tail[:i]
	tail = tail[i+1:]

	i = strings.IndexByte(tail, ':')
	if i < 0 {
		return nil, nil
	}
	var applicationName, severity string
	if candidate := tail[:i]; isSeverity(candidate) {
		severity = candidate
		tail = tail[i+1:]
	} else {
		applicationName = candidate
		tail = tail[i+1:]
		i = strings.IndexByte(tail, ':')
		if i < 0 {
			return nil, nil
		}
		severity = tail[:i]
		if !isSeverity(severity) {
			return nil, nil
		}
		tail = tail[i+1:]
	}

	return &Entry{
		Timestamp:       timestamp,
		RemoteHost:      head.remoteHost,
		RemotePort:      head.remotePort,
		User:            head.user,
		Dbname:          head.database,
		Pid:             head.pid,
		LineNum:         lineNum,
		StateCode:       sqlstate,
		SessionStart:    sessionStart,
		VXID:            vxid,
		TXID:            txid,
		SessionID:       sessionID,
		ApplicationName: applicationName,
		ErrorSeverity:   severity,
		Message:         strings.TrimPrefix(tail, " "),
	}, nil
}
