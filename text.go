package pglog

import (
	"bufio"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/bored-engineer/pglog/internal/pgcsv"
)

// TextScanner is a [Scanner] that reads PostgreSQL logs written to stderr
// using '%m [%p] ', '%t:%r:%u@%d:[%p]:' or
// '%m:%r:%u@%d:[%p]:%l:%e:%s:%v:%x:%c:%q%a:' log_line_prefix formats.
//
// PostgreSQL writes the DETAIL, HINT, CONTEXT, STATEMENT, QUERY, LOCATION
// and BACKTRACE parts of a message as separate prefixed lines. When such a
// line follows an entry from the same process it is folded into that
// entry's Detail, Hint, Context, Statement, InternalQuery,
// FuncName/FileName/FileLineNum or Backtrace fields, matching the csvlog
// and jsonlog formats. Otherwise it is returned as an entry of its own with
// that word as its ErrorSeverity.
//
// The severities and labels may be in any language PostgreSQL 18 ships a
// translation for, as set by lc_messages; ErrorSeverity is always given in
// English, as in jsonlog.
//
// PostgreSQL indents every additional line of a multi-line field with a
// tab. Such lines are appended to the field they continue, without the
// tab. Lines that match no supported prefix and are not indented, such as
// output written to stderr by something other than PostgreSQL's logger,
// are skipped and counted by [TextScanner.Skipped].
//
// Entries are normalized to match csvlog and jsonlog: a SQLSTATE written
// before the message by log_error_verbosity = verbose moves to StateCode,
// an " at character N" suffix moves to CursorPosition (or InternalPosition
// when there is an internal query), and "[unknown]" placeholders for the
// user, database and application name become empty. LineNum is the %l
// value, which counts prefixed lines rather than entries.
//
// Lines end at a line feed and may be of any length. A carriage return
// before it is kept as part of the value, since PostgreSQL writes one only
// when the logged text has one. A file written by PostgreSQL on Windows,
// where every line feed becomes CRLF, is recognized from its first 64 KiB
// and read as if it ended lines with line feeds.
//
// An entry is only returned by Scan once the next entry begins or the input
// is exhausted.
//
// See: https://www.postgresql.org/docs/18/runtime-config-logging.html#RUNTIME-CONFIG-LOGGING-WHERE-TO-LOG
type TextScanner struct {
	reader  *bufio.Reader
	lineBuf []byte
	pending *Entry
	// field is the pending entry's field that indented continuation lines
	// extend; buf holds its value until it is flushed. A nil field means
	// continuation lines have nowhere to go.
	field   *string
	buf     strings.Builder
	entry   Entry
	err     error
	eof     bool
	line    int
	skipped int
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
	s.reader = bufio.NewReaderSize(pgcsv.NormalizeNewlines(r), 64*1024)
	s.lineBuf = s.lineBuf[:0]
	s.pending = nil
	s.field = nil
	s.buf.Reset()
	s.entry = Entry{}
	s.err = nil
	s.eof = false
	s.line = 0
	s.skipped = 0
}

// Skipped returns the number of lines read so far that matched no
// supported log_line_prefix and did not continue an entry.
func (s *TextScanner) Skipped() int {
	return s.skipped
}

// Scan implements [Scanner].
func (s *TextScanner) Scan() bool {
	if s.err != nil {
		return false
	}

	for !s.eof {
		line, err := s.readLine()
		if err != nil {
			s.eof = true
			if err != io.EOF {
				s.err = fmt.Errorf("failed to scan text log after line %d: %w", s.line, err)
			}
			break
		}
		s.line++

		entry, err := parseTextLine(line)
		if err != nil {
			s.err = fmt.Errorf("line %d: %w", s.line, err)
			break
		}
		if entry != nil {
			if s.fold(entry) {
				continue
			}
			prev := s.pending
			s.flush()
			s.pending = entry
			s.startField(&entry.Message, entry.Message)
			if prev != nil {
				finishTextEntry(prev)
				s.entry = *prev
				return true
			}
			continue
		}

		if rest, ok := strings.CutPrefix(line, "\t"); ok && s.field != nil {
			s.buf.WriteByte('\n')
			s.buf.WriteString(rest)
			continue
		}
		s.skipped++
	}

	if s.pending != nil {
		s.flush()
		finishTextEntry(s.pending)
		s.entry = *s.pending
		s.pending = nil
		return true
	}
	return false
}

// maxRetainedLine is the largest line buffer kept between lines.
const maxRetainedLine = 1 << 20

// readLine returns the next line without its line feed, or io.EOF.
func (s *TextScanner) readLine() (string, error) {
	s.lineBuf = s.lineBuf[:0]
	for {
		chunk, err := s.reader.ReadSlice('\n')
		s.lineBuf = append(s.lineBuf, chunk...)
		switch err {
		case bufio.ErrBufferFull:
			continue
		case nil:
			line := string(s.lineBuf[:len(s.lineBuf)-1])
			s.trimLineBuf()
			return line, nil
		case io.EOF:
			if len(s.lineBuf) == 0 {
				return "", io.EOF
			}
			line := string(s.lineBuf)
			s.trimLineBuf()
			return line, nil
		default:
			return "", err
		}
	}
}

// trimLineBuf releases a buffer grown by an unusually long line.
func (s *TextScanner) trimLineBuf() {
	if cap(s.lineBuf) > maxRetainedLine {
		s.lineBuf = nil
	}
}

// startField directs continuation lines to field, which starts as value.
func (s *TextScanner) startField(field *string, value string) {
	s.flush()
	s.field = field
	s.buf.WriteString(value)
}

// flush stores the buffered value in the field it belongs to.
func (s *TextScanner) flush() {
	if s.field != nil {
		*s.field = s.buf.String()
	}
	s.field = nil
	s.buf.Reset()
}

// fold merges an auxiliary line such as DETAIL into the pending entry,
// reporting whether it did.
func (s *TextScanner) fold(aux *Entry) bool {
	p := s.pending
	if p == nil || p.Pid != aux.Pid {
		return false
	}
	var field *string
	switch aux.ErrorSeverity {
	case "DETAIL":
		field = &p.Detail
	case "HINT":
		field = &p.Hint
	case "CONTEXT":
		field = &p.Context
	case "STATEMENT":
		field = &p.Statement
	case "QUERY":
		field = &p.InternalQuery
	case "BACKTRACE":
		field = &p.Backtrace
	case "LOCATION":
		s.flush()
		p.FuncName, p.FileName, p.FileLineNum = parseLocation(aux.Message)
		return true
	default:
		return false
	}
	// Flush first so a repeated field sees its own buffered value.
	s.flush()
	value := aux.Message
	if *field != "" {
		value = *field + "\n" + value
	}
	s.startField(field, value)
	return true
}

// Entry implements [Scanner].
func (s *TextScanner) Entry() Entry {
	return s.entry
}

// Error implements [Scanner].
func (s *TextScanner) Error() error {
	return s.err
}

// auxLabel is the English name of an auxiliary line's label and the
// number of spaces PostgreSQL writes after its colon.
type auxLabel struct {
	name   string
	spaces int
}

// severityName returns the English name of the severity word PostgreSQL
// writes before a message, in any language it ships. PostgreSQL writes
// "DEBUG" for every debug level; the numbered forms are accepted for
// compatibility.
func severityName(word string) (string, bool) {
	if name, ok := severityWords[word]; ok {
		return name, true
	}
	switch word {
	case "DEBUG1", "DEBUG2", "DEBUG3", "DEBUG4", "DEBUG5":
		return word, true
	}
	return "", false
}

// cutSeverity splits "SEVERITY:  message", or an auxiliary line such as
// "DETAIL:  detail", into its English severity or label and its message.
// PostgreSQL always follows a severity's colon with two spaces, so a
// severity word followed by anything else, as in an application_name of
// "LOG", is not taken for one; one space is accepted for compatibility.
func cutSeverity(s string) (severity, message string, ok bool) {
	i := strings.IndexByte(s, ':')
	if i < 0 {
		return "", "", false
	}
	if name, ok := severityName(s[:i]); ok {
		m, ok := cutSpaces(s[i+1:], 2)
		return name, m, ok
	} else if l, ok := auxLabels[s[:i+1]]; ok {
		if l.spaces == 0 {
			// Some translations write no space after the colon.
			return l.name, s[i+1:], true
		}
		m, ok := cutSpaces(s[i+1:], l.spaces)
		return l.name, m, ok
	}
	return "", "", false
}

// cutSpaces strips the n spaces PostgreSQL writes after a label's colon, or
// failing that one space. It returns false if rest neither is empty nor
// starts with a space.
func cutSpaces(rest string, n int) (string, bool) {
	if rest != "" && rest[0] != ' ' {
		return "", false
	}
	if m, ok := strings.CutPrefix(rest, strings.Repeat(" ", n)); ok {
		return m, true
	}
	return strings.TrimPrefix(rest, " "), true
}

// scanTimestamp checks for the fixed-width timestamp emitted by the '%t'
// and '%m' log_line_prefix escapes ("2006-01-02 15:04:05 MST" or
// "2006-01-02 15:04:05.000 MST") at the beginning of s. It returns the date
// and time, the zone abbreviation and the offset of the byte immediately
// following the zone (a colon or space, depending on the prefix). It does
// not interpret the values; see [parseLocalTime].
func scanTimestamp(s string) (local, zone string, end int, ok bool) {
	const datePrefix = len("2006-01-02 15:04:05")
	if len(s) < datePrefix {
		return "", "", 0, false
	}
	for _, i := range [14]int{0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18} {
		if s[i] < '0' || s[i] > '9' {
			return "", "", 0, false
		}
	}
	if s[4] != '-' || s[7] != '-' || s[10] != ' ' || s[13] != ':' || s[16] != ':' {
		return "", "", 0, false
	}

	i := datePrefix
	if i < len(s) && s[i] == '.' {
		if len(s) < i+4 || s[i+1] < '0' || s[i+1] > '9' || s[i+2] < '0' || s[i+2] > '9' || s[i+3] < '0' || s[i+3] > '9' {
			return "", "", 0, false
		}
		i += 4
	}
	if i >= len(s) || s[i] != ' ' {
		return "", "", 0, false
	}
	local = s[:i]
	i++

	zoneStart := i
	for i < len(s) && s[i] != ':' && s[i] != ' ' {
		i++
	}
	if i == zoneStart || i >= len(s) {
		return "", "", 0, false
	}
	return local, s[zoneStart:i], i, true
}

// prefixHead holds the '%r:%u@%d:[%p]:' fields common to the two
// colon-separated log_line_prefix formats.
type prefixHead struct {
	remoteHost string
	remotePort int
	user       string
	database   string
	pid        int
	tail       string
}

// cutPID finds the first ":[pid]:" in s, returning what precedes it, the
// process ID and what follows it.
func cutPID(s string) (before string, pid int, after string, ok bool) {
	for off := 0; ; {
		i := strings.Index(s[off:], ":[")
		if i < 0 {
			return "", 0, "", false
		}
		i += off
		start := i + 2
		j := start
		for j < len(s) && j-start < 10 && s[j] >= '0' && s[j] <= '9' {
			j++
		}
		if j > start && j+1 < len(s) && s[j] == ']' && s[j+1] == ':' {
			if v, err := strconv.Atoi(s[start:j]); err == nil {
				return s[:i], v, s[j+2:], true
			}
		}
		off = i + 1
	}
}

// scanPrefixHead parses the '%r:%u@%d:[%p]:' portion of a log_line_prefix
// from the start of s. tail is left holding everything after the closing
// "]:".
//
// The fields are delimited by the "(port):" that ends a TCP client address,
// so IPv6 addresses may contain colons, and by the last '@', so user names
// may contain '@'.
func scanPrefixHead(s string) (h prefixHead, ok bool) {
	head, pid, tail, ok := cutPID(s)
	if !ok {
		return prefixHead{}, false
	}

	var remote, userDB string
	if i := strings.Index(head, "):"); i >= 0 {
		remote, userDB = head[:i+1], head[i+2:]
	} else if r, rest, ok := strings.Cut(head, ":"); ok {
		// No port: an empty value for background processes, or "[local]".
		remote, userDB = r, rest
	} else {
		return prefixHead{}, false
	}

	at := strings.LastIndexByte(userDB, '@')
	if at < 0 {
		return prefixHead{}, false
	}
	remoteHost, remotePort := parseConnectionFrom(remote)
	return prefixHead{
		remoteHost: remoteHost,
		remotePort: remotePort,
		user:       userDB[:at],
		database:   userDB[at+1:],
		pid:        pid,
		tail:       tail,
	}, true
}

// parseTextLine parses a single line. It returns a nil Entry and nil error
// if the line does not match a supported log_line_prefix format, and an
// error if it matches one but its timestamps cannot be interpreted.
func parseTextLine(line string) (*Entry, error) {
	local, zone, end, ok := scanTimestamp(line)
	if !ok {
		return nil, nil
	}
	var entry *Entry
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
		if err != nil || pid < 0 {
			return nil, nil
		}
		entry = parseSimpleTail(prefixHead{pid: pid, tail: tail})
	} else {
		head, ok := scanPrefixHead(line[end+1:])
		if !ok {
			return nil, nil
		}
		if strings.IndexByte(local, '.') >= 0 {
			var sessionStart *[2]string
			entry, sessionStart = parseVerboseTail(head)
			if entry != nil && sessionStart != nil {
				t, err := parseLocalTime(sessionStart[0], sessionStart[1])
				if err != nil {
					return nil, fmt.Errorf("session start time: %w", err)
				}
				entry.SessionStart = t
			}
		} else {
			entry = parseSimpleTail(head)
		}
	}
	if entry == nil {
		return nil, nil
	}
	normalizeTextEntry(entry)
	t, err := parseLocalTime(local, zone)
	if err != nil {
		return nil, fmt.Errorf("log time: %w", err)
	}
	entry.Timestamp = t
	return entry, nil
}

// parseSimpleTail parses the "severity:  message" remainder of the
// '%m [%p] ' and '%t:%r:%u@%d:[%p]:' log_line_prefix formats.
func parseSimpleTail(head prefixHead) *Entry {
	severity, message, ok := cutSeverity(head.tail)
	if !ok {
		return nil
	}
	return &Entry{
		RemoteHost:    head.remoteHost,
		RemotePort:    head.remotePort,
		User:          head.user,
		Dbname:        head.database,
		Pid:           head.pid,
		ErrorSeverity: severity,
		Message:       message,
	}
}

// parseVerboseTail parses the
// "%l:%e:%s:%v:%x:%c:%q%a:severity:  message" remainder of the
// '%m:%r:%u@%d:[%p]:%l:%e:%s:%v:%x:%c:%q%a:' log_line_prefix format. The
// application_name field is optional since '%q' suppresses it (and the
// preceding literal ':') for processes without a session, such as the
// checkpointer or autovacuum launcher. It may itself contain colons.
// The session start time is returned unparsed, if present.
func parseVerboseTail(head prefixHead) (*Entry, *[2]string) {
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

	var sessionStart *[2]string
	if len(tail) > 0 && tail[0] == ':' {
		tail = tail[1:]
	} else {
		local, zone, end, ok := scanTimestamp(tail)
		if !ok || tail[end] != ':' {
			return nil, nil
		}
		sessionStart = &[2]string{local, zone}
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

	applicationName, severity, message, ok := cutApplicationName(tail)
	if !ok {
		return nil, nil
	}

	return &Entry{
		RemoteHost:      head.remoteHost,
		RemotePort:      head.remotePort,
		User:            head.user,
		Dbname:          head.database,
		Pid:             head.pid,
		LineNum:         lineNum,
		StateCode:       sqlstate,
		VXID:            vxid,
		TXID:            txid,
		SessionID:       sessionID,
		ApplicationName: applicationName,
		ErrorSeverity:   severity,
		Message:         message,
	}, sessionStart
}

// cutApplicationName splits "[application_name:]severity:  message" at the
// first colon followed by a severity.
func cutApplicationName(s string) (applicationName, severity, message string, ok bool) {
	if severity, message, ok := cutSeverity(s); ok {
		return "", severity, message, true
	}
	for i := 0; i < len(s); i++ {
		if s[i] != ':' {
			continue
		}
		if severity, message, ok := cutSeverity(s[i+1:]); ok {
			return s[:i], severity, message, true
		}
	}
	return "", "", "", false
}

// normalizeTextEntry makes a stderr entry match its csvlog and jsonlog
// equivalents.
func normalizeTextEntry(e *Entry) {
	for _, f := range []*string{&e.User, &e.Dbname, &e.ApplicationName} {
		// unknownFields holds the "[unknown]" placeholder the %u, %d and
		// %a escapes print, in each language.
		if unknownFields[*f] {
			*f = ""
		}
	}
	// With log_error_verbosity = verbose, PostgreSQL writes the SQLSTATE
	// before the message of a primary line ("LOG:  00000: message").
	if isAuxiliary(e.ErrorSeverity) {
		return
	}
	if code, rest, ok := cutSQLState(e.Message); ok && (e.StateCode == "" || e.StateCode == code) {
		e.StateCode = code
		e.Message = rest
	}
}

// isAuxiliary reports whether severity labels a line that adds a field to
// the preceding message rather than starting a new one.
func isAuxiliary(severity string) bool {
	switch severity {
	case "DETAIL", "HINT", "CONTEXT", "STATEMENT", "QUERY", "LOCATION", "BACKTRACE":
		return true
	}
	return false
}

// cutSQLState splits a leading "SQLSTATE: " from message. Every SQLSTATE
// PostgreSQL defines contains a digit, which tells codes apart from words
// such as the "AUDIT: " that starts pgAudit messages.
func cutSQLState(message string) (code, rest string, ok bool) {
	if len(message) < 7 || message[5] != ':' || message[6] != ' ' {
		return "", "", false
	}
	digit := false
	for i := range 5 {
		c := message[i]
		switch {
		case c >= '0' && c <= '9':
			digit = true
		case c < 'A' || c > 'Z':
			return "", "", false
		}
	}
	if !digit {
		return "", "", false
	}
	return message[:5], message[7:], true
}

// finishTextEntry moves the " at character N" suffix PostgreSQL appends to a
// stderr message, in any language, into the position field csvlog and
// jsonlog report it in. PostgreSQL prints the client statement's cursor
// position if it has one, and otherwise the internal query's, so the
// position is attributed to the internal query only when the entry has
// one. It also drops the line feed PostgreSQL starts a backtrace with.
func finishTextEntry(e *Entry) {
	e.Backtrace = strings.TrimPrefix(e.Backtrace, "\n")
	if isAuxiliary(e.ErrorSeverity) {
		return
	}
	message, pos, ok := cutPosition(e.Message)
	if !ok {
		return
	}
	if e.InternalQuery != "" && e.InternalPosition == 0 {
		e.InternalPosition = pos
	} else if e.CursorPosition == 0 {
		e.CursorPosition = pos
	} else {
		return
	}
	e.Message = message
}

// cutPosition splits a cursor position suffix such as " at character 8",
// in any language, from message.
func cutPosition(message string) (rest string, pos int, ok bool) {
	for _, f := range positionFormats {
		before, ok := strings.CutSuffix(message, f[1])
		if !ok {
			continue
		}
		i := len(before)
		for i > 0 && before[i-1] >= '0' && before[i-1] <= '9' {
			i--
		}
		digits := before[i:]
		if digits == "" || digits[0] == '0' || len(digits) > 10 {
			continue
		}
		rest, ok := strings.CutSuffix(before[:i], f[0])
		if !ok {
			continue
		}
		pos, err := strconv.Atoi(digits)
		if err != nil {
			continue
		}
		return rest, pos, true
	}
	return message, 0, false
}
