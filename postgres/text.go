package postgres

import (
	"bufio"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/bored-engineer/dblog/postgres/internal/pgcsv"
)

// TextScanner reads stderr logs with one of these built-in log_line_prefix
// settings (or a custom prefix passed to [NewTextScannerWithPrefix]):
//
//	"%m [%p] "
//	"%m [%p] %q%u@%d "
//	%m:%r:%u@%d:[%p]:
//	%t:%r:%u@%d:[%p]:
//	%m:%r:%u@%d:[%p]:%l:%e:%s:%v:%x:%c:%q%a:
//	"%t [%p]: [%l-1] user=%u,db=%d,app=%a,client=%h "
//	"%m [%p]: [%l-1] user=%u,db=%d,app=%a,client=%h "
//	"%m [%p]: [%l-1] db=%d,user=%u "
//	"%t [%p]: [%l-1] db=%d,user=%u "
//	%m-%c-%u-%d-%p-%l-
//	%t-%c-
//
// The pgBadger-style prefixes also match without [%l-1], and with nothing
// after the process ID.
//
// Scan buffers an entry until the next one starts or input ends. It folds
// tab-indented continuations and auxiliary lines from the same process
// into the entry, and recovers entries preceded on the same line by libcurl
// verbose trace prefixes ("* ", "< ", "> ", "{ ", "} "). Unattached auxiliary
// lines become separate entries.
//
// Severities are reported in English. SQLSTATE and cursor positions are
// extracted from messages, and localized [unknown] placeholders become empty.
type TextScanner struct {
	// Location resolves named zone abbreviations.
	Location *time.Location
	// SkipInvalid skips and counts lines whose timestamp is invalid or that
	// exceed the size limit, and their continuations, instead of stopping.
	SkipInvalid                      bool
	prefix                           *compiledPrefix
	pendingLine, startLine           int64
	pendingPhysical, currentPhysical int64
	reader                           *bufio.Reader
	lineBuf                          []byte
	pending                          *Entry
	// field receives buffered continuations, or is nil if none are expected.
	field    *string
	buffers  map[*string]*strings.Builder
	recBytes int
	entry    Entry
	err      error
	eof      bool
	line     int64
	skipped  int64
	// physical maps line numbers in input order when the input is itself derived
	// from another file.
	physical func(int64) int64
	// mismatched counts skipped lines that look like PostgreSQL records.
	mismatched int64
}

var _ Scanner = (*TextScanner)(nil)

// NewTextScanner returns a [TextScanner] reading from r.
func NewTextScanner(r io.Reader) *TextScanner {
	s := new(TextScanner)
	s.Reset(r)
	return s
}

// Reset discards buffered data and starts reading from r.
func (s *TextScanner) Reset(r io.Reader) {
	s.resetRaw(pgcsv.NormalizeNewlines(stripPreamble(r)))
}

// resetRaw resets s directly over an already-normalized LF stream (used by SyslogScanner).
func (s *TextScanner) resetRaw(r io.Reader) {
	s.reader = bufio.NewReaderSize(r, 64*1024)
	s.lineBuf = s.lineBuf[:0]
	s.pending = nil
	s.field = nil
	s.buffers = nil
	s.recBytes = 0
	s.entry = Entry{}
	s.err = nil
	s.eof = false
	s.line = 0
	s.pendingLine = 0
	s.pendingPhysical, s.currentPhysical = 0, 0
	s.startLine = 0
	s.skipped = 0
	s.mismatched = 0
}

// Mismatched counts the skipped lines that start with a timestamp and hold a
// severity, as records written with another log_line_prefix do.
func (s *TextScanner) Mismatched() int64 { return s.mismatched }

// Skipped counts unrecognized lines outside continuations, and any lines
// SkipInvalid has dropped.
func (s *TextScanner) Skipped() int64 {
	return s.skipped
}

func (s *TextScanner) at(line int64) int64 {
	if s.physical != nil {
		return s.physical(line)
	}
	return line
}

// Line returns the one-based first physical line of the current entry.
func (s *TextScanner) Line() int64 { return s.startLine }

// Scan advances to the next entry and reports whether one was read.
func (s *TextScanner) Scan() bool {
	if s.err != nil {
		return false
	}

	for !s.eof {
		raw, err := readLine(s.reader, &s.lineBuf, false)
		if err == nil || err == errLineTooLong {
			s.line++
			s.currentPhysical = s.at(s.line)
			// A new syslog sequence cannot continue a previous message,
			// even when two hosts have processes with the same PID.
			if s.physical != nil && s.pendingPhysical != s.currentPhysical {
				s.field = nil
			}
		}
		if err == errLineTooLong {
			// An oversized continuation or auxiliary line invalidates the whole entry.
			if (len(raw) > 0 && raw[0] == '\t' && s.field != nil) || s.isPendingAuxiliary(raw) {
				s.dropPending()
			} else if s.SkipInvalid {
				s.skipped++
				if s.emitPending() {
					return true
				}
			}
			if s.SkipInvalid {
				continue
			}
			s.err = fmt.Errorf("line %d: %w", s.currentPhysical, err)
			break
		}
		if err != nil {
			s.eof = true
			if err != io.EOF {
				s.err = fmt.Errorf("failed to scan text log after line %d: %w", s.currentPhysical, err)
				s.pending = nil
				s.flush()
				return false
			}
			break
		}

		line := string(raw)
		var entry *Entry
		entry, err = parseTextOrInterleaved(line, s.prefix, s.Location)
		// The iam-db-auth-error and Aurora instance logs of RDS have a format
		// of their own. PostgreSQL indents continuation lines, so SQL text
		// cannot start a line of it.
		if entry == nil && err == nil {
			if e, ok := parseRDSLine(line); ok {
				entry = &e
			}
		}
		if err != nil {
			if s.SkipInvalid {
				s.skipped++
				// End the pending entry so it does not absorb what follows.
				if s.emitPending() {
					return true
				}
				continue
			}
			s.err = fmt.Errorf("line %d: %w", s.currentPhysical, err)
			break
		}
		if entry != nil {
			if ok, err := s.fold(entry, len(line)); err != nil {
				if s.SkipInvalid {
					s.dropPending()
					continue
				}
				s.err = err
				s.pending = nil
				s.flush()
				return false
			} else if ok {
				continue
			}
			prev := s.pending
			s.startLine = s.pendingPhysical
			s.pendingLine = s.line
			s.pendingPhysical = s.currentPhysical
			s.flush()
			s.pending = entry
			s.recBytes = len(line)
			s.field = &entry.Message
			if prev != nil {
				finishTextEntry(prev)
				s.entry = *prev
				return true
			}
			continue
		}

		if rest, ok := strings.CutPrefix(line, "\t"); ok && s.field != nil {
			if s.recBytes+1+len(line) > maxRecord {
				if s.SkipInvalid {
					s.dropPending()
					continue
				}
				s.err = fmt.Errorf("line %d: text log entry starting at line %d exceeds maximum size", s.currentPhysical, s.pendingPhysical)
				s.pending = nil
				s.flush()
				return false
			}
			s.recBytes += 1 + len(line)
			s.appendLine(rest)
			continue
		}
		// Close any open field so tab-indented lines from foreign stderr do not fold into pending.
		s.field = nil
		s.skipped++
		if trimmed, ok := trimCurlPrefix(line); ok {
			line = trimmed
		}
		if looksLikeRecord(line) {
			s.mismatched++
		}
	}

	return s.emitPending()
}

func (s *TextScanner) emitPending() bool {
	if s.pending == nil {
		return false
	}
	s.flush()
	finishTextEntry(s.pending)
	s.startLine = s.pendingPhysical
	s.entry = *s.pending
	s.pending = nil
	return true
}

// dropPending skips the pending entry, which has grown too large, counting
// the lines read for it so far.
func (s *TextScanner) dropPending() {
	s.skipped += s.line - s.pendingLine + 1
	s.pending = nil
	s.flush()
}

// isPendingAuxiliary reports whether the truncated beginning of an oversized
// line is an auxiliary line (such as DETAIL or STATEMENT) belonging to pending.
func (s *TextScanner) isPendingAuxiliary(raw []byte) bool {
	p := s.pending
	if p == nil || (s.physical != nil && s.pendingPhysical != s.currentPhysical) {
		return false
	}
	head := string(raw[:min(len(raw), 4096)])
	aux, err := parseTextOrInterleaved(head, s.prefix, s.Location)
	if err != nil || aux == nil || !isAuxiliary(aux.ErrorSeverity) {
		return false
	}
	return p.Pid == aux.Pid && p.SessionID == aux.SessionID
}

// trimCurlPrefix strips one or more two-byte libcurl verbose trace prefixes
// ("* ", "< ", "> ", "{ ", "} "). libcurl writes the prefix and the trace body
// in separate calls to unbuffered stderr, so a PostgreSQL log entry can land
// between them on the same line (for example during RDS IAM authentication).
func trimCurlPrefix(line string) (string, bool) {
	trimmed := line
	for len(trimmed) >= 2 && trimmed[1] == ' ' {
		switch trimmed[0] {
		case '*', '<', '>', '{', '}':
			trimmed = trimmed[2:]
		default:
			return trimmed, len(trimmed) != len(line)
		}
	}
	return trimmed, len(trimmed) != len(line)
}

func parseTextOrInterleaved(line string, prefix *compiledPrefix, loc *time.Location) (*Entry, error) {
	entry, err := parsePrefixed(line, prefix, loc)
	if entry != nil || err != nil {
		return entry, err
	}
	trimmed, ok := trimCurlPrefix(line)
	if !ok {
		return nil, nil
	}
	if prefix != nil {
		// If the custom prefix itself starts with curl-like markers (e.g. "* %m "),
		// keep that many trailing markers so only the interleaved prefix is stripped.
		if rest, has := trimCurlPrefix(prefix.raw); has {
			keep := len(prefix.raw) - len(rest)
			stripped := len(line) - len(trimmed)
			if keep < stripped {
				if e, err := prefix.parseLine(line[stripped-keep:], loc); e != nil || err != nil {
					return e, err
				}
			}
		}
	}
	return parsePrefixed(trimmed, prefix, loc)
}

// looksLikeRecord reports whether a line that no prefix matched starts with a
// timestamp and holds a severity.
func looksLikeRecord(line string) bool {
	if _, _, _, ok := scanTimestamp(line); !ok {
		return false
	}
	word, _, ok := strings.Cut(line[len("2006-01-02 15:04:05"):], ":  ")
	if !ok {
		return false
	}
	_, ok = severityName(word[strings.LastIndexAny(word, " :])}>-|,;")+1:])
	return ok
}

// Allocate only for multiline fields. Keep a builder per field so
// alternating auxiliary labels never copy the accumulated text again.
func (s *TextScanner) appendLine(line string) {
	b := s.buffer()
	b.WriteByte('\n')
	b.WriteString(line)
}

// buffer returns the builder that collects the text of the open field.
func (s *TextScanner) buffer() *strings.Builder {
	if s.buffers == nil {
		s.buffers = make(map[*string]*strings.Builder)
	}
	b := s.buffers[s.field]
	if b == nil {
		b = new(strings.Builder)
		b.WriteString(*s.field)
		s.buffers[s.field] = b
	}
	return b
}

func (s *TextScanner) flush() {
	for field, b := range s.buffers {
		*field = b.String()
	}
	s.field = nil
	s.buffers = nil
}

func (s *TextScanner) fold(aux *Entry, lineLen int) (bool, error) {
	p := s.pending
	if p == nil || (s.physical != nil && s.pendingPhysical != s.currentPhysical) || p.Pid != aux.Pid || p.SessionID != aux.SessionID {
		return false, nil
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
		if s.recBytes+1+lineLen > maxRecord {
			return false, fmt.Errorf("line %d: text log entry starting at line %d exceeds maximum size", s.currentPhysical, s.pendingPhysical)
		}
		s.recBytes += 1 + lineLen
		s.field = nil
		p.FuncName, p.FileName, p.FileLineNum = parseLocation(aux.Message)
		return true, nil
	default:
		return false, nil
	}
	if s.recBytes+1+lineLen > maxRecord {
		return false, fmt.Errorf("line %d: text log entry starting at line %d exceeds maximum size", s.currentPhysical, s.pendingPhysical)
	}
	s.recBytes += 1 + lineLen
	s.field = field
	if *field == "" && s.buffers[field] == nil {
		*field = aux.Message
	} else {
		s.appendLine(aux.Message)
	}
	return true, nil
}

// Entry returns the entry read by the last successful Scan.
func (s *TextScanner) Entry() Entry {
	return s.entry
}

// Err returns the first error that stopped scanning, or nil at end of input.
func (s *TextScanner) Err() error {
	return s.err
}

// auxLabel is the English name of an auxiliary line's label and the
// number of spaces PostgreSQL writes after its colon.
type auxLabel struct {
	name   string
	spaces int
}

// maxLabel is the length of the longest severity or label with its colon.
var maxLabel = func() int {
	n := len("DEBUG1:")
	for word := range severityWords {
		n = max(n, len(word)+1)
	}
	for label := range auxLabels {
		n = max(n, len(label))
	}
	return n
}()

// Accept numbered DEBUG levels for compatibility.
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

// Require spacing after the colon to distinguish severity from application names like LOG.
func cutSeverity(s string) (severity, message string, ok bool) {
	// Bound the search: callers try many positions in lines of any length.
	i := strings.IndexByte(s[:min(len(s), maxLabel)], ':')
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

// hasExactSpacing reports whether the severity or label that starts s is
// followed by as many spaces as PostgreSQL writes.
func hasExactSpacing(s string) bool {
	word, rest, _ := strings.Cut(s, ":")
	spaces := 2
	if l, ok := auxLabels[word+":"]; ok {
		spaces = l.spaces
	}
	return strings.HasPrefix(rest, strings.Repeat(" ", spaces))
}

// Accept one space for compatibility with older logs.
func cutSpaces(rest string, n int) (string, bool) {
	if rest != "" && rest[0] != ' ' {
		return "", false
	}
	if m, ok := strings.CutPrefix(rest, strings.Repeat(" ", n)); ok {
		return m, true
	}
	return strings.TrimPrefix(rest, " "), true
}

// Split %t or %m at the zone boundary. parseLocalTime validates the values.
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

type prefixHead struct {
	remoteHost string
	remotePort uint16
	user       string
	database   string
	pid        int32
	tail       string
}

func cutPIDFrom(s string, off int) (before string, pid int32, after string, nextOff int, ok bool) {
	for off < len(s) {
		i := strings.Index(s[off:], ":[")
		if i < 0 {
			return "", 0, "", 0, false
		}
		i += off
		start := i + 2
		j := start
		for j < len(s) && j-start < 10 && s[j] >= '0' && s[j] <= '9' {
			j++
		}
		if j > start && j+1 < len(s) && s[j] == ']' && s[j+1] == ':' {
			if v, err := strconv.ParseInt(s[start:j], 10, 32); err == nil {
				return s[:i], int32(v), s[j+2:], i + 1, true
			}
		}
		off = i + 1
	}
	return "", 0, "", 0, false
}

// Split at "(port):" and the last @ to allow IPv6 addresses and @ in usernames.
func scanPrefixHead(s string) (prefixHead, bool) {
	h, _, ok := scanPrefixHeadFrom(s, 0)
	return h, ok
}

func scanPrefixHeadFrom(s string, off int) (h prefixHead, nextOff int, ok bool) {
	head, pid, tail, nextOff, ok := cutPIDFrom(s, off)
	if !ok {
		return prefixHead{}, 0, false
	}

	var remote, userDB string
	switch {
	case strings.HasPrefix(head, ":") && !strings.HasPrefix(head, "::"):
		// Empty %r (background process or no remote host); IPv6 starts with "::".
		remote, userDB = "", head[1:]
	case strings.HasPrefix(head, "[local]:"):
		// Unix socket connection with no port.
		remote, userDB = "[local]", head[len("[local]:"):]
	default:
		if i := strings.Index(head, "):"); i >= 0 {
			remote, userDB = head[:i+1], head[i+2:]
		} else if r, rest, ok := strings.Cut(head, ":"); ok {
			remote, userDB = r, rest
		} else {
			return prefixHead{}, nextOff, false
		}
	}

	at := strings.LastIndexByte(userDB, '@')
	if at < 0 {
		return prefixHead{}, nextOff, false
	}
	remoteHost, remotePort := parseConnectionFrom(remote)
	return prefixHead{
		remoteHost: remoteHost,
		remotePort: remotePort,
		user:       userDB[:at],
		database:   userDB[at+1:],
		pid:        pid,
		tail:       tail,
	}, nextOff, true
}

// Unrecognized prefixes return (nil, nil). Invalid timestamps return an error.
func parseTextLine(line string, loc *time.Location) (*Entry, error) {
	local, zone, end, ok := scanTimestamp(line)
	if !ok {
		return nil, nil
	}
	var entry *Entry
	if line[end] == ' ' {
		if rest, ok := strings.CutPrefix(line[end:], " ["); ok {
			if id, tail, ok := strings.Cut(rest, "] "); ok {
				if pid, err := strconv.ParseInt(id, 10, 32); err == nil && pid >= 0 {
					head := prefixHead{pid: int32(pid), tail: tail}
					entry = parseSimpleTail(head)
					if entry == nil {
						// %m [%p] %q%u@%d (user or database may contain spaces)
						for off, at := 0, -1; off < len(tail); {
							sp := strings.IndexByte(tail[off:], ' ')
							if sp < 0 {
								break
							}
							idx := off + sp
							// Search only the new part, to stay linear in long lines.
							if i := strings.LastIndexByte(tail[off:idx], '@'); i >= 0 {
								at = off + i
							}
							if at >= 0 {
								head.user, head.database, head.tail = tail[:at], tail[at+1:idx], tail[idx+1:]
								if entry = parseSimpleTail(head); entry != nil {
									break
								}
							}
							off = idx + 1
						}
					}
				}
			}
		}
	} else {
		rest := line[end+1:]
		// Names are at most 63 bytes, which bounds how many bracketed numbers can
		// come before the real process ID, and so the work on a long line.
		for off, tries := 0, 0; tries < 64; tries++ {
			head, nextOff, ok := scanPrefixHeadFrom(rest, off)
			if nextOff == 0 {
				break
			}
			off = nextOff
			if !ok {
				continue
			}
			entry = parseSimpleTail(head)
			if entry == nil {
				var sessionStart *[2]string
				entry, sessionStart = parseVerboseTail(head)
				if entry != nil && sessionStart != nil {
					t, err := parseLocalTime(sessionStart[0], sessionStart[1], loc)
					if err != nil {
						return nil, fmt.Errorf("session start time: %w", err)
					}
					entry.SessionStart = t
				}
			}
			if entry != nil {
				break
			}
		}
	}
	if entry == nil {
		for _, cp := range extraPrefixes {
			e, err := cp.parseLine(line, loc)
			if err != nil {
				return nil, err
			}
			if e != nil {
				return e, nil
			}
		}
		return nil, nil
	}
	normalizeTextEntry(entry)
	t, err := parseLocalTime(local, zone, loc)
	if err != nil {
		return nil, fmt.Errorf("log time: %w", err)
	}
	entry.Timestamp = t
	return entry, nil
}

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

// %q omits the application name for background processes. Names may contain colons.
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
	var txid uint32
	if txidStr := tail[:i]; txidStr != "" {
		v, err := strconv.ParseUint(txidStr, 10, 32)
		if err != nil {
			return nil, nil
		}
		txid = uint32(v)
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

func normalizeTextEntry(e *Entry) {
	for _, f := range []*string{&e.User, &e.Dbname, &e.ApplicationName} {
		if unknownFields[*f] {
			*f = ""
		}
	}
	// Verbose logs prefix messages with SQLSTATE.
	if isAuxiliary(e.ErrorSeverity) {
		return
	}
	if code, rest, ok := cutSQLState(e.Message); ok && (e.StateCode == "" || e.StateCode == code) {
		e.StateCode = code
		e.Message = rest
	}
}

func isAuxiliary(severity string) bool {
	switch severity {
	case "DETAIL", "HINT", "CONTEXT", "STATEMENT", "QUERY", "LOCATION", "BACKTRACE":
		return true
	}
	return false
}

// A digit distinguishes PostgreSQL SQLSTATE codes from words like AUDIT.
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

// PostgreSQL prints only one cursor position, preferring the client statement.
func finishTextEntry(e *Entry) {
	e.Backtrace = strings.TrimPrefix(e.Backtrace, "\n")
	if isAuxiliary(e.ErrorSeverity) {
		return
	}
	// PostgreSQL adds positions to errors, not to LOG lines, whose statement
	// text may happen to end like one.
	// Lock wait reports are the exception: a wait while a statement is
	// parsed has one.
	if e.ErrorSeverity == SeverityLog && !hasLockWaitPosition(e.Message) {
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

var lockWait = regexp.MustCompile(`^process \d+ (?:still waiting for|acquired|detected deadlock while waiting for|avoided deadlock for|failed to acquire) \S+ on [^\n]+ after \d+\.\d{3} ms$`)

func hasLockWaitPosition(message string) bool {
	rest, _, ok := cutPosition(message)
	return ok && lockWait.MatchString(rest)
}

// Strip a localized "at character N" suffix.
func cutPosition(message string) (rest string, pos int32, ok bool) {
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
		pos, err := strconv.ParseInt(digits, 10, 32)
		if err != nil {
			continue
		}
		return rest, int32(pos), true
	}
	return message, 0, false
}
