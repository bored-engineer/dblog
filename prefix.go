package pglog

import (
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// NewTextScannerWithPrefix returns a [TextScanner] configured for a custom
// PostgreSQL log_line_prefix string (for example,
// "%t [%p]: [%l-1] user=%u,db=%d,app=%a,client=%h ").
func NewTextScannerWithPrefix(r io.Reader, prefix string) (*TextScanner, error) {
	cp, err := compilePrefix(prefix)
	if err != nil {
		return nil, err
	}
	s := new(TextScanner)
	s.prefix = cp
	s.Reset(r)
	return s, nil
}

type prefixToken struct {
	literal string
	spec    byte // 0 for literal
	padded  bool
}

type compiledPrefix struct {
	raw    string
	full   []prefixToken // all tokens excluding %q
	bgOnly []prefixToken // tokens before %q (nil if no %q)
}

func compilePrefix(format string) (*compiledPrefix, error) {
	if format == "" {
		return nil, fmt.Errorf("empty log_line_prefix")
	}
	var full []prefixToken
	var bgOnly []prefixToken
	hasQ := false
	var lit strings.Builder
	flushLit := func() {
		if lit.Len() > 0 {
			full = append(full, prefixToken{literal: lit.String()})
			lit.Reset()
		}
	}
	for i := 0; i < len(format); i++ {
		if format[i] != '%' {
			lit.WriteByte(format[i])
			continue
		}
		i++
		if i >= len(format) {
			return nil, fmt.Errorf("log_line_prefix %q ends with incomplete %%", format)
		}
		if format[i] == '%' {
			lit.WriteByte('%')
			continue
		}
		padded := false
		if format[i] == '-' {
			padded = true
			i++
		}
		for i < len(format) && format[i] >= '0' && format[i] <= '9' {
			padded = true
			i++
		}
		if i >= len(format) {
			return nil, fmt.Errorf("log_line_prefix %q ends with incomplete padding", format)
		}
		spec := format[i]
		switch spec {
		case 'q':
			flushLit()
			if !hasQ {
				hasQ = true
				bgOnly = append([]prefixToken(nil), full...)
			}
		case 'a', 'b', 'c', 'd', 'e', 'h', 'i', 'l', 'm', 'n', 'p', 'P', 'Q', 'r', 's', 't', 'u', 'v', 'x':
			flushLit()
			full = append(full, prefixToken{spec: spec, padded: padded})
		default:
			return nil, fmt.Errorf("unsupported log_line_prefix escape %%%c", spec)
		}
	}
	flushLit()
	return &compiledPrefix{raw: format, full: full, bgOnly: bgOnly}, nil
}

// Built-in popular prefixes tried when the default fast-path formats do not match:
// pgBadger, Google Cloud SQL / AlloyDB, and Azure Database for PostgreSQL.
var extraPrefixes = mustCompilePrefixes(
	"%t [%p]: [%l-1] user=%u,db=%d,app=%a,client=%h ",
	"%m [%p]: [%l-1] user=%u,db=%d,app=%a,client=%h ",
	"%m [%p]: [%l-1] db=%d,user=%u ",
	"%t [%p]: [%l-1] db=%d,user=%u ",
	"%m-%c-%u-%d-%p-%l-",
	"%t-%c-",
)

func mustCompilePrefixes(formats ...string) []*compiledPrefix {
	out := make([]*compiledPrefix, 0, len(formats))
	for _, f := range formats {
		cp, err := compilePrefix(f)
		if err != nil {
			panic(err)
		}
		out = append(out, cp)
	}
	return out
}

type prefixMatch struct {
	vals     map[byte]string
	severity string
	message  string
}

func (cp *compiledPrefix) parseLine(line string, loc *time.Location) (*Entry, error) {
	m, ok := matchTokens(line, cp.full)
	if !ok && cp.bgOnly != nil {
		m, ok = matchTokens(line, cp.bgOnly)
	}
	if !ok {
		return nil, nil
	}
	e := &Entry{
		ErrorSeverity: m.severity,
		Message:       m.message,
	}
	if v, ok := m.vals['u']; ok {
		e.User = v
	}
	if v, ok := m.vals['d']; ok {
		e.Dbname = v
	}
	if v, ok := m.vals['a']; ok {
		e.ApplicationName = v
	}
	if v, ok := m.vals['b']; ok {
		e.BackendType = v
	}
	if v, ok := m.vals['i']; ok {
		e.PS = v
	}
	if v, ok := m.vals['e']; ok {
		e.StateCode = v
	}
	if v, ok := m.vals['c']; ok {
		e.SessionID = v
	}
	if v, ok := m.vals['v']; ok {
		e.VXID = v
	}
	if v, ok := m.vals['r']; ok && v != "" {
		e.RemoteHost, e.RemotePort = parseConnectionFrom(v)
	} else if v, ok := m.vals['h']; ok && v != "" {
		e.RemoteHost = v
	}
	if v, ok := m.vals['p']; ok && v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return nil, nil
		}
		e.Pid = n
	}
	if v, ok := m.vals['P']; ok && v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return nil, nil
		}
		e.LeaderPid = n
	}
	if v, ok := m.vals['l']; ok && v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return nil, nil
		}
		e.LineNum = n
	}
	if v, ok := m.vals['x']; ok && v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return nil, nil
		}
		e.TXID = n
	}
	if v, ok := m.vals['Q']; ok && v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return nil, nil
		}
		e.QueryID = n
	}
	if v, ok := m.vals['s']; ok && v != "" {
		t, err := timestampIn(v, loc)
		if err != nil {
			return nil, fmt.Errorf("session start time: %w", err)
		}
		e.SessionStart = t
	}
	switch {
	case m.vals['m'] != "":
		t, err := timestampIn(m.vals['m'], loc)
		if err != nil {
			return nil, fmt.Errorf("log time: %w", err)
		}
		e.Timestamp = t
	case m.vals['t'] != "":
		t, err := timestampIn(m.vals['t'], loc)
		if err != nil {
			return nil, fmt.Errorf("log time: %w", err)
		}
		e.Timestamp = t
	case m.vals['n'] != "":
		t, err := parseEpochMillis(m.vals['n'])
		if err != nil {
			return nil, fmt.Errorf("log time: %w", err)
		}
		e.Timestamp = t
	}
	normalizeTextEntry(e)
	return e, nil
}

func parseEpochMillis(s string) (time.Time, error) {
	secStr, msStr, ok := strings.Cut(s, ".")
	if !ok || len(msStr) != 3 {
		return time.Time{}, fmt.Errorf("invalid epoch timestamp")
	}
	sec, err := strconv.ParseInt(secStr, 10, 64)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid epoch timestamp")
	}
	ms, err := strconv.ParseInt(msStr, 10, 64)
	if err != nil || ms < 0 || ms > 999 {
		return time.Time{}, fmt.Errorf("invalid epoch timestamp")
	}
	t := time.Unix(sec, ms*int64(time.Millisecond)).UTC()
	if t.Year() < 1 || t.Year() > 9999 {
		return time.Time{}, fmt.Errorf("timestamp is out of range")
	}
	return t, nil
}

type matchState struct {
	line   string
	tokens []prefixToken
	vals   map[byte]string
	failed map[uint64]bool
	sev    string
	msg    string
}

func matchTokens(line string, tokens []prefixToken) (prefixMatch, bool) {
	st := matchState{
		line:   line,
		tokens: tokens,
		vals:   make(map[byte]string, len(tokens)),
		failed: make(map[uint64]bool),
	}
	if !st.match(0, 0) {
		return prefixMatch{}, false
	}
	return prefixMatch{vals: st.vals, severity: st.sev, message: st.msg}, true
}

func (st *matchState) match(ti, pos int) bool {
	if ti == len(st.tokens) {
		sev, msg, ok := cutSeverity(st.line[pos:])
		if !ok {
			return false
		}
		st.sev, st.msg = sev, msg
		return true
	}
	key := uint64(ti)<<32 | uint64(pos)
	if st.failed[key] {
		return false
	}
	tok := st.tokens[ti]
	if tok.spec == 0 {
		if !strings.HasPrefix(st.line[pos:], tok.literal) {
			st.failed[key] = true
			return false
		}
		if st.match(ti+1, pos+len(tok.literal)) {
			return true
		}
		st.failed[key] = true
		return false
	}

	// Optional leading padding spaces before a fixed-format field.
	p := pos
	if tok.padded {
		for p < len(st.line) && st.line[p] == ' ' {
			p++
		}
	}

	nextPos := func(end int) int {
		if tok.padded {
			for end < len(st.line) && st.line[end] == ' ' {
				end++
			}
		}
		return end
	}

	switch tok.spec {
	case 'm', 't', 's':
		// %s may be empty in some synthetic or early logs.
		if tok.spec == 's' && st.match(ti+1, pos) {
			st.vals[tok.spec] = ""
			return true
		}
		if local, zone, end, ok := scanPrefixTimestamp(st.line[p:], tok.spec == 'm', st.nextLit(ti)); ok {
			st.vals[tok.spec] = local + " " + zone
			if st.match(ti+1, nextPos(p+end)) {
				return true
			}
			delete(st.vals, tok.spec)
		}
	case 'n':
		if end, ok := scanEpochMillis(st.line[p:]); ok {
			st.vals[tok.spec] = st.line[p : p+end]
			if st.match(ti+1, nextPos(p+end)) {
				return true
			}
			delete(st.vals, tok.spec)
		}
	case 'p', 'P', 'l', 'x':
		if end := scanDigits(st.line[p:], 20); end > 0 {
			st.vals[tok.spec] = st.line[p : p+end]
			if st.match(ti+1, nextPos(p+end)) {
				return true
			}
			delete(st.vals, tok.spec)
		}
		if tok.spec != 'p' && st.match(ti+1, nextPos(p)) {
			st.vals[tok.spec] = ""
			return true
		}
	case 'Q':
		if end := scanSignedDigits(st.line[p:]); end > 0 {
			st.vals[tok.spec] = st.line[p : p+end]
			if st.match(ti+1, nextPos(p+end)) {
				return true
			}
			delete(st.vals, tok.spec)
		}
		if st.match(ti+1, nextPos(p)) {
			st.vals[tok.spec] = ""
			return true
		}
	case 'e':
		if len(st.line)-p >= 5 && isSQLState(st.line[p:p+5]) {
			st.vals[tok.spec] = st.line[p : p+5]
			if st.match(ti+1, nextPos(p+5)) {
				return true
			}
			delete(st.vals, tok.spec)
		}
		if st.match(ti+1, nextPos(p)) {
			st.vals[tok.spec] = ""
			return true
		}
	case 'c':
		if end, ok := scanSessionID(st.line[p:]); ok {
			st.vals[tok.spec] = st.line[p : p+end]
			if st.match(ti+1, nextPos(p+end)) {
				return true
			}
			delete(st.vals, tok.spec)
		}
		if st.match(ti+1, nextPos(p)) {
			st.vals[tok.spec] = ""
			return true
		}
	case 'v':
		if end, ok := scanVXID(st.line[p:]); ok {
			st.vals[tok.spec] = st.line[p : p+end]
			if st.match(ti+1, nextPos(p+end)) {
				return true
			}
			delete(st.vals, tok.spec)
		}
		if st.match(ti+1, nextPos(p)) {
			st.vals[tok.spec] = ""
			return true
		}
	case 'r':
		// %r is host(port), [local], or empty. Prefer matching a port-suffixed
		// host (handles IPv6 like ::1(60939) when the delimiter is ':'), then
		// [local], then any delimiter-bounded value.
		next := st.nextLit(ti)
		if next != "" {
			// 1. host(port) followed by next literal
			for off := pos; ; {
				idx := strings.Index(st.line[off:], ")"+next)
				if idx < 0 {
					break
				}
				end := off + idx + 1
				val := st.line[pos:end]
				if tok.padded {
					val = strings.TrimSpace(val)
				}
				if _, port := parseConnectionFrom(val); port > 0 {
					st.vals[tok.spec] = val
					if st.match(ti+1, end) {
						return true
					}
					delete(st.vals, tok.spec)
				}
				off = end
			}
			// 2. [local] or empty or host without port
			for off := pos; ; {
				idx := strings.Index(st.line[off:], next)
				if idx < 0 {
					break
				}
				end := off + idx
				val := st.line[pos:end]
				if tok.padded {
					val = strings.TrimSpace(val)
				}
				st.vals[tok.spec] = val
				if st.match(ti+1, end) {
					return true
				}
				delete(st.vals, tok.spec)
				off = end + 1
			}
		} else {
			if st.match(ti+1, pos) {
				st.vals[tok.spec] = ""
				return true
			}
		}
	default:
		// Free-form text fields: %u, %d, %a, %h, %b, %i.
		next := st.nextLit(ti)
		if next != "" {
			// Collect candidate delimiter positions. For %u followed by "@", try
			// rightmost first so email usernames like alice@example.com@db split
			// at the last "@".
			var ends []int
			for off := pos; ; {
				idx := strings.Index(st.line[off:], next)
				if idx < 0 {
					break
				}
				end := off + idx
				ends = append(ends, end)
				off = end + 1
			}
			if tok.spec == 'u' && next == "@" {
				for l, r := 0, len(ends)-1; l < r; l, r = l+1, r-1 {
					ends[l], ends[r] = ends[r], ends[l]
				}
			}
			for _, end := range ends {
				val := st.line[pos:end]
				if tok.padded {
					val = strings.TrimSpace(val)
				}
				st.vals[tok.spec] = val
				if st.match(ti+1, end) {
					return true
				}
				delete(st.vals, tok.spec)
			}
		} else {
			// Last token before severity (or adjacent escapes with no literal delimiter).
			if st.match(ti+1, pos) {
				st.vals[tok.spec] = ""
				return true
			}
			for end := pos + 1; end <= len(st.line); end++ {
				val := st.line[pos:end]
				if tok.padded {
					val = strings.TrimSpace(val)
				}
				st.vals[tok.spec] = val
				if st.match(ti+1, end) {
					return true
				}
				delete(st.vals, tok.spec)
			}
		}
	}
	st.failed[key] = true
	return false
}

func (st *matchState) nextLit(ti int) string {
	if ti+1 < len(st.tokens) && st.tokens[ti+1].spec == 0 {
		return st.tokens[ti+1].literal
	}
	return ""
}

// scanPrefixTimestamp scans a PostgreSQL %m, %t, or %s timestamp, stopping
// before the next literal delimiter (or space/colon if none).
func scanPrefixTimestamp(s string, wantMillis bool, stop string) (local, zone string, end int, ok bool) {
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
	} else if wantMillis {
		return "", "", 0, false
	}
	if i >= len(s) || s[i] != ' ' {
		return "", "", 0, false
	}
	local = s[:i]
	i++
	zoneStart := i
	// Zone abbreviations never contain whitespace or colons; also stop before a literal delimiter
	// such as '-' in Azure's "%m-%c-..." unless it is the leading sign of a numeric offset.
	for i < len(s) {
		c := s[i]
		if c == ' ' || c == ':' {
			break
		}
		if stop != "" && i > zoneStart && strings.HasPrefix(s[i:], stop) {
			break
		}
		i++
	}
	if i == zoneStart {
		return "", "", 0, false
	}
	return local, s[zoneStart:i], i, true
}

func scanEpochMillis(s string) (int, bool) {
	i := 0
	for i < len(s) && i < 15 && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i == 0 || i+4 > len(s) || s[i] != '.' {
		return 0, false
	}
	for j := 1; j <= 3; j++ {
		if s[i+j] < '0' || s[i+j] > '9' {
			return 0, false
		}
	}
	return i + 4, true
}

func scanDigits(s string, maxLen int) int {
	i := 0
	for i < len(s) && i < maxLen && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return i
}

func scanSignedDigits(s string) int {
	i := 0
	if i < len(s) && s[i] == '-' {
		i++
	}
	start := i
	for i < len(s) && i-start < 20 && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i == start {
		return 0
	}
	return i
}

func isSQLState(s string) bool {
	if len(s) != 5 {
		return false
	}
	for i := range 5 {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z')) {
			return false
		}
	}
	return true
}

func scanSessionID(s string) (int, bool) {
	i := 0
	for i < len(s) && i < 16 && isHex(s[i]) {
		i++
	}
	if i == 0 || i >= len(s) || s[i] != '.' {
		return 0, false
	}
	i++
	start := i
	for i < len(s) && i-start < 16 && isHex(s[i]) {
		i++
	}
	if i == start {
		return 0, false
	}
	return i, true
}

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func scanVXID(s string) (int, bool) {
	i := 0
	if i < len(s) && s[i] == '-' {
		i++
	}
	start := i
	for i < len(s) && i-start < 10 && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i == start || i >= len(s) || s[i] != '/' {
		return 0, false
	}
	i++
	start = i
	for i < len(s) && i-start < 10 && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i == start {
		return 0, false
	}
	return i, true
}
