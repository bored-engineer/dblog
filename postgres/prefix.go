package postgres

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
				// A leading %q gives background processes an empty prefix.
				bgOnly = append([]prefixToken{}, full...)
			}
		case 'a', 'b', 'c', 'd', 'e', 'h', 'i', 'l', 'L', 'm', 'n', 'p', 'P', 'Q', 'r', 's', 't', 'u', 'v', 'x':
			flushLit()
			full = append(full, prefixToken{spec: spec, padded: padded})
		default:
			return nil, fmt.Errorf("unsupported log_line_prefix escape %%%c", spec)
		}
	}
	flushLit()
	return &compiledPrefix{raw: format, full: full, bgOnly: bgOnly}, nil
}

// pgBadger, Cloud SQL / AlloyDB, and Azure Database for PostgreSQL prefixes.
var extraPrefixes = mustCompilePrefixes(
	"%t [%p]: [%l-1] %quser=%u,db=%d,app=%a,client=%h ",
	"%m [%p]: [%l-1] %quser=%u,db=%d,app=%a,client=%h ",
	"%t [%p]: %quser=%u,db=%d,app=%a,client=%h ",
	"%m [%p]: %quser=%u,db=%d,app=%a,client=%h ",
	"%m [%p]: [%l-1] %qdb=%d,user=%u ",
	"%t [%p]: [%l-1] %qdb=%d,user=%u ",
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
	// at is where the severity starts in the line.
	at int
}

func (cp *compiledPrefix) parseLine(line string, loc *time.Location) (*Entry, error) {
	m, ok := matchTokens(line, cp.full)
	if cp.bgOnly != nil {
		// A background process's message can quote another server's error, whose
		// severity the full prefix would find by reading the start of the line
		// as a name. An application may be called LOG, so an earlier severity
		// only counts with the exact spacing PostgreSQL writes.
		if bg, bgOK := matchTokens(line, cp.bgOnly); bgOK && (!ok || bg.at < m.at && hasExactSpacing(line[bg.at:])) {
			m, ok = bg, true
		}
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
	// Background processes print "[none]" for %L.
	if v, ok := m.vals['L']; ok && v != "[none]" {
		e.LocalHost = v
	}
	if v, ok := m.vals['p']; ok && v != "" {
		n, err := strconv.ParseInt(v, 10, 32)
		if err != nil || n < 0 {
			return nil, nil
		}
		e.Pid = int32(n)
	} else if _, pid, ok := strings.Cut(e.SessionID, "."); ok {
		// %c is the session start time and process ID in hexadecimal.
		if n, err := strconv.ParseInt(pid, 16, 32); err == nil {
			e.Pid = int32(n)
		}
	}
	if v, ok := m.vals['P']; ok && v != "" {
		n, err := strconv.ParseInt(v, 10, 32)
		if err != nil || n < 0 {
			return nil, nil
		}
		e.LeaderPid = int32(n)
	}
	if v, ok := m.vals['l']; ok && v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return nil, nil
		}
		e.LineNum = n
	}
	if v, ok := m.vals['x']; ok && v != "" {
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return nil, nil
		}
		e.TXID = uint32(n)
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
	// failedFrom holds, for each free-text token, the lowest position it failed
	// to match at. Every end at or after it is known to fail too, so no end is
	// tried twice and matching stays linear in the length of the line.
	failedFrom []int
	sev        string
	msg        string
	at         int
}

func matchTokens(line string, tokens []prefixToken) (prefixMatch, bool) {
	st := matchState{
		line:   line,
		tokens: tokens,
		vals:   make(map[byte]string, len(tokens)),
		failed: make(map[uint64]bool),
	}
	st.failedFrom = make([]int, len(tokens))
	for i := range st.failedFrom {
		st.failedFrom[i] = len(line) + 1
	}
	if !st.match(0, 0) {
		return prefixMatch{}, false
	}
	return prefixMatch{vals: st.vals, severity: st.sev, message: st.msg, at: st.at}, true
}

func (st *matchState) match(ti, pos int) bool {
	if ti == len(st.tokens) {
		sev, msg, ok := cutSeverity(st.line[pos:])
		if !ok {
			return false
		}
		st.sev, st.msg, st.at = sev, msg, pos
		return true
	}
	key := uint64(ti)<<32 | uint64(pos)
	if pos >= st.failedFrom[ti] || st.failed[key] {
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

	p := pos
	if tok.padded {
		for p < len(st.line) && st.line[p] == ' ' {
			p++
		}
	}

	matchAfter := func(end int) bool {
		if !tok.padded {
			return st.match(ti+1, end)
		}
		maxEnd := end
		for maxEnd < len(st.line) && st.line[maxEnd] == ' ' {
			maxEnd++
		}
		for cur := maxEnd; cur >= end; cur-- {
			if st.match(ti+1, cur) {
				return true
			}
		}
		return false
	}

	matchEmpty := func() bool {
		for cur := p; cur >= pos; cur-- {
			if st.match(ti+1, cur) {
				st.vals[tok.spec] = ""
				return true
			}
		}
		return false
	}

	switch tok.spec {
	case 'm', 't', 's':
		if local, zone, end, ok := scanPrefixTimestamp(st.line[p:], tok.spec == 'm', st.nextLit(ti)); ok {
			st.vals[tok.spec] = local + " " + zone
			if matchAfter(p + end) {
				return true
			}
			delete(st.vals, tok.spec)
		}
		// %s may be empty in some synthetic or early logs.
		if tok.spec == 's' && matchEmpty() {
			return true
		}
	case 'n':
		if end, ok := scanEpochMillis(st.line[p:]); ok {
			st.vals[tok.spec] = st.line[p : p+end]
			if matchAfter(p + end) {
				return true
			}
			delete(st.vals, tok.spec)
		}
	case 'p', 'P', 'l', 'x':
		if end := scanDigits(st.line[p:], 20); end > 0 {
			st.vals[tok.spec] = st.line[p : p+end]
			if matchAfter(p + end) {
				return true
			}
			delete(st.vals, tok.spec)
		}
		if tok.spec != 'p' && matchEmpty() {
			return true
		}
	case 'Q':
		if end := scanSignedDigits(st.line[p:]); end > 0 {
			st.vals[tok.spec] = st.line[p : p+end]
			if matchAfter(p + end) {
				return true
			}
			delete(st.vals, tok.spec)
		}
		if matchEmpty() {
			return true
		}
	case 'e':
		if len(st.line)-p >= 5 && isSQLState(st.line[p:p+5]) {
			st.vals[tok.spec] = st.line[p : p+5]
			if matchAfter(p + 5) {
				return true
			}
			delete(st.vals, tok.spec)
		}
		if matchEmpty() {
			return true
		}
	case 'c':
		if end, ok := scanSessionID(st.line[p:]); ok {
			st.vals[tok.spec] = st.line[p : p+end]
			if matchAfter(p + end) {
				return true
			}
			delete(st.vals, tok.spec)
		}
		if matchEmpty() {
			return true
		}
	case 'v':
		if end, ok := scanVXID(st.line[p:]); ok {
			st.vals[tok.spec] = st.line[p : p+end]
			if matchAfter(p + end) {
				return true
			}
			delete(st.vals, tok.spec)
		}
		if matchEmpty() {
			return true
		}
	case 'r':
		// Match host(port) first so IPv6 addresses like ::1(60939) work when the
		// delimiter is ':', including when %r is padded with spaces.
		limit := st.failedFrom[ti]
		// A remote address cannot extend through whitespace into the SQL.
		// Only consider the first closing parenthesis in the address.
		if i := strings.IndexAny(st.line[p:], ") \t"); i >= 0 && st.line[p+i] == ')' {
			end := p + i + 1
			val := st.line[p:end]
			if _, port := parseConnectionFrom(val); port > 0 {
				st.vals[tok.spec] = val
				if matchAfter(end) {
					return true
				}
				delete(st.vals, tok.spec)
			}
		}
		if st.matchText(ti, pos, tok) {
			return true
		}
		st.failedFrom[ti] = min(limit, pos)
	default:
		if st.matchText(ti, pos, tok) {
			return true
		}
		st.failedFrom[ti] = min(st.failedFrom[ti], pos)
	}
	st.failed[key] = true
	return false
}

// matchText matches a token whose value may be any text, trying every place
// it could end.
func (st *matchState) matchText(ti, pos int, tok prefixToken) bool {
	try := func(end int) bool {
		if !st.match(ti+1, end) {
			return false
		}
		val := st.line[pos:end]
		if tok.padded {
			val = strings.TrimSpace(val)
		}
		// For %u@%d, prefer the last @ within the matched names.
		// Searching from the end of the whole line can consume SQL when
		// the message itself contains an address followed by a severity.
		if tok.spec == 'u' && st.nextLit(ti) == "@" && ti+2 < len(st.tokens) && st.tokens[ti+2].spec == 'd' {
			db := st.vals['d']
			if i := strings.LastIndexByte(db, '@'); i >= 0 {
				val += "@" + db[:i]
				st.vals['d'] = db[i+1:]
			}
		}
		st.vals[tok.spec] = val
		return true
	}
	limit := st.failedFrom[ti]
	next := st.nextLit(ti)
	if next == "" {
		for end := pos; end <= len(st.line) && end < limit; end++ {
			if try(end) {
				return true
			}
		}
		return false
	}
	for off := pos; off <= len(st.line); {
		i := strings.Index(st.line[off:], next)
		if i < 0 || off+i >= limit {
			return false
		}
		if try(off + i) {
			return true
		}
		off += i + 1
	}
	return false
}

func (st *matchState) nextLit(ti int) string {
	if ti+1 < len(st.tokens) && st.tokens[ti+1].spec == 0 {
		return st.tokens[ti+1].literal
	}
	return ""
}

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
