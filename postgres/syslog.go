package postgres

import (
	"bufio"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// SyslogScanner reads PostgreSQL entries from a syslog file, written with
// log_destination = 'syslog'. It joins the pieces PostgreSQL splits entries
// into, even when those of several processes are interleaved, and parses the
// result like a [TextScanner].
//
// The log_line_prefix must include a timestamp, as the syslog one has no year,
// and syslog_sequence_numbers must be on, which is the default. Lines of other
// programs are skipped.
type SyslogScanner struct {
	// Location resolves named zone abbreviations.
	Location *time.Location
	// SkipInvalid is like [TextScanner.SkipInvalid].
	SkipInvalid bool
	text        *TextScanner
	src         *syslogReader
}

var _ Scanner = (*SyslogScanner)(nil)

// NewSyslogScanner returns a [SyslogScanner] that detects the same
// log_line_prefix settings as [NewTextScanner].
func NewSyslogScanner(r io.Reader) *SyslogScanner {
	s := &SyslogScanner{text: new(TextScanner)}
	s.Reset(r)
	return s
}

// NewSyslogScannerWithPrefix returns a [SyslogScanner] for a custom
// log_line_prefix.
func NewSyslogScannerWithPrefix(r io.Reader, prefix string) (*SyslogScanner, error) {
	text, err := NewTextScannerWithPrefix(strings.NewReader(""), prefix)
	if err != nil {
		return nil, err
	}
	s := &SyslogScanner{text: text}
	s.Reset(r)
	return s, nil
}

// Reset discards buffered data and starts reading from r.
func (s *SyslogScanner) Reset(r io.Reader) {
	s.src = &syslogReader{
		lines:  bufio.NewReaderSize(stripPreamble(r), 64*1024),
		prefix: s.text.prefix,
		open:   make(map[string]*syslogGroup),
	}
	s.text.resetRaw(s.src)
	s.text.physical = s.src.physical
}

// Scan advances to the next entry and reports whether one was read.
func (s *SyslogScanner) Scan() bool {
	s.text.Location, s.text.SkipInvalid = s.Location, s.SkipInvalid
	s.src.skipInvalid = s.SkipInvalid
	return s.text.Scan()
}

// Entry returns the entry read by the last successful Scan.
func (s *SyslogScanner) Entry() Entry { return s.text.Entry() }

// Err returns the first error that stopped scanning, or nil at end of input.
func (s *SyslogScanner) Err() error { return s.text.Err() }

// Line returns the one-based first physical line of the current entry.
func (s *SyslogScanner) Line() int64 { return s.text.Line() }

// Skipped counts lines that are not part of a PostgreSQL entry.
func (s *SyslogScanner) Skipped() int64 { return s.src.skipped + s.text.Skipped() }

// Mismatched is like [TextScanner.Mismatched].
func (s *SyslogScanner) Mismatched() int64 { return s.text.Mismatched() }

// syslogLine matches an RFC 3164 or RFC 3339 BSD file line: the time, the host
// and sometimes a priority, the program and its process ID, and PostgreSQL's
// "[sequence-chunk]".
var syslogLine = regexp.MustCompile(`^(?:<\d{1,3}>)?(?:[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+) ((?:\S+ ){0,2}[^\s\[\]]+\[\d+\]): \[(\d+)(?:-(\d+))?\] `)

// syslogLine5424 matches an RFC 5424 syslog line: <PRI>1 TIMESTAMP HOST APP PID MSGID SD [BOM][seq-chunk].
var syslogLine5424 = regexp.MustCompile(`^<\d{1,3}>1 \d{4}-\d\d-\d\dT\S+ (\S+ \S+ \d+) \S+ (?:-|(?:\[(?:\\.|[^\]\\])*\])+) (?:\x{feff})?\[(\d+)(?:-(\d+))?\] `)

func matchSyslogLine(line string) []int {
	if m := syslogLine.FindStringSubmatchIndex(line); m != nil {
		return m
	}
	return syslogLine5424.FindStringSubmatchIndex(line)
}

// syslogWindow is how many lines an entry may be interleaved with before it is
// taken to be complete.
const syslogWindow = 1000

type syslogGroup struct {
	key, seq    string
	first, last int64
	text        strings.Builder
	closed      bool
	chunks      int64
	discarded   bool
	escaped     bool
}

// Even a short message can retain a long hostname or sequence string.
func (g *syslogGroup) size() int { return len(g.key) + len(g.seq) + g.text.Len() }

type lineMark struct{ out, physical int64 }

// syslogReader yields the entries of a syslog file as a stderr log.
type syslogReader struct {
	lines       *bufio.Reader
	lineBuf     []byte
	prefix      *compiledPrefix
	skipInvalid bool
	line        int64
	skipped     int64
	open        map[string]*syslogGroup
	queue       []*syslogGroup
	buffered    int
	out         string
	outLine     int64
	marks       []lineMark
	// escaped is set once a chunk shows that the daemon writes control
	// characters as "#ooo", as rsyslog does.
	escaped bool
	err     error
}

func (r *syslogReader) Read(p []byte) (int, error) {
	for r.out == "" {
		// A long-running group can keep the queue head open indefinitely
		// while complete messages accumulate behind it.
		if len(r.queue) > 0 && r.err == nil && !r.queue[0].closed && (r.buffered > 2*maxRecord || len(r.queue) > 2*syslogWindow) {
			g := r.queue[0]
			r.discard(g)
			if !r.skipInvalid {
				r.err = fmt.Errorf("line %d: too many interleaved syslog messages since line %d", r.line, g.first)
			}
		}
		if r.err != nil && r.err != io.EOF {
			return 0, r.err
		}
		if len(r.queue) > 0 && (r.queue[0].closed || r.err == io.EOF || r.line-r.queue[0].last > syslogWindow) {
			g := r.queue[0]
			r.queue[0] = nil
			r.queue = r.queue[1:]
			if r.open[g.key] == g {
				delete(r.open, g.key)
			}
			if g.discarded {
				continue
			}
			r.buffered -= g.size()
			r.out = g.text.String() + "\n"
			r.marks = append(r.marks, lineMark{r.outLine + 1, g.first})
			r.outLine += int64(strings.Count(r.out, "\n"))
			continue
		}
		if r.err != nil {
			return 0, r.err
		}
		r.readLine()
	}
	n := copy(p, r.out)
	r.out = r.out[n:]
	return n, nil
}

func (r *syslogReader) readLine() {
	raw, err := readLine(r.lines, &r.lineBuf, true)
	line := string(raw)
	oversized := err == errLineTooLong && r.skipInvalid
	if err != nil && !oversized {
		if err != io.EOF {
			err = fmt.Errorf("line %d: %w", r.line+1, err)
		}
		r.err = err
		return
	}
	r.line++
	m := matchSyslogLine(line)
	if m == nil {
		r.skipped++
		return
	}
	key, seq, chunk, text := line[m[2]:m[3]], line[m[4]:m[5]], "1", line[m[1]:]
	if m[6] >= 0 {
		chunk = line[m[6]:m[7]]
	}
	g := r.open[key]
	if g != nil && !g.closed && g.seq == seq && chunk == "1" {
		r.discard(g)
		r.skipped++
		if !r.skipInvalid {
			r.err = fmt.Errorf("line %d: duplicate first syslog chunk for entry starting at line %d", r.line, g.first)
		}
		return
	}
	if oversized {
		if g != nil && chunk != "1" && g.seq == seq {
			r.discard(g)
		}
		r.skipped++
		return
	}
	// PostgreSQL ends every entry with a newline and numbers the chunks it
	// splits there, so one without a number has syslog_split_messages off.
	if m[6] < 0 {
		text = r.unescapeNewlines(text)
	}
	if chunk == "1" {
		if strings.HasPrefix(text, "#011") {
			r.escaped = true
		}
		if r.escaped {
			text = unescapeSyslog(text)
		}
		if g != nil {
			g.closed = true
		}
		// The substrings otherwise retain the entire first line until
		// the group is retired, including after discard.
		key, seq = strings.Clone(key), strings.Clone(seq)
		g = &syslogGroup{key: key, seq: seq, first: r.line, last: r.line, chunks: 1, closed: m[6] < 0, escaped: r.escaped}
		g.text.WriteString(text)
		r.buffered += g.size()
		r.open[key] = g
		r.queue = append(r.queue, g)
		return
	}
	if g == nil || g.closed || g.seq != seq {
		// The start of this entry is in an earlier file.
		r.skipped++
		return
	}
	// Never splice across a missing, duplicated or reordered chunk.
	if chunk != strconv.FormatInt(g.chunks+1, 10) {
		r.discard(g)
		if !r.skipInvalid {
			r.err = fmt.Errorf("line %d: expected syslog chunk %d for entry starting at line %d", r.line, g.chunks+1, g.first)
			return
		}
		r.skipped++
		return
	}
	g.last = r.line
	g.chunks++
	// Only an accepted continuation can establish escaping. A leading
	// escaped tab may be the first evidence for earlier chunks as well.
	escaped := r.escaped || strings.HasPrefix(text, "#011")
	if escaped {
		if !g.escaped {
			prev := unescapeSyslog(g.text.String())
			if len(prev) < g.text.Len() {
				r.buffered += len(prev) - g.text.Len()
				g.text.Reset()
				g.text.WriteString(prev)
			}
			g.escaped = true
		}
		text = unescapeSyslog(text)
	}
	// PostgreSQL splits at newlines and within long lines.
	newline := strings.HasPrefix(text, "\t") || r.startsRecord(text)
	size := g.text.Len() + len(text)
	if newline {
		size++
	}
	if size > maxRecord {
		r.discard(g)
		if !r.skipInvalid {
			r.err = fmt.Errorf("line %d: syslog entry starting at line %d exceeds maximum size", r.line, g.first)
			return
		}
		return
	}
	r.escaped = escaped
	r.buffered += size - g.text.Len()
	if newline {
		g.text.WriteByte('\n')
	}
	g.text.WriteString(text)
}

func (r *syslogReader) discard(g *syslogGroup) {
	r.skipped += g.chunks
	g.closed, g.discarded = true, true
	r.buffered -= g.size()
	g.text.Reset()
	delete(r.open, g.key)
	g.key, g.seq = "", ""
}

func (r *syslogReader) startsRecord(text string) bool {
	e, err := parsePrefixed(text, r.prefix, nil)
	return e != nil || err != nil
}

// physical is called in input order. Retire old marks even when every
// line is unrecognized, otherwise they accumulate until a successful Scan.
func (r *syslogReader) physical(out int64) int64 {
	for len(r.marks) > 1 && r.marks[1].out <= out {
		r.marks = r.marks[1:]
	}
	if len(r.marks) == 0 || r.marks[0].out > out {
		return out
	}
	return r.marks[0].physical
}

// unescapeNewlines decodes each "#012" that PostgreSQL can have written as a
// newline: before a tab, before a line with its own prefix, or at the end.
func (r *syslogReader) unescapeNewlines(text string) string {
	line, rest, ok := strings.Cut(text, "#012")
	if !ok {
		return text
	}
	var b strings.Builder
	b.WriteString(line)
	for ok {
		line, rest, ok = strings.Cut(rest, "#012")
		switch {
		case line == "" && !ok:
			r.escaped = true
		case strings.HasPrefix(line, "#011"), r.startsRecord(line):
			r.escaped = true
			b.WriteByte('\n')
			b.WriteString(line)
		default:
			b.WriteString("#012")
			b.WriteString(line)
		}
	}
	return b.String()
}

// unescapeSyslog decodes "#ooo" escapes of control characters other than
// newlines, which never occur within a chunk.
func unescapeSyslog(s string) string {
	if !strings.Contains(s, "#") {
		return s
	}
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '#' && i+3 < len(s) && s[i+1] >= '0' && s[i+1] <= '1' && isOctal(s[i+2]) && isOctal(s[i+3]) {
			if c := (s[i+1]-'0')<<6 | (s[i+2]-'0')<<3 | (s[i+3] - '0'); c < 0x20 && c != '\n' || c == 0x7f {
				b = append(b, c)
				i += 3
				continue
			}
		}
		b = append(b, s[i])
	}
	return string(b)
}

func isOctal(c byte) bool { return c >= '0' && c <= '7' }
