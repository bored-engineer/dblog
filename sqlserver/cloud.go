package sqlserver

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/bored-engineer/dblog/internal/cloudlog"
)

// CloudScanner reads SQL Server error and agent log records from the envelopes
// of a cloud log service:
//
//   - [NewCloudWatchScanner] for Amazon CloudWatch Logs (ErrorLog, AgentLog)
//   - [NewCloudLoggingScanner] for Google Cloud Logging (ErrorLog, AgentLog)
//   - [NewAzureMonitorScanner] for Azure Monitor (ErrorLog)
//
// JSON envelopes can follow one another, with or without newlines, or be
// elements of an array.
//
// An error record and its paired "Error: N, Severity: S, State: T." header can
// span multiple events, so export logs oldest first. Logs of different servers
// can be interleaved.
type CloudScanner struct {
	// SkipInvalid skips and counts malformed events instead of stopping.
	SkipInvalid bool
	// Location is like [Scanner.Location].
	Location *time.Location

	cloudQueue[Entry]
	stream  string
	streams []*cloudStream
	lineBuf []byte
}

// CloudAuditScanner reads SQL Server audit events from Azure Monitor diagnostic
// exports ([NewAzureMonitorAuditScanner]).
type CloudAuditScanner struct {
	// SkipInvalid skips and counts malformed events instead of stopping.
	SkipInvalid bool
	// KeepRaw retains the original record JSON in AuditEntry.Raw.
	KeepRaw bool
	// Location is like [AuditScanner.Location].
	Location *time.Location

	cloudQueue[AuditEntry]
	decode func(*CloudAuditScanner, *cloudlog.Record) (bool, error)
}

type cloudResult[E any] struct {
	entry E
	line  int64
}

type cloudQueue[E any] struct {
	service *cloudlog.Service
	reader  *cloudlog.Reader
	ready   []cloudResult[E]
	current cloudResult[E]
	skipped int64
	// otherLogs is the part of skipped that is another log's.
	otherLogs int64
	done      bool
	failure   error
	err       error
}

func (q *cloudQueue[E]) reset(r io.Reader) {
	*q = cloudQueue[E]{service: q.service, reader: cloudlog.NewReader(r, q.service, maxRecord)}
}

// Entry returns the entry read by the last successful Scan.
func (q *cloudQueue[E]) Entry() E { return q.current.entry }

// Err returns the first error that stopped scanning, or nil at end of input.
func (q *cloudQueue[E]) Err() error { return q.err }

// Line returns the one-based physical line where the current entry starts.
func (q *cloudQueue[E]) Line() int64 { return q.current.line }

// OtherLogs counts the skipped records that belong to another log.
func (q *cloudQueue[E]) OtherLogs() int64 { return q.otherLogs }

// Skipped counts records of other logs, unrecognized lines, and any malformed
// records SkipInvalid has dropped.
func (q *cloudQueue[E]) Skipped() int64 { return q.skipped + q.reader.Skipped() }

func (q *cloudQueue[E]) push(e E, line int64) {
	q.ready = append(q.ready, cloudResult[E]{e, line})
}

func (q *cloudQueue[E]) scan(skipInvalid bool, decode func(*cloudlog.Record) (bool, error), flush func() error) bool {
	for len(q.ready) == 0 {
		if q.done {
			q.err = q.failure
			return false
		}
		rec, err := q.reader.Next()
		if err == io.EOF {
			q.done, q.failure = true, flush()
			continue
		}
		ok := false
		if err == nil {
			if ok, err = decode(rec); err != nil {
				err = rec.Wrap(err)
			}
		}
		if err != nil {
			flushErr := flush()
			if skipInvalid {
				if err = q.reader.Recover(); err == nil {
					err = flushErr
				}
			}
			if err != nil {
				q.done, q.failure = true, err
				continue
			}
		}
		if !ok {
			q.skipped++
		}
	}
	q.current = q.ready[0]
	q.ready[0] = cloudResult[E]{}
	q.ready = q.ready[1:]
	return true
}

func newCloudScanner(r io.Reader, service *cloudlog.Service, stream string) *CloudScanner {
	s := &CloudScanner{stream: stream}
	s.service = service
	s.Reset(r)
	return s
}

// Reset discards buffered data and starts reading from r.
func (s *CloudScanner) Reset(r io.Reader) {
	s.reset(r)
	s.streams = nil
	switch s.stream {
	case ErrorLog, AgentLog:
	default:
		s.done, s.failure = true, fmt.Errorf("unsupported SQL Server stream %q", s.stream)
	}
}

// Scan advances to the next record and reports whether one was read.
func (s *CloudScanner) Scan() bool {
	return s.scan(s.SkipInvalid, s.decode, s.flushAll)
}

func (s *CloudScanner) decode(rec *cloudlog.Record) (bool, error) {
	if s.service == cloudlog.AzureMonitor {
		return s.addAzureError(rec)
	}
	if !rec.HasText {
		return false, nil
	}
	if otherLog(rec.Log, s.stream) {
		s.otherLogs++
		return false, nil
	}
	return true, s.addText(rec)
}

// auditLog names the audit log for otherLog. It is not a Scanner stream.
const auditLog = "audit"

// otherLog reports whether name is the CloudWatch log group or Cloud Logging
// log ID of a stream other than the wanted one.
func otherLog(name, want string) bool {
	stream, ok := map[string]string{
		// CloudWatch log groups: /aws/rds/instance/NAME/error and /agent.
		"error": ErrorLog, "agent": AgentLog, "sqlaudit": auditLog,
		// Cloud Logging log IDs: cloudsql.googleapis.com/sqlserver.err and /sqlagent.out.
		"sqlserver.err": ErrorLog, "sqlagent.out": AgentLog,
	}[name]
	return ok && stream != want
}

type cloudStream struct {
	key        string
	scan       *Scanner
	text       strings.Builder
	repaired   bool
	hasHead    bool
	openHeader bool // last record in text is an unfolded single-line "Error: N, Severity: S, State: T." header
	lines      int64
	marks      []cloudMark
	openGraph  string // ProcessInfo of the deadlock graph being buffered
	graphStart time.Time
}

type cloudMark struct {
	out, physical int64
	each          bool
	source        *cloudlog.Source
}

func (c *cloudStream) physical(line int64) (int64, *cloudlog.Source) {
	i, ok := slices.BinarySearchFunc(c.marks, line, func(m cloudMark, line int64) int { return int(m.out - line) })
	if !ok {
		i--
	}
	i = max(i, 0)
	m := c.marks[i]
	for m.source == nil && i > 0 {
		i--
		m.source = c.marks[i].source
	}
	if m.each {
		return m.physical + line - m.out, m.source
	}
	return m.physical, m.source
}

const maxStreams = 64

func (s *CloudScanner) addText(rec *cloudlog.Record) error {
	// SQL Server starts each ERRORLOG with a byte order mark, which is then in
	// the middle of the log stream.
	text := strings.TrimPrefix(rec.Text, "\ufeff")
	text = strings.TrimSuffix(strings.TrimSuffix(text, "\n"), "\r")
	i := slices.IndexFunc(s.streams, func(c *cloudStream) bool { return c.key == rec.Stream })
	if i < 0 {
		if len(s.streams) == maxStreams {
			if err := s.flush(s.streams[0]); err != nil {
				return err
			}
			s.streams = slices.Delete(s.streams, 0, 1)
		}
		i = len(s.streams)
		s.streams = append(s.streams, &cloudStream{key: rec.Stream, scan: NewScanner(strings.NewReader(""), s.stream)})
	}
	c := s.streams[i]
	c.scan.Location = s.Location
	first, starts := true, c.lines == 0
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if head, ok := c.scan.parseHead(line); ok {
			// Keep an unfolded "Error: N, Severity: S, State: T." header buffered
			// across single-line events so it can fold with the message event that
			// immediately follows it.
			// The lines of a deadlock graph are events of their own.
			// Other processes can write in the middle of a graph.
			graphLine := c.openGraph != "" && !isDeadlockList(head.Message) && head.Timestamp.Sub(c.graphStart) <= maxGraphWindow
			if first && c.hasHead && !c.openHeader && !graphLine {
				if err := s.flush(c); err != nil {
					return err
				}
			}
			c.hasHead = true
			if s.stream == ErrorLog && isDeadlockList(head.Message) {
				c.openGraph, c.graphStart = head.ProcessInfo, head.Timestamp
			} else if !graphLine {
				c.openGraph = ""
			}
			_, _, _, isHdr := parseErrorHeader(head.Message)
			c.openHeader = s.stream == ErrorLog && isHdr
			starts = true
		} else if c.openHeader {
			// A continuation line makes the record multiline, so it is not a standalone header.
			c.openHeader = false
		}
		first = false
	}
	if c.text.Len()+1+len(text) > maxRecord {
		s.drop(c)
		return errors.New("SQL Server log record exceeds maximum size")
	}
	if c.lines > 0 {
		c.text.WriteByte('\n')
	}
	c.text.WriteString(text)
	mark := cloudMark{out: c.lines + 1, physical: rec.Line, each: rec.Exported}
	if starts {
		mark.source = rec.Source()
	}
	c.marks = append(c.marks, mark)
	c.lines += int64(strings.Count(text, "\n")) + 1
	c.repaired = c.repaired || rec.Repaired
	if !c.hasHead {
		return s.flush(c)
	}
	size := 0
	for _, c := range s.streams {
		size += c.text.Len()
	}
	for _, other := range s.streams {
		if size <= maxRecord {
			break
		}
		if other != c {
			size -= other.text.Len()
			if err := s.flush(other); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *CloudScanner) drop(c *cloudStream) {
	c.text.Reset()
	c.marks, c.lines, c.hasHead, c.openHeader, c.repaired = c.marks[:0], 0, false, false, false
	c.openGraph = ""
}

func (s *CloudScanner) flush(c *cloudStream) error {
	if c.lines == 0 {
		return nil
	}
	if s.lineBuf == nil {
		s.lineBuf = make([]byte, min(64<<10, maxRecord))
	}
	c.text.WriteByte('\n')
	c.scan.text = newTextReader(strings.NewReader(c.text.String()))
	c.scan.lines = bufio.NewScanner(c.scan.text)
	c.scan.lines.Buffer(s.lineBuf, maxRecord)
	c.scan.line = 0
	c.scan.hasPending = false
	c.scan.queued = nil
	before := c.scan.skipped
	for c.scan.Scan() {
		e := c.scan.Entry()
		e.Repaired = e.Repaired || c.repaired
		line, source := c.physical(c.scan.Line())
		e.Source = newSource(source)
		s.push(e, line)
	}
	s.skipped += c.scan.skipped - before
	err := c.scan.err
	c.scan.err = nil
	s.drop(c)
	return err
}

func (s *CloudScanner) flushAll() error {
	var errs []error
	for _, c := range s.streams {
		errs = append(errs, s.flush(c))
	}
	return errors.Join(errs...)
}

// Reset discards buffered data and starts reading from r.
func (s *CloudAuditScanner) Reset(r io.Reader) { s.reset(r) }

// Scan advances to the next audit event and reports whether one was read.
func (s *CloudAuditScanner) Scan() bool {
	return s.scan(s.SkipInvalid, func(rec *cloudlog.Record) (bool, error) { return s.decode(s, rec) }, func() error { return nil })
}

func newCloudAuditScanner(r io.Reader, service *cloudlog.Service, decode func(*CloudAuditScanner, *cloudlog.Record) (bool, error)) *CloudAuditScanner {
	s := &CloudAuditScanner{decode: decode}
	s.service = service
	s.Reset(r)
	return s
}

func (s *CloudAuditScanner) add(e AuditEntry, rec *cloudlog.Record, raw string, line int64) {
	e.Repaired = e.Repaired || rec.Repaired || !utf8.ValidString(raw)
	if e.Source == nil {
		e.Source = newSource(rec.Source())
	}
	if s.KeepRaw {
		e.Raw = raw
	}
	s.push(e, line)
}
