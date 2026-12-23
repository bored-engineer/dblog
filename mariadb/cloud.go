package mariadb

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/bored-engineer/dblog/internal/cloudlog"
)

// CloudScanner reads error, general and slow log records from the envelopes of
// a log service. Each service has its own constructor:
//
//   - [NewCloudWatchScanner] for Amazon CloudWatch Logs
//   - [NewCloudLoggingScanner] for Google Cloud Logging
//   - [NewAzureMonitorScanner] for Azure Monitor
//
// JSON envelopes can follow one another, with or without newlines, or be
// elements of an array.
//
// A record can take up several events, and reuse the time or database of the
// one before, so export logs oldest first. Logs of different servers can be
// interleaved, and their records are not always returned in order.
//
// Entry, Err and Line work as they do for [Scanner]. Skipped also counts the
// records of other logs.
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

// CloudAuditScanner reads audit events from the envelopes of a log service.
// Each service has its own constructor:
//
//   - [NewCloudWatchAuditScanner] for Amazon CloudWatch Logs
//   - [NewCloudLoggingAuditScanner] for Google Cloud Logging
//   - [NewAzureMonitorAuditScanner] for Azure Monitor
//
// Entry, Err and Line work as they do for [AuditScanner]. Skipped also counts
// the records of other logs.
type CloudAuditScanner struct {
	// SkipInvalid skips and counts malformed events instead of stopping.
	SkipInvalid bool
	// KeepRaw retains the original record text in AuditEntry.Raw.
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

// cloudQueue holds the entries decoded from the last records.
type cloudQueue[E any] struct {
	service *cloudlog.Service
	reader  *cloudlog.Reader
	ready   []cloudResult[E]
	current cloudResult[E]
	skipped int64
	// otherLogs is the part of skipped that is another log's.
	otherLogs int64
	// done is set at the end of input. failure is reported once the entries
	// before it have been returned.
	done    bool
	failure error
	err     error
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

// scan advances to the next entry. decode reports whether a record belongs to
// the log, and flush completes buffered entries.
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
			// What follows the damaged record does not continue an earlier one.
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
	case ErrorLog, GeneralLog, SlowLog:
	default:
		s.done, s.failure = true, fmt.Errorf("unsupported MySQL stream %q", s.stream)
	}
}

// Scan advances to the next record and reports whether one was read.
func (s *CloudScanner) Scan() bool {
	return s.scan(s.SkipInvalid, s.decode, s.flushAll)
}

func (s *CloudScanner) decode(rec *cloudlog.Record) (bool, error) {
	if s.service == cloudlog.AzureMonitor {
		return s.addAzureSlow(rec)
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

// otherLog reports whether name is the log group or log ID of a stream other
// than the wanted one. The error log's format is loose enough to match others.
func otherLog(name, want string) bool {
	stream, ok := map[string]string{
		// CloudWatch log groups are named /aws/rds/instance/NAME/slowquery.
		"error": ErrorLog, "general": GeneralLog, "slowquery": SlowLog, "audit": AuditLog,
		"iam-db-auth-error": ErrorLog, "instance": ErrorLog,
		// Cloud Logging log IDs are named cloudsql.googleapis.com/mysql.err.
		"mysql.err": ErrorLog, "mysql-general.log": GeneralLog, "mysql-slow.log": SlowLog,
	}[name]
	return ok && stream != want
}

// cloudStream is the log of one server. Its scanner keeps the state that
// records take from earlier ones, and reads the text of whole records.
type cloudStream struct {
	key      string
	scan     *Scanner
	text     strings.Builder
	repaired bool
	// split is set if the last event is continued by the next, which has the
	// time splitAt.
	split   bool
	splitAt time.Time
	// stampedAt is the event time of the last record that had a time.
	stampedAt time.Time
	// head starts the last record in text, which has recLines lines, or is nil
	// if no record has started.
	head     *head
	recLines int
	lines    int64
	marks    []cloudMark
}

// cloudMark maps the lines of a stream's text from out on to the input.
type cloudMark struct {
	out, physical int64
	// each is set if every line of the event is on a physical line of its own.
	each bool
	// source is set for events that can start a record.
	source *cloudlog.Source
}

// physical returns the input line of a line of text, and the event it is from.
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

// splitEventSize is just under the text CloudWatch Logs holds in one event.
// RDS publishes a longer log entry as several events with the same time, cut at
// any character.
const splitEventSize = 262100

// cutBannerHeader removes the column header of a general or slow log from the
// end of an event. RDS drops the "started with:" line before it, which would end
// the record, so the header would otherwise continue it.
func cutBannerHeader(text string) (rest string, found bool) {
	for {
		i := strings.LastIndexByte(text, '\n')
		switch strings.TrimSuffix(text[i+1:], "\r") {
		case "Time                 Id Command    Argument", "Time\t\t    Id Command\tArgument":
		default:
			return text, found
		}
		text, found = strings.TrimSuffix(text[:max(i, 0)], "\r"), true
	}
}

// maxStreams limits how many logs have their state kept.
const maxStreams = 64

func (s *CloudScanner) addText(rec *cloudlog.Record) error {
	// A newline at the cut of a split entry belongs to it.
	split := s.service == cloudlog.CloudWatch && len(rec.Text) >= splitEventSize
	text := rec.Text
	if !split {
		text = strings.TrimSuffix(strings.TrimSuffix(text, "\n"), "\r")
	}
	if s.service == cloudlog.CloudWatch && s.stream != ErrorLog {
		var header bool
		if text, header = cutBannerHeader(text); header && text == "" {
			return nil
		}
	}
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
	// The first line of a continuation is the middle of a line.
	joined := c.split && c.lines > 0 && rec.Source().Timestamp.Equal(c.splitAt)
	first, starts := true, c.lines == 0
	for line := range strings.SplitSeq(text, "\n") {
		if joined && first {
			first = false
			continue
		}
		line = strings.TrimSuffix(line, "\r")
		if c.head == nil || c.head.kind == headBanner {
			c.recLines = 0
		}
		c.scan.recLines = c.recLines
		var open *head
		if c.head != nil && c.head.kind != headBanner {
			open = c.head
		}
		if next, ok := c.scan.head(line, open); ok {
			if first && c.head != nil {
				if err := s.flush(c); err != nil {
					return err
				}
			}
			c.head, c.recLines, starts = &next, 0, true
		}
		c.recLines++
		first = false
	}
	if c.text.Len()+1+len(text) > maxRecord {
		s.drop(c)
		return errors.New("MySQL log record exceeds maximum size")
	}
	if c.lines > 0 && !joined {
		c.text.WriteByte('\n')
	}
	c.text.WriteString(text)
	added := int64(strings.Count(text, "\n"))
	mark := cloudMark{out: c.lines + 1, physical: rec.Line, each: rec.Exported}
	if starts {
		mark.source = rec.Source()
	}
	// A continuation without a newline adds no line to mark.
	if !joined {
		added++
		c.marks = append(c.marks, mark)
	} else if added > 0 {
		if mark.each {
			mark.physical++
		}
		c.marks = append(c.marks, mark)
	}
	c.lines += added
	c.repaired = c.repaired || rec.Repaired
	c.split = split
	if split {
		c.splitAt = rec.Source().Timestamp
	}
	if c.head == nil {
		// Nothing can turn these lines into a record.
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
	c.marks, c.lines, c.head, c.recLines, c.repaired, c.split = c.marks[:0], 0, nil, 0, false, false
}

// flush parses the records in the text of a stream.
func (s *CloudScanner) flush(c *cloudStream) error {
	if c.lines == 0 {
		return nil
	}
	if s.lineBuf == nil {
		s.lineBuf = make([]byte, min(64<<10, maxRecord))
	}
	// Without a final newline, the lines would lose a blank one at the end.
	c.text.WriteByte('\n')
	c.scan.lines = bufio.NewScanner(strings.NewReader(c.text.String()))
	c.scan.lines.Buffer(s.lineBuf, maxRecord)
	c.scan.line = 0
	before := c.scan.skipped
	for c.scan.Scan() {
		e := c.scan.Entry()
		e.Repaired = c.repaired
		line, source := c.physical(c.scan.Line())
		e.Source = newSource(source)
		// MariaDB omits a time that has not changed. The line it would come
		// from can be on another page or object, and export files are not in
		// time order. RDS stamps each event with its line's time, so an event
		// with another time than that line's does not follow it.
		if s.service == cloudlog.CloudWatch && source != nil && !source.Timestamp.IsZero() {
			switch {
			case !c.scan.inherited:
				c.stampedAt = source.Timestamp
			case e.Timestamp.IsZero() || !source.Timestamp.Equal(c.stampedAt):
				e.Timestamp = source.Timestamp.UTC()
			}
		}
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

// Scan advances to the next event and reports whether one was read.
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

// cloudTime parses the first of the values that is not empty.
func cloudTime(values ...string) (time.Time, error) {
	for _, v := range values {
		if v != "" {
			return parseAuditTimestamp(v, time.UTC)
		}
	}
	return time.Time{}, errors.New("missing timestamp")
}

// cloudNumbers parses optional integers and collects the first error.
type cloudNumbers struct{ err error }

func (n *cloudNumbers) int64(name, v string) *int64 {
	if v == "" {
		return nil
	}
	// Columns of type real can hold integers.
	v, _ = strings.CutSuffix(v, ".0")
	i := number(v)
	if i == nil && n.err == nil {
		n.err = fmt.Errorf("invalid %s", name)
	}
	return i
}

func (n *cloudNumbers) value(name, v string) int64 {
	if i := n.int64(name, v); i != nil {
		return *i
	}
	return 0
}

func (n *cloudNumbers) int32(name, v string) int32 {
	i := n.value(name, v)
	if int64(int32(i)) != i && n.err == nil {
		n.err = fmt.Errorf("invalid %s", name)
	}
	return int32(i)
}

func cloudJSON(fields map[string]string) string {
	if len(fields) == 0 {
		return ""
	}
	b, _ := json.Marshal(fields) // Strings always marshal.
	return string(b)
}
