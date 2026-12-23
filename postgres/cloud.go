package postgres

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/bored-engineer/dblog/internal/cloudlog"
)

// CloudScanner reads PostgreSQL entries from the envelopes of a log service.
// Each service has its own constructor:
//
//   - [NewCloudWatchScanner] for Amazon CloudWatch Logs
//   - [NewCloudLoggingScanner] for Google Cloud Logging
//   - [NewAzureMonitorScanner] for Azure Monitor
//   - [NewCloudNativePGScanner] for CloudNativePG container logs
//
// JSON envelopes can follow one another, with or without newlines, or be
// elements of an array. Those that hold no PostgreSQL entry are skipped.
//
// Services store the DETAIL, HINT, CONTEXT and STATEMENT lines of an entry as
// records of their own. They are folded into the entry when they follow it, so
// export logs oldest first. Entries of different servers can be interleaved,
// and are not always returned in the order they started in.
type CloudScanner struct {
	// Location resolves named zone abbreviations.
	Location *time.Location
	// SkipInvalid skips and counts malformed records instead of stopping.
	SkipInvalid bool
	source      cloudSource
	reader      *cloudlog.Reader
	prefix      *compiledPrefix
	// pending holds the last entry of each log stream, oldest first.
	pending    []*cloudPending
	ready      []cloudEntry
	entry      cloudEntry
	skipped    int64
	mismatched int64
	// done is set at the end of input. failure is reported once the entries
	// before it have been returned.
	done    bool
	failure error
	err     error
}

var _ Scanner = (*CloudScanner)(nil)

// cloudSource describes the envelopes of one service.
type cloudSource struct {
	service *cloudlog.Service
	// decode reads one record and reports whether it held an entry.
	decode func(*CloudScanner, *cloudlog.Record) (bool, error)
}

type cloudEntry struct {
	Entry
	line int64
}

func newCloudScanner(r io.Reader, source cloudSource, prefix *compiledPrefix) *CloudScanner {
	s := &CloudScanner{source: source, prefix: prefix}
	s.Reset(r)
	return s
}

func newCloudScannerWithPrefix(r io.Reader, source cloudSource, prefix string) (*CloudScanner, error) {
	cp, err := compilePrefix(prefix)
	if err != nil {
		return nil, err
	}
	return newCloudScanner(r, source, cp), nil
}

// Reset discards buffered data and starts reading from r.
func (s *CloudScanner) Reset(r io.Reader) {
	s.reader = cloudlog.NewReader(r, s.source.service, maxRecord)
	s.pending, s.ready = nil, nil
	s.entry = cloudEntry{}
	s.skipped, s.mismatched = 0, 0
	s.done, s.failure, s.err = false, nil, nil
}

// Scan advances to the next entry and reports whether one was read.
func (s *CloudScanner) Scan() bool {
	for len(s.ready) == 0 {
		if s.done {
			s.err = s.failure
			return false
		}
		s.read()
	}
	s.entry = s.ready[0]
	s.ready[0] = cloudEntry{}
	s.ready = s.ready[1:]
	return true
}

// finish ends the scan once the buffered entries have been returned.
func (s *CloudScanner) finish(err error) {
	s.done, s.failure = true, err
	s.emitAll()
}

func (s *CloudScanner) read() {
	rec, err := s.reader.Next()
	if err == io.EOF {
		s.finish(nil)
		return
	}
	ok := false
	if err == nil {
		if ok, err = s.source.decode(s, rec); err != nil {
			err = rec.Wrap(err)
		}
	}
	if err != nil {
		if s.SkipInvalid {
			if err = s.reader.Recover(); err == nil {
				// The damaged record may be the start of an entry, so what
				// follows must not be folded into an earlier one.
				s.emitAll()
			}
		}
		if err != nil {
			s.finish(err)
			return
		}
	}
	if !ok {
		s.skipped++
	}
}

// Entry returns the entry read by the last successful Scan.
func (s *CloudScanner) Entry() Entry { return s.entry.Entry }

// Err returns the first error that stopped scanning, or nil at end of input.
func (s *CloudScanner) Err() error { return s.err }

// Line returns the one-based physical line where the current entry's first
// record starts.
func (s *CloudScanner) Line() int64 { return s.entry.line }

// Skipped counts records without a PostgreSQL entry, those missing other
// chunks of their entry, and any malformed ones SkipInvalid has dropped.
func (s *CloudScanner) Skipped() int64 { return s.skipped + s.reader.Skipped() }

// Mismatched is like [TextScanner.Mismatched].
func (s *CloudScanner) Mismatched() int64 { return s.mismatched }

func (s *CloudScanner) push(e Entry, line int64) {
	s.ready = append(s.ready, cloudEntry{e, line})
}

// cloudText is a record that holds one or more lines of a stderr log.
type cloudText struct {
	*cloudlog.Record
	// split is set if the event is too large to hold the rest of its text.
	split bool
	// extra holds fields the service has parsed. They fill the gaps in the
	// entry parsed from text.
	extra Entry
}

// cloudPending is an entry that later records may add to.
type cloudPending struct {
	cloudText
	scan   TextScanner
	source *cloudlog.Source
	// splitAt is the time of the event that split, shared by the rest.
	splitAt time.Time
	// lineNum is the %l of the last prefixed line.
	lineNum int64
}

// splitEventSize is just under the text CloudWatch Logs holds in one event.
// RDS publishes a longer log entry as several events with the same time. The cut
// is between lines, where the next event starts with a tab, or within a line.
const splitEventSize = 262100

// maxStreams limits how many log streams can have a pending entry.
const maxStreams = 64

// addText parses the record t and reports whether it belongs to an entry.
func (s *CloudScanner) addText(t cloudText) (bool, error) {
	text := t.Text
	t.Text = ""
	t.split = s.source.service == cloudlog.CloudWatch && len(text) >= splitEventSize
	if trimmed, ok := strings.CutSuffix(text, "\n"); ok {
		text = strings.TrimSuffix(trimmed, "\r")
	}
	i := slices.IndexFunc(s.pending, func(p *cloudPending) bool { return p.Stream == t.Stream })
	// The first line of an event that was cut within a line is the rest of it.
	// It is not parsed, so SQL text there cannot pass for a new entry.
	if i >= 0 && s.pending[i].split && !strings.HasPrefix(text, "\t") && t.Source().Timestamp.Equal(s.pending[i].splitAt) {
		return s.join(i, t, text)
	}
	// RDS writes some logs of its own. API responses do not name the log.
	if s.source.service == cloudlog.CloudWatch && (t.Log == "" || t.Log == "iam-db-auth-error" || t.Log == "instance") {
		if e, ok := parseRDSLine(text); ok {
			e.Repaired = t.Repaired
			e.Source = newSource(t.Source())
			s.push(e, t.Line)
			return true, nil
		}
	}
	// Some agents ship each physical line as a record.
	if strings.HasPrefix(text, "\t") && i >= 0 && s.pending[i].scan.field != nil {
		return s.extend(i, t, text, true)
	}
	first, rest, more := strings.Cut(text, "\n")
	if more {
		first = s.trimCR(t, first)
	}
	e, err := parseTextOrInterleaved(first, s.prefix, s.Location)
	if err != nil {
		return false, err
	}
	if e == nil {
		if i >= 0 {
			s.pending[i].scan.field = nil
		}
		if trimmed, ok := trimCurlPrefix(first); ok {
			first = trimmed
		}
		if looksLikeRecord(first) {
			s.mismatched++
		}
		return false, nil
	}
	if i >= 0 {
		p := s.pending[i]
		if p.precedes(e) {
			ok, err := p.scan.fold(e, len(first))
			if err != nil {
				s.drop(i)
				return false, err
			}
			if ok {
				p.lineNum = e.LineNum
				return s.extend(i, t, rest, more)
			}
		}
		s.emit(i)
	}
	p := &cloudPending{cloudText: t, lineNum: e.LineNum, source: t.Source()}
	p.scan = TextScanner{pending: e, field: &e.Message, recBytes: len(first)}
	s.pending = append(s.pending, p)
	return s.extend(len(s.pending)-1, t, rest, more)
}

// trimCR removes the carriage return of a line ending. The messages of
// CloudWatch API responses and subscriptions have none, so one there is part of
// the text, as it is in the server's own log file.
func (s *CloudScanner) trimCR(t cloudText, line string) string {
	if s.source.service == cloudlog.CloudWatch && !t.Exported {
		return line
	}
	return strings.TrimSuffix(line, "\r")
}

// join adds text to a pending entry whose last line it continues.
func (s *CloudScanner) join(i int, t cloudText, text string) (bool, error) {
	p := s.pending[i]
	first, rest, more := strings.Cut(text, "\n")
	if more {
		first = s.trimCR(t, first)
	}
	// No field is open if the line was not part of the entry.
	if p.scan.field != nil {
		if p.scan.recBytes += len(first); p.scan.recBytes > maxRecord {
			s.drop(i)
			return false, errors.New("text log entry exceeds maximum size")
		}
		p.scan.buffer().WriteString(first)
	}
	return s.extend(i, t, rest, more)
}

// precedes reports whether aux can be the next line of the entry. Exports may
// be out of order, where a line would otherwise join the wrong entry of its
// process.
func (p *cloudPending) precedes(aux *Entry) bool {
	if aux.LineNum != 0 && p.lineNum != 0 && aux.LineNum != p.lineNum+1 {
		return false
	}
	return !aux.Timestamp.Before(p.scan.pending.Timestamp)
}

// extend adds the lines of text, if any, to a pending entry. Services differ
// in whether they keep the tab that starts a continuation line.
func (s *CloudScanner) extend(i int, t cloudText, text string, more bool) (bool, error) {
	p := s.pending[i]
	p.Repaired = p.Repaired || t.Repaired
	p.split = t.split
	if t.split {
		p.splitAt = t.Source().Timestamp
	}
	fillEntry(&p.extra, t.extra)
	for more {
		var line string
		line, text, more = strings.Cut(text, "\n")
		if more {
			line = s.trimCR(t, line)
		}
		aux, err := parsePrefixed(line, s.prefix, s.Location)
		if err == nil && aux != nil {
			ok, err := p.scan.fold(aux, len(line))
			if err != nil {
				s.drop(i)
				return false, err
			}
			if ok {
				p.lineNum = aux.LineNum
				continue
			}
		}
		// RDS keeps the tab that starts a continuation line. Without one, the
		// line is other output on stderr, such as the trace of the IAM
		// authentication proxy client, that shares the event. As in a text log,
		// nothing after a LOCATION line continues it either.
		foreign := s.source.service == cloudlog.CloudWatch && strings.TrimSuffix(line, "\r") != "" && !strings.HasPrefix(line, "\t")
		if foreign || p.scan.field == nil {
			s.skipped++
			continue
		}
		if p.scan.recBytes += 1 + len(line); p.scan.recBytes > maxRecord {
			s.drop(i)
			return false, errors.New("text log entry exceeds maximum size")
		}
		p.scan.appendLine(strings.TrimPrefix(line, "\t"))
	}
	size := 0
	for _, p := range s.pending {
		size += p.scan.recBytes
	}
	for len(s.pending) > maxStreams || size > maxRecord && len(s.pending) > 1 {
		size -= s.pending[0].scan.recBytes
		s.emit(0)
	}
	return true, nil
}

func (s *CloudScanner) drop(i int) { s.pending = slices.Delete(s.pending, i, i+1) }

// emit completes a pending entry.
func (s *CloudScanner) emit(i int) {
	p := s.pending[i]
	s.drop(i)
	e := p.scan.pending
	p.scan.flush()
	finishTextEntry(e)
	fillEntry(e, p.extra)
	e.Repaired = p.Repaired
	e.Source = newSource(p.source)
	s.push(*e, p.Line)
}

func (s *CloudScanner) emitAll() {
	for len(s.pending) > 0 {
		s.emit(0)
	}
}

// fillEntry sets the empty fields of e that services parse themselves.
func fillEntry(e *Entry, extra Entry) {
	if e.Pid == 0 {
		e.Pid = extra.Pid
	}
	for _, f := range [][2]*string{
		{&e.StateCode, &extra.StateCode},
		{&e.Detail, &extra.Detail},
		{&e.Hint, &extra.Hint},
		{&e.Context, &extra.Context},
		{&e.Statement, &extra.Statement},
		{&e.BackendType, &extra.BackendType},
	} {
		if *f[0] == "" {
			*f[0] = *f[1]
		}
	}
}

// Optional fields can be absent or null. A structured value cannot be
// represented in the corresponding csvlog column.
func recordValue(fields map[string]json.RawMessage, name string) (string, error) {
	raw := fields[name]
	if len(raw) == 0 || string(raw) == "null" {
		return "", nil
	}
	if v, ok := cloudlog.String(raw); ok {
		return v, nil
	}
	return "", fmt.Errorf("%s: expected string or number", name)
}

// parsePrefixed parses a line with a custom prefix, or a detected one if nil.
func parsePrefixed(line string, prefix *compiledPrefix, loc *time.Location) (*Entry, error) {
	if prefix != nil {
		return prefix.parseLine(line, loc)
	}
	return parseTextLine(line, loc)
}
