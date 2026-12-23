package cloudlog

import (
	"errors"
	"io"
	"path"
	"strings"
	"time"
)

// CloudWatch reads Amazon CloudWatch Logs events from the responses of
// GetLogEvents and FilterLogEvents, the messages of a subscription filter and
// the files of an export task.
var CloudWatch = &Service{
	name:  "cloudwatch",
	lists: []string{"events", "logEvents"},
	text:  true,
	decode: func(r *Reader, rec *Record) (bool, error) {
		header := r.objects.Header
		// Subscriptions send these to check that the destination is reachable.
		if kind, _ := String(header["messageType"]); kind == "CONTROL_MESSAGE" {
			return false, nil
		}
		rec.Text, rec.HasText = String(rec.Fields["message"])
		rec.Stream = string(header["logGroup"]) + "\x00" + string(header["logStream"]) + "\x00" + string(rec.Fields["logStreamName"])
		if group, _ := String(header["logGroup"]); group != "" {
			rec.Log = path.Base(group)
		}
		return true, nil
	},
	describe: func(rec *Record, a attributes, s *Source) {
		// Responses are pages, whose tokens say nothing about the events.
		a.add(rec.header, "events", "logEvents", "nextToken", "nextForwardToken", "nextBackwardToken", "searchedLogStreams")
		a.add(rec.Fields, "message")
		s.Server = a.first("logStreamName", "logStream")
		s.EventID = a.take("id", "eventId")
		s.Timestamp = a.takeTime(parseMillis, "timestamp")
		s.IngestionTime = a.takeTime(parseMillis, "ingestionTime")
	},
}

// exportedEvent is the event being read from an export task's file. Only its
// first line has a timestamp.
type exportedEvent struct {
	text   strings.Builder
	line   int64
	time   time.Time
	open   bool
	inside bool // a line has been read
	crlf   bool
	err    error // read after the event
}

// cutExportTime removes the timestamp that starts an exported event, such as
// "2026-07-18T03:10:56.123Z ".
func cutExportTime(line string) (string, time.Time, bool) {
	const layout = "0000-00-00T00:00:00.000Z "
	// The space can be missing after an event without text.
	if len(line) < len(layout)-1 {
		return "", time.Time{}, false
	}
	for i := range min(len(line), len(layout)) {
		if c := layout[i]; c == '0' && (line[i] < '0' || line[i] > '9') || c != '0' && line[i] != c {
			return "", time.Time{}, false
		}
	}
	t, err := parseRFC3339(line[:len(layout)-1])
	if err != nil {
		t = time.Time{}
	}
	return line[min(len(line), len(layout)):], t, true
}

func (r *Reader) nextExported() (*Record, error) {
	e := r.export
	for {
		if err := e.err; err != nil {
			if err != io.EOF && err != ErrLineTooLong {
				r.objects.ReadErr = err
				return nil, err
			}
			if err == io.EOF {
				return nil, err
			}
			e.err = nil
			return nil, (&Record{Line: r.objects.Line - 1, Exported: true}).Wrap(err)
		}
		number := r.objects.Line
		raw, err := ReadLine(r.objects.Input, &r.objects.Buf, false, r.objects.Max)
		if err != nil && err != ErrLineTooLong {
			e.err = err
			if rec := e.close(); rec != nil {
				return rec, nil
			}
			continue
		}
		r.objects.Line++
		// Files edited elsewhere can have Windows line endings throughout.
		// Otherwise a CR belongs to the text.
		if !e.inside {
			e.inside, e.crlf = true, len(raw) > 0 && raw[len(raw)-1] == '\r'
		}
		line := string(raw)
		if e.crlf {
			line = strings.TrimSuffix(line, "\r")
		}
		text, written, starts := cutExportTime(line)
		if err != nil {
			// The rest of the event cannot be told from its middle.
			rec := e.close()
			e.err = err
			if starts && rec != nil {
				return rec, nil
			}
			continue
		}
		if starts {
			rec := e.close()
			e.text.WriteString(text)
			e.line, e.time, e.open = number, written, true
			if rec != nil {
				return rec, nil
			}
			continue
		}
		if !e.open {
			r.skipped++
			continue
		}
		if e.text.Len()+1+len(line) > r.objects.Max {
			start := e.line
			e.close()
			return nil, (&Record{Line: start, Exported: true}).Wrap(errors.New("event exceeds maximum size"))
		}
		e.text.WriteByte('\n')
		e.text.WriteString(line)
	}
}

// close returns the open event, if any.
func (e *exportedEvent) close() *Record {
	if !e.open {
		return nil
	}
	rec := &Record{Line: e.line, Exported: true, exportTime: e.time, service: CloudWatch, Text: e.text.String(), HasText: true}
	e.text.Reset()
	e.open = false
	return rec
}
