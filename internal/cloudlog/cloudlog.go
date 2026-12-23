// Package cloudlog unwraps database log records from the formats that cloud
// log services export them in.
package cloudlog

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

	"github.com/bored-engineer/dblog/internal/nulskip"
)

// Service describes the envelopes of one log service.
type Service struct {
	name string
	// lists names the arrays of records in API responses.
	lists []string
	// text reports whether files that are not JSON hold exported events.
	text bool
	// decode completes rec from its Fields. It returns false for objects that
	// need no attention, such as the first chunks of a record.
	decode func(r *Reader, rec *Record) (bool, error)
	// describe fills s from the fields of rec, and a with those left over.
	describe func(rec *Record, a attributes, s *Source)
}

// Record is one log record. It may not belong to a database.
type Record struct {
	// Line is the one-based physical line where the record starts.
	Line int64
	// Exported records come from a text file, so each line of Text is on a
	// physical line of its own.
	Exported bool
	offset   int64
	// Fields are the keys of the JSON object.
	Fields map[string]json.RawMessage
	// Raw is the text of JSON objects with Request or Values.
	Raw string
	// Text holds the log text the server wrote, if HasText is set.
	Text    string
	HasText bool
	// Stream identifies the log the record was written to, and Log is the last
	// part of its name, such as "postgres.log". Either can be unknown.
	Stream, Log string
	// Repaired reports malformed Unicode replaced while decoding JSON.
	Repaired bool
	// Time is the time the service gave the record, if any.
	Time string
	// Request is the request of a Google Cloud audit log.
	Request map[string]json.RawMessage
	// Values are the fields of an Azure record. Keys are in lower case,
	// without the suffix that denotes their type.
	Values map[string]string
	// used holds the keys of Values that have been read.
	used    map[string]bool
	service *Service
	// header holds the fields of the envelope around a list of records.
	header map[string]json.RawMessage
	// properties are the fields of an Azure record that has them apart.
	properties map[string]json.RawMessage
	exportTime time.Time
	source     *Source
}

// Value returns the first of the named Values that is not empty, and leaves it
// out of the attributes of the record.
func (rec *Record) Value(keys ...string) string {
	key, v := rec.lookup(keys)
	if v != "" {
		rec.used[key] = true
	}
	return v
}

// Peek is like Value, but keeps the attribute.
func (rec *Record) Peek(keys ...string) string {
	_, v := rec.lookup(keys)
	return v
}

func (rec *Record) lookup(keys []string) (key, value string) {
	for _, key := range keys {
		if v := rec.Values[key]; v != "" {
			return key, v
		}
	}
	return "", ""
}

// Wrap adds the position of the record to an error in its contents.
func (rec *Record) Wrap(err error) error {
	if rec.Exported {
		return fmt.Errorf("line %d: %w", rec.Line, err)
	}
	return fmt.Errorf("failed to decode JSON object at byte offset %d: %w", rec.offset, err)
}

// Reader reads the records of a file.
type Reader struct {
	service *Service
	objects Objects
	started bool
	// export is set while reading a text file.
	export  *exportedEvent
	chunks  []*Chunks
	skipped int64
	// broken is the error to recover from.
	broken error
}

// NewReader returns a Reader that limits records to limit bytes. It skips a
// leading hole left by copytruncate and an optional UTF-8 BOM.
func NewReader(r io.Reader, service *Service, limit int) *Reader {
	c := &Reader{service: service, objects: Objects{Max: limit, Array: true, Lists: service.lists}}
	c.objects.Reset(bufio.NewReaderSize(nulskip.NewReader(r), 64*1024))
	return c
}

// Skipped counts exported lines outside events, and chunks of incomplete
// records.
func (r *Reader) Skipped() int64 { return r.skipped }

// Next returns the next record, or io.EOF. After other errors, Recover allows
// reading on.
func (r *Reader) Next() (*Record, error) {
	if !r.started {
		r.started = true
		if err := r.start(); err != nil {
			r.objects.ReadErr = err
			return nil, err
		}
	}
	for {
		if r.export != nil {
			return r.nextExported()
		}
		line, offset, raw, err := r.objects.Next()
		if err == io.EOF {
			for _, c := range r.chunks {
				r.skipped += int64(len(c.parts))
			}
			r.chunks = nil
			return nil, io.EOF
		}
		if err != nil {
			r.broken = err
			return nil, err
		}
		rec := &Record{Line: line, offset: offset, service: r.service, header: r.objects.Header}
		ok, err := r.decode(rec, raw)
		r.objects.Trim()
		if err != nil {
			return nil, rec.Wrap(err)
		}
		if ok {
			return rec, nil
		}
	}
}

func (r *Reader) decode(rec *Record, raw []byte) (bool, error) {
	// encoding/json would replace invalid bytes without saying so.
	if !utf8.Valid(raw) {
		return false, errors.New("invalid UTF-8")
	}
	if err := json.Unmarshal(raw, &rec.Fields); err != nil {
		return false, err
	}
	rec.Repaired = HasUnpairedSurrogate(raw)
	ok, err := r.service.decode(r, rec)
	if rec.Request != nil || rec.Values != nil {
		rec.Raw = string(raw)
	}
	return ok, err
}

// Recover resumes after an error, at the next line if the input is malformed.
// It returns an error if the input cannot be read.
func (r *Reader) Recover() error {
	err := r.broken
	r.broken = nil
	if err == nil {
		return r.objects.ReadErr
	}
	return r.objects.Recover(err)
}

// start tells exported text from JSON by its first character.
func (r *Reader) start() error {
	in := r.objects.Input
	if head, err := in.Peek(3); err == nil && string(head) == "\xef\xbb\xbf" {
		_, _ = in.Discard(3)
	} else if err != nil && err != io.EOF {
		return err
	}
	if !r.service.text {
		return nil
	}
	for {
		b, err := in.ReadByte()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		switch b {
		case ' ', '\t', '\r', '\n':
			r.objects.Offset++
			if b == '\n' {
				r.objects.Line++
			}
			continue
		case '{', '[':
		default:
			r.export = new(exportedEvent)
		}
		return in.UnreadByte()
	}
}

// String returns a JSON string, or the text of a number.
func String(raw json.RawMessage) (string, bool) {
	if len(raw) == 0 || string(raw) == "null" {
		return "", false
	}
	if raw[0] != '"' {
		return string(raw), raw[0] == '-' || raw[0] >= '0' && raw[0] <= '9'
	}
	var s string
	err := json.Unmarshal(raw, &s)
	return s, err == nil
}

// Chunks collects the pieces of a record that exceeded a size limit.
type Chunks struct {
	// Line is where the first piece in the file starts.
	Line int64
	// Repaired is set if any piece had malformed Unicode.
	Repaired bool
	// Source describes the first piece in the file.
	Source *Source
	key    string
	size   int
	parts  map[int64][]string
}

// maxChunked limits how many incomplete records are kept.
const maxChunked = 1000

// AddChunk stores the piece with a zero-based index and, once all of them are
// there, returns their fields joined in order. Pieces with the same key must
// have the same total.
func (r *Reader) AddChunk(key string, index, total int64, rec *Record, fields ...string) (*Chunks, []string, error) {
	if index < 0 || index >= total {
		return nil, nil, fmt.Errorf("invalid chunk %d of %d", index, total)
	}
	i := slices.IndexFunc(r.chunks, func(c *Chunks) bool { return c.key == key })
	if i < 0 {
		i = len(r.chunks)
		r.chunks = append(r.chunks, &Chunks{key: key, Line: rec.Line, Source: rec.Source(), parts: make(map[int64][]string)})
	}
	c := r.chunks[i]
	if _, ok := c.parts[index]; !ok {
		c.parts[index] = fields
		for _, f := range fields {
			c.size += len(f)
		}
	}
	c.Repaired = c.Repaired || rec.Repaired
	if int64(len(c.parts)) == total {
		r.chunks = slices.Delete(r.chunks, i, i+1)
		joined := make([]string, len(fields))
		for f := range joined {
			var b strings.Builder
			for n := range total {
				b.WriteString(c.parts[n][f])
			}
			joined[f] = b.String()
		}
		return c, joined, nil
	}
	size := 0
	for _, c := range r.chunks {
		size += c.size
	}
	for len(r.chunks) > maxChunked || size > r.objects.Max {
		size -= r.chunks[0].size
		r.skipped += int64(len(r.chunks[0].parts))
		r.chunks = slices.Delete(r.chunks, 0, 1)
	}
	return nil, nil, nil
}
