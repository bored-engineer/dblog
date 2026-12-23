package cloudlog

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Source holds what a service recorded about an event besides its text.
type Source struct {
	Service       string
	Server        string
	EventID       string
	Timestamp     time.Time
	IngestionTime time.Time
	Attributes    string
}

// Source describes where the record came from. Azure values that were read
// with Value are left out of the attributes, so call it after decoding.
func (rec *Record) Source() *Source {
	if rec.source == nil {
		rec.source = &Source{Service: rec.service.name}
		if rec.Exported {
			rec.source.Timestamp = rec.exportTime
		} else {
			a := make(attributes)
			rec.service.describe(rec, a, rec.source)
			rec.source.Attributes = a.String()
		}
	}
	return rec.source
}

// attributes are the fields of an envelope that have no column of their own.
type attributes map[string]json.RawMessage

// add copies fields that have a value.
func (a attributes) add(fields map[string]json.RawMessage, omit ...string) {
	for key, raw := range fields {
		if v := string(raw); v != "null" && v != `""` && !slices.Contains(omit, key) {
			a[key] = raw
		}
	}
}

// take moves the first of the named fields that is set.
func (a attributes) take(keys ...string) string {
	for _, key := range keys {
		if v, ok := String(a[key]); ok {
			delete(a, key)
			return v
		}
	}
	return ""
}

// first is like take, but keeps the field.
func (a attributes) first(keys ...string) string {
	for _, key := range keys {
		if v, ok := String(a[key]); ok {
			return v
		}
	}
	return ""
}

// takeTime moves the first of the named fields that parse returns a time for.
// Others are kept as they are.
func (a attributes) takeTime(parse func(string) (time.Time, error), keys ...string) time.Time {
	for _, key := range keys {
		v, ok := String(a[key])
		if !ok {
			continue
		}
		// The zero time means "absent".
		if t, err := parse(v); err == nil && t.UTC().Year() >= 1 && t.UTC().Year() <= 9999 && !t.IsZero() {
			delete(a, key)
			return t.UTC()
		}
	}
	return time.Time{}
}

// String returns a JSON object with sorted keys, or nothing if a is empty.
// Values keep their original spelling.
func (a attributes) String() string {
	if len(a) == 0 {
		return ""
	}
	return encode(map[string]json.RawMessage(a))
}

// encode is json.Marshal without escaping HTML. Its input must be valid.
func encode(v any) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if enc.Encode(v) != nil {
		return ""
	}
	return strings.TrimSuffix(b.String(), "\n")
}

func parseRFC3339(s string) (time.Time, error) { return time.Parse(time.RFC3339Nano, s) }

func parseMillis(s string) (time.Time, error) {
	ms, err := strconv.ParseInt(s, 10, 64)
	return time.UnixMilli(ms), err
}

// parseLogTime reads the formats of CloudNativePG's logger.
func parseLogTime(s string) (time.Time, error) {
	if t, err := parseRFC3339(s); err == nil {
		return t, nil
	}
	seconds, err := strconv.ParseFloat(s, 64)
	if err != nil || !(seconds > -1e11 && seconds < 1e12) {
		return time.Time{}, errors.New("invalid time")
	}
	// A float64 holds current times to the microsecond.
	return time.UnixMicro(int64(seconds * 1e6)), nil
}

// SetAttributes adds strings to a JSON object of attributes, which can be
// empty, replacing those with the same key.
func SetAttributes(object string, values map[string]string) string {
	a := make(attributes)
	if object != "" {
		_ = json.Unmarshal([]byte(object), &a) // It comes from String.
	}
	for key, v := range values {
		a[key] = json.RawMessage(encode(v))
	}
	return a.String()
}
