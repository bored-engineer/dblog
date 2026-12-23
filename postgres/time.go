package postgres

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// localLayout matches the date and time PostgreSQL writes before the zone
// abbreviation, with or without fractional seconds.
const localLayout = "2006-01-02 15:04:05.999999999"

// parseTimestamp parses a PostgreSQL log timestamp such as
// "2026-07-18 03:10:56.123 UTC" and returns it in UTC. It returns the zero
// time.Time if s is empty.
func parseTimestamp(s string) (time.Time, error) { return timestampIn(s, nil) }
func timestampIn(s string, loc *time.Location) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	i := strings.LastIndexByte(s, ' ')
	if i < 0 {
		return time.Time{}, fmt.Errorf("failed to parse timestamp: missing time zone")
	}
	t, err := parseLocalTime(s[:i], s[i+1:], loc)
	if err != nil {
		return time.Time{}, fmt.Errorf("failed to parse timestamp: %w", err)
	}
	return t, nil
}

// parseLocalTime combines a date and time without a zone with the zone
// abbreviation PostgreSQL printed after it.
func parseLocalTime(local, zone string, loc *time.Location) (time.Time, error) {
	t, err := time.Parse(localLayout, local)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid date or time")
	}
	offset, err := zoneOffset(zone)
	if err != nil && loc != nil {
		// A fabricated zero-offset abbreviation or a wall time shifted across
		// a forward zone transition must not pass.
		candidate, e := time.ParseInLocation(localLayout+" MST", local+" "+zone, loc)
		if name, off := candidate.In(loc).Zone(); e == nil && name == zone && candidate.Location() == loc && candidate.Unix()+int64(off) == t.Unix() {
			t = candidate.UTC()
			err = nil
		}
	} else if err == nil {
		t = t.Add(-time.Duration(offset) * time.Second)
	}
	if err != nil {
		return time.Time{}, err
	}
	// The zero time means "absent" in Entry, and years outside 1..9999 cannot be
	// written back in PostgreSQL's format.
	if t.Year() < 1 || t.Year() > 9999 || t.IsZero() {
		return time.Time{}, fmt.Errorf("timestamp is out of range")
	}
	return t, nil
}

// UnsupportedZoneError reports a time zone abbreviation whose UTC offset
// cannot be determined from the abbreviation alone, such as "PST" or "CEST".
// Set log_timezone to UTC in PostgreSQL to avoid it.
type UnsupportedZoneError struct {
	Zone string
}

func (e *UnsupportedZoneError) Error() string {
	return fmt.Sprintf("unsupported time zone abbreviation %q: set log_timezone = 'UTC' or use a numeric offset", e.Zone)
}

// zoneOffset returns the UTC offset in seconds of a zone abbreviation as
// PostgreSQL prints it. Only UTC aliases and numeric abbreviations such as
// "-03" or "+0530" are unambiguous; named abbreviations are rejected rather
// than resolved against the local machine's time zone database.
func zoneOffset(zone string) (int, error) {
	switch zone {
	case "UTC", "GMT", "UCT", "Z", "Zulu", "Etc/UTC":
		return 0, nil
	}
	if len(zone) != 3 && len(zone) != 5 || (zone[0] != '+' && zone[0] != '-') {
		return 0, &UnsupportedZoneError{Zone: zone}
	}
	for _, c := range zone[1:] {
		if c < '0' || c > '9' {
			return 0, &UnsupportedZoneError{Zone: zone}
		}
	}
	hours, _ := strconv.Atoi(zone[1:3])
	minutes := 0
	if len(zone) == 5 {
		minutes, _ = strconv.Atoi(zone[3:5])
	}
	if hours > 15 || minutes > 59 {
		return 0, &UnsupportedZoneError{Zone: zone}
	}
	offset := hours*3600 + minutes*60
	if zone[0] == '-' {
		offset = -offset
	}
	return offset, nil
}
