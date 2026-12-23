package postgres

import (
	"errors"
	"testing"
	"time"
)

func TestParseTimestamp(t *testing.T) {
	testCases := []struct {
		name     string
		s        string
		want     time.Time
		wantErr  bool
		wantZone bool
	}{
		{name: "empty string", s: "", want: time.Time{}},
		{name: "with milliseconds", s: "2026-07-18 03:10:56.123 UTC", want: time.Date(2026, 7, 18, 3, 10, 56, 123000000, time.UTC)},
		{name: "without milliseconds", s: "2026-07-18 03:10:56 UTC", want: time.Date(2026, 7, 18, 3, 10, 56, 0, time.UTC)},
		{name: "GMT", s: "2026-07-18 03:10:56 GMT", want: time.Date(2026, 7, 18, 3, 10, 56, 0, time.UTC)},
		{name: "numeric hours", s: "2026-07-18 03:10:56 -03", want: time.Date(2026, 7, 18, 6, 10, 56, 0, time.UTC)},
		{name: "numeric hours and minutes", s: "2026-07-18 03:10:56.500 +0530", want: time.Date(2026, 7, 17, 21, 40, 56, 500000000, time.UTC)},
		{name: "named abbreviation", s: "2026-07-18 03:10:56 PST", wantErr: true, wantZone: true},
		{name: "daylight abbreviation", s: "2026-07-18 03:10:56 CEST", wantErr: true, wantZone: true},
		{name: "out of range offset", s: "2026-07-18 03:10:56 +99", wantErr: true, wantZone: true},
		{name: "no zone", s: "2026-07-18", wantErr: true},
		{name: "malformed", s: "not a timestamp", wantErr: true},
		{name: "invalid month", s: "2026-13-18 03:10:56 UTC", wantErr: true},
		{name: "year overflow from offset", s: "9999-12-31 23:59:59 -05", wantErr: true},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseTimestamp(tc.s)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected an error, got %v", got)
				}
				var zerr *UnsupportedZoneError
				if errors.As(err, &zerr) != tc.wantZone {
					t.Fatalf("got %v, want UnsupportedZoneError=%v", err, tc.wantZone)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !got.Equal(tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
			if !got.IsZero() && got.Location() != time.UTC {
				t.Errorf("got location %v, want UTC", got.Location())
			}
		})
	}
}

func TestParseTimestampNonexistentLocalTime(t *testing.T) {
	for _, tc := range []struct {
		zone, stamp string
	}{
		// Abbreviation changes across the spring-forward gap.
		{"America/Los_Angeles", "2026-03-08 02:30:00 PST"},
		{"America/Los_Angeles", "2026-03-08 02:30:00 PDT"},
		// Same abbreviation on both sides of a forward transition (MSK +03 -> MSK +04).
		{"Europe/Moscow", "2011-03-27 02:30:00 MSK"},
	} {
		loc, err := time.LoadLocation(tc.zone)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := timestampIn(tc.stamp, loc); err == nil {
			t.Errorf("%s accepted nonexistent %q as %v", tc.zone, tc.stamp, got.In(loc))
		}
	}
}
