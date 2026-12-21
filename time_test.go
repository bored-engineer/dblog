package pglog

import (
	"testing"
	"time"
)

func TestParseTimestamp(t *testing.T) {
	testCases := []struct {
		name    string
		s       string
		layout  string
		want    time.Time
		wantErr bool
	}{
		{
			name:   "empty string",
			s:      "",
			layout: timestampLayout,
			want:   time.Time{},
		},
		{
			name:   "with milliseconds",
			s:      "2026-07-18 03:10:56.123 UTC",
			layout: timestampLayout,
			want:   time.Date(2026, 7, 18, 3, 10, 56, 123000000, time.UTC),
		},
		{
			name:   "without milliseconds",
			s:      "2026-07-18 03:10:56 UTC",
			layout: timestampLayoutNoMS,
			want:   time.Date(2026, 7, 18, 3, 10, 56, 0, time.UTC),
		},
		{
			name:    "malformed",
			s:       "not a timestamp",
			layout:  timestampLayout,
			wantErr: true,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseTimestamp(tc.s, tc.layout)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected an error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !got.Equal(tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}
