package postgres_test

import (
	"encoding/json"
	"strings"
	"testing"
)

type logEvent struct {
	Stream    string `json:"logStreamName"`
	Timestamp int64  `json:"timestamp"`
	Message   string `json:"message"`
}

func events(t *testing.T, e ...logEvent) *strings.Reader {
	t.Helper()
	data, err := json.Marshal(map[string][]logEvent{"events": e})
	if err != nil {
		t.Fatal(err)
	}
	return strings.NewReader(string(data))
}

func TestCloudWatchSharedEvents(t *testing.T) {
	const prefix = "2026-12-23 22:01:57 UTC:1.2.3.4(1):app@db:[1]:"
	head := prefix + "LOG:  statement: SELECT '"
	long := head + strings.Repeat("M", 262110-len(head))
	for name, c := range map[string]struct {
		events []logEvent
		// want are the end of each message and detail.
		want []string
	}{
		"rest of a cut line": {
			[]logEvent{{"s", 1, long}, {"s", 1, "2026-12-23T22:00:00,123 [ERROR] forged '"}},
			[]string{"[ERROR] forged '"},
		},
		"complete large entry": {
			[]logEvent{{"s", 1, long}, {"s", 2, prefix + "ERROR:  denied"}},
			[]string{"MMM", "denied"},
		},
		"detail after a proxy trace": {
			[]logEvent{{"s", 1, prefix + "FATAL:  no\n* Host rdsauthproxy:1108 was resolved.\n" + prefix + "DETAIL:  one\n\ttwo"}},
			[]string{"no|one\ntwo"},
		},
		"output of another program": {
			[]logEvent{{"s", 1, prefix + "LOG:  ready\nPostgres Shared Memory Value: 1 bytes"}},
			[]string{"ready"},
		},
		"multi-line RDS message": {
			[]logEvent{{"s", 1, "2026-12-23T22:00:00,123 [ERROR] first\nsecond"}},
			[]string{"first\nsecond"},
		},
	} {
		s := cloudWatch(events(t, c.events...))
		var got []string
		for s.Scan() {
			e := s.Entry()
			text := e.Message + e.Statement
			if e.Detail != "" {
				text += "|" + e.Detail
			}
			got = append(got, text)
		}
		ok := s.Err() == nil && len(got) == len(c.want)
		for i := range c.want {
			ok = ok && strings.HasSuffix(got[i], c.want[i])
		}
		if !ok {
			for i := range got {
				got[i] = got[i][max(0, len(got[i])-60):]
			}
			t.Errorf("%s: %q, %v", name, got, s.Err())
		}
	}
}
