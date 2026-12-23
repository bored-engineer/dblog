package postgres

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

var serverVersions = []int{13, 14, 15, 16, 17, 18}

func versionPath(major int, name string) string {
	return filepath.Join("testdata", "versions", fmt.Sprintf("pg%d", major), name)
}

// Each capture holds one server version's output for the same events.
func TestServerVersionsAgreeAcrossFormats(t *testing.T) {
	for _, major := range serverVersions {
		t.Run(fmt.Sprint(major), func(t *testing.T) {
			csvs, _ := loadReal(t, versionPath(major, "postgresql.csv"), NewCSVScanner)
			texts, text := loadReal(t, versionPath(major, "postgresql.log"), NewTextScanner)
			if len(csvs) < 50 || len(texts) != len(csvs) || text.Skipped() != 0 {
				t.Fatalf("csv=%d text=%d skipped=%d", len(csvs), len(texts), text.Skipped())
			}
			if major >= 15 {
				jsons, _ := loadReal(t, versionPath(major, "postgresql.json"), NewJSONScanner)
				if !reflect.DeepEqual(jsons, csvs) {
					t.Error("json and csv differ")
				}
			}
			for i, c := range csvs {
				got := texts[i]
				got.LineNum = 0
				want := textView(c, time.Millisecond, true, false, false)
				// The prefix has %a and %h, and %q leaves them out of
				// background processes.
				want.RemotePort = 0
				if c.RemoteHost != "" {
					want.ApplicationName = c.ApplicationName
				}
				if !reflect.DeepEqual(got, want) {
					t.Errorf("entry %d:\nwant %+v\ntext %+v", i, want, got)
				}
			}
			// The syslog capture also has what was logged before the collector
			// started, and orders processes differently.
			syslogs, syslog := loadReal(t, versionPath(major, "syslog"), NewSyslogScanner)
			if syslog.Skipped() != 0 || len(syslogs) < len(texts) {
				t.Fatalf("syslog=%d text=%d skipped=%d", len(syslogs), len(texts), syslog.Skipped())
			}
			byPID := map[int32][]Entry{}
			for _, e := range syslogs {
				e.LineNum = 0
				byPID[e.Pid] = append(byPID[e.Pid], e)
			}
			want := map[int32][]Entry{}
			for _, e := range texts {
				e.LineNum = 0
				want[e.Pid] = append(want[e.Pid], e)
			}
			for pid, entries := range want {
				got := byPID[pid]
				got = got[max(0, len(got)-len(entries)):]
				if len(got) != len(entries) {
					t.Errorf("pid %d: syslog has %d entries, want %d", pid, len(got), len(entries))
					continue
				}
				for i := range entries {
					if !got[i].Timestamp.Equal(entries[i].Timestamp) && got[i].Timestamp.Sub(entries[i].Timestamp).Abs() > time.Second {
						t.Errorf("pid %d entry %d: %v, want %v", pid, i, got[i].Timestamp, entries[i].Timestamp)
					}
					got[i].Timestamp = entries[i].Timestamp
					if !reflect.DeepEqual(got[i], entries[i]) {
						t.Errorf("pid %d entry %d:\nwant   %+v\nsyslog %+v", pid, i, entries[i], got[i])
					}
				}
			}
		})
	}
}

// A subscription worker reports the FATAL error of the server it connects to.
func TestServerVersionsBackgroundErrors(t *testing.T) {
	for _, major := range serverVersions {
		b, err := os.ReadFile(versionPath(major, "postgresql.log"))
		if err != nil {
			t.Fatal(err)
		}
		// %q%u@%d has no text of its own to tell the lines apart by.
		log := strings.NewReplacer("user=", "", ",db=", "@").Replace(string(b))
		s, err := NewTextScannerWithPrefix(strings.NewReader(log), "%m [%p]: [%l-1] %q%u@%d,app=%a,client=%h ")
		if err != nil {
			t.Fatal(err)
		}
		entries, err := collect(s)
		if err != nil {
			t.Fatal(err)
		}
		found := 0
		for _, e := range entries {
			if strings.Contains(e.Message, "could not connect to the publisher") {
				found++
				if e.ErrorSeverity != "ERROR" || e.User != "" || e.Dbname != "" {
					t.Errorf("%d: %+v", major, e)
				}
			}
		}
		if found == 0 {
			t.Errorf("%d: no worker error", major)
		}
	}
}
