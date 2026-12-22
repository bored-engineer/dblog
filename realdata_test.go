package mysqllog

import (
	"os"
	"strings"
	"testing"
	"time"
)

var counts = map[string]int{
	"mysql/general": 8, "mysql/slow": 5, "mysql/error": 30,
	"mariadb/general": 7, "mariadb/slow": 3, "mariadb/error": 60,
}

func TestServerLogs(t *testing.T) {
	for _, db := range []string{"mysql", "mariadb"} {
		for name, kind := range map[string]string{"general": GeneralLog, "slow": SlowLog, "error": ErrorLog} {
			t.Run(db+"/"+name, func(t *testing.T) {
				f, err := os.Open("testdata/" + db + "/" + name + ".log")
				if err != nil {
					t.Fatal(err)
				}
				defer f.Close()
				s := NewScanner(f, kind)
				var answer, multiline, ready bool
				records := 0
				var prev time.Time
				for s.Scan() {
					e := s.Entry()
					records++
					if e.Timestamp.IsZero() || e.Timestamp.Before(prev) && kind != ErrorLog {
						t.Errorf("line %d: timestamp %v after %v", s.Line(), e.Timestamp, prev)
					}
					prev = e.Timestamp
					if kind != ErrorLog && e.ThreadID == "" || kind == GeneralLog && e.Command == "" || kind == SlowLog && (e.UserHost == "" || e.QueryTimeUS == nil) {
						t.Errorf("line %d: incomplete record %+v", s.Line(), e)
					}
					if strings.Contains(e.Message, "ready for connections") && !e.Timestamp.IsZero() {
						ready = true
					}
					if strings.TrimSuffix(e.Message, ";") == "SELECT 42 AS answer" {
						answer = !e.Timestamp.IsZero() && e.ThreadID != ""
						if kind == SlowLog && e.QueryTimeUS == nil {
							t.Error("missing query time")
						}
					}
					if strings.TrimSuffix(e.Message, ";") == "SELECT 'first\nsecond' AS multiline" {
						multiline = true
					}
				}
				if err := s.Err(); err != nil {
					t.Fatal(err)
				}
				if want := counts[db+"/"+name]; records != want || s.Skipped() != 0 {
					t.Errorf("got %d records, want %d; skipped %d lines", records, want, s.Skipped())
				}
				if kind == ErrorLog && !ready || kind != ErrorLog && (!answer || !multiline) {
					t.Fatalf("ready=%v answer=%v multiline=%v", ready, answer, multiline)
				}
			})
		}
	}
}
