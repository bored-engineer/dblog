package mysqllog

import (
	"os"
	"strings"
	"testing"
)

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
				for s.Scan() {
					e := s.Entry()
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
				if kind == ErrorLog && !ready || kind != ErrorLog && (!answer || !multiline) {
					t.Fatalf("ready=%v answer=%v multiline=%v", ready, answer, multiline)
				}
			})
		}
	}
}
