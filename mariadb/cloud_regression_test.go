package mariadb_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/bored-engineer/dblog/mariadb"
)

// Export files are not in time order, so the line before is not always the one
// an untimed line takes its time from.
func TestCloudWatchExportOrder(t *testing.T) {
	s := mariadb.NewCloudWatchScanner(strings.NewReader(
		"2026-12-23T22:00:06.000Z \t\t     3 Query\tSELECT 1\n"+
			"2026-12-23T21:59:58.000Z 261223 21:59:58\t     3 Query\tSELECT 2\n"+
			"2026-12-23T22:00:06.000Z \t\t     3 Query\tSELECT 3\n"), mariadb.GeneralLog)
	var got []string
	for s.Scan() {
		got = append(got, s.Entry().Timestamp.Format(time.TimeOnly))
	}
	if strings.Join(got, " ") != "22:00:06 21:59:58 22:00:06" || s.Err() != nil {
		t.Fatal(got, s.Err())
	}
}

func TestCloudWatchLargeAndHeaderEvents(t *testing.T) {
	const head = "2026-12-23T22:00:00.000000Z\t   48 Query\tSELECT '"
	long := head + strings.Repeat("M", 262110-len(head))
	data, err := json.Marshal(map[string]any{"events": []map[string]any{
		{"logStreamName": "s", "timestamp": 1, "message": long},
		{"logStreamName": "s", "timestamp": 2, "message": "2026-12-23T22:00:05.000000Z\t   49 Query\tSELECT 2"},
		{"logStreamName": "s", "timestamp": 2, "message": "Time                 Id Command    Argument"},
		{"logStreamName": "s", "timestamp": 3, "message": "2026-12-23T22:00:06.000000Z\t   49 Query\tSELECT 3\nTime\t\t    Id Command\tArgument"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	s := mariadb.NewCloudWatchScanner(strings.NewReader(string(data)), mariadb.GeneralLog)
	var got []string
	for s.Scan() {
		m := s.Entry().Message
		got = append(got, m[max(0, len(m)-8):])
	}
	if strings.Join(got, "|") != "MMMMMMMM|SELECT 2|SELECT 3" || s.Err() != nil {
		t.Fatalf("%q %v", got, s.Err())
	}
}

func TestAuditQuotedDatabase(t *testing.T) {
	s := mariadb.NewAuditScanner(strings.NewReader("20261223 22:04:16,h,app,1.2.3.4,25,7,QUERY,`a``b`,'select 1',0,,\n"))
	if !s.Scan() || s.Entry().Database != "a`b" {
		t.Fatalf("%+v %v", s.Entry(), s.Err())
	}
}

func TestAuditDatabaseComma(t *testing.T) {
	for line, object := range map[string]string{
		"20261223 22:04:16,h,app,1.2.3.4,25,0,CONNECT,a,b,,0,SSL":         "",
		"20261223 22:04:16,h,app,1.2.3.4,25,0,FAILED_CONNECT,a,b,,1045":   "",
		"20261223 22:04:16,h,app,1.2.3.4,25,7,QUERY,a,b,'select 1,''x',0": "'select 1,''x'",
		"20261223 22:04:16,h,app,1.2.3.4,25,7,QUERY,a,b,'select 1',0,,":   "'select 1'",
	} {
		s := mariadb.NewAuditScanner(strings.NewReader(line + "\n"))
		if !s.Scan() {
			t.Fatal(line, s.Err())
		}
		e := s.Entry()
		// The object of a statement is its quoted text.
		if e.Database != "a,b" || (object == "") != (e.Object == "") {
			t.Errorf("%s: database %q, object %q", line, e.Database, e.Object)
		}
	}
}
