package mariadb_test

import (
	"fmt"
	"strings"

	"github.com/bored-engineer/dblog/mariadb"
)

func ExampleNewScanner() {
	const log = `# Time: 2026-01-01T03:04:05.500000Z
# User@Host: app[app] @ localhost []  Id:  123
# Query_time: 2.100001  Lock_time: 0.000000 Rows_sent: 0  Rows_examined: 42
use shop;
SET timestamp=1767236645;
SELECT * FROM orders;
`
	s := mariadb.NewScanner(strings.NewReader(log), mariadb.SlowLog)
	for s.Scan() {
		e := s.Entry()
		fmt.Println(s.Line(), e.Database, *e.QueryTimeUS, e.Message)
	}
	if err := s.Err(); err != nil {
		fmt.Println(err)
	}
	// Output: 1 shop 2100001 SELECT * FROM orders;
}

func ExampleNewAuditScanner() {
	s := mariadb.NewAuditScanner(strings.NewReader("20261221 08:55:31,db,app,10.0.0.1,27,51,QUERY,shop,'SELECT 1',0,SSL\n"))
	for s.Scan() {
		e := s.Entry()
		fmt.Println(e.Timestamp, e.Username, e.Object, e.ExtraFields)
	}
	if err := s.Err(); err != nil {
		fmt.Println(err)
	}
	// Output: 2026-12-21 08:55:31 +0000 UTC app 'SELECT 1' SSL
}

func ExampleNewJSONScanner() {
	s := mariadb.NewJSONScanner(strings.NewReader(`{"time":"2026-01-01T00:00:00Z","prio":1,"err_code":10068,"subsystem":"Server","msg":"boom"}` + "\n"))
	for s.Scan() {
		e := s.Entry()
		fmt.Println(e.Severity, e.Code, e.Component, e.Message)
	}
	// Output: ERROR MY-010068 Server boom
}
