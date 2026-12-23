package sqlserver_test

import (
	"fmt"
	"strings"

	"github.com/bored-engineer/dblog/sqlserver"
	"github.com/bored-engineer/dblog/sqlserver/logon"
)

func ExampleNewScanner() {
	const log = `2026-07-18 14:23:05.12 Logon       Error: 18456, Severity: 14, State: 8.
2026-07-18 14:23:05.12 Logon       Login failed for user 'sa'. Reason: Password did not match that for the login provided. [CLIENT: 10.0.0.5]
`
	s := sqlserver.NewScanner(strings.NewReader(log), sqlserver.ErrorLog)
	for s.Scan() {
		e := s.Entry()
		if auth, ok := logon.Parse(e); ok {
			fmt.Println(s.Line(), *e.ErrorNumber, auth.Event, auth.User, auth.Client)
		}
	}
	if err := s.Err(); err != nil {
		fmt.Println(err)
	}
	// Output: 1 18456 failed sa 10.0.0.5
}

func ExampleNewScanner_agent() {
	const log = `2026-07-18 14:23:11 - ! [298] SQLServer Error: 15404, Permission denied. [SQLSTATE 42000]
`
	s := sqlserver.NewScanner(strings.NewReader(log), sqlserver.AgentLog)
	for s.Scan() {
		e := s.Entry()
		fmt.Println(e.Level, *e.MessageID, *e.ErrorNumber, e.SQLState)
	}
	// Output: ERROR 298 15404 42000
}

func ExampleNewAuditScanner() {
	const audit = `{"event_time":"2026-07-18T14:23:07.450Z","action_id":"SL  ","succeeded":true,"session_id":52,"server_principal_name":"app","database_name":"shop","statement":"SELECT 1"}` + "\n"
	s := sqlserver.NewAuditScanner(strings.NewReader(audit))
	for s.Scan() {
		e := s.Entry()
		fmt.Println(e.ActionID, *e.Succeeded, e.ServerPrincipalName, e.DatabaseName, e.Statement)
	}
	// Output: SL true app shop SELECT 1
}
