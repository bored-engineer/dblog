package sqlserver_test

import (
	"strings"
	"testing"

	"github.com/bored-engineer/dblog/sqlserver"
	"github.com/bored-engineer/dblog/sqlserver/logon"
)

// SQL Server starts each ERRORLOG with a byte order mark, and clients choose
// the user name of a failed login.
func TestCloudWatchByteOrderMarkAndLoginName(t *testing.T) {
	const data = `{"events":[` +
		`{"message":"2026-12-23 16:12:46.74 spid7s      SQL Trace was stopped"},` +
		`{"message":"\ufeff2026-12-23 16:12:48.00 Logon       Login failed for user 'a'. Reason: b'. Reason: Could not find a login. [CLIENT: 6.6.6.6]"}]}`
	s := sqlserver.NewCloudWatchScanner(strings.NewReader(data), sqlserver.ErrorLog)
	var entries []sqlserver.Entry
	for s.Scan() {
		entries = append(entries, s.Entry())
	}
	if s.Err() != nil || len(entries) != 2 {
		t.Fatalf("%+v %v", entries, s.Err())
	}
	login, ok := logon.Parse(entries[1])
	if !ok || login.User != "a'. Reason: b" || login.Reason != "Could not find a login." {
		t.Fatalf("%+v", login)
	}
}
