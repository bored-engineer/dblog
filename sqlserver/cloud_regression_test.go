package sqlserver_test

import (
	"strings"
	"testing"

	"github.com/bored-engineer/dblog/sqlserver"
	"github.com/bored-engineer/dblog/sqlserver/logon"
)

// Records of other processes do not cut a deadlock graph short.
func TestInterleavedDeadlockGraph(t *testing.T) {
	lines := []string{
		"2026-12-23 16:12:46.10 spid95s     deadlock-list",
		"2026-12-23 16:12:46.10 spid95s       deadlock victim=process1",
		"2026-12-23 16:12:46.11 spid52      Error: 1, Severity: 16, State: 1.",
		"2026-12-23 16:12:46.11 spid52      other message",
		"2026-12-23 16:12:46.12 spid95s       process-list",
		"2026-12-23 16:12:49.00 spid52      later",
	}
	var events []string
	for _, line := range lines {
		events = append(events, `{"timestamp":1,"logStreamName":"s","message":"`+line+`"}`)
	}
	for name, s := range map[string]interface {
		Scan() bool
		Entry() sqlserver.Entry
	}{
		"file":       sqlserver.NewScanner(strings.NewReader(strings.Join(lines, "\n")+"\n"), sqlserver.ErrorLog),
		"cloudwatch": sqlserver.NewCloudWatchScanner(strings.NewReader(`{"events":[`+strings.Join(events, ",")+`]}`), sqlserver.ErrorLog),
	} {
		var got []string
		for s.Scan() {
			got = append(got, s.Entry().Message)
		}
		if len(got) != 3 || !strings.Contains(got[0], "process-list") || got[1] != "other message" || got[2] != "later" {
			t.Errorf("%s: %q", name, got)
		}
	}
}

func TestAuditConnectionID(t *testing.T) {
	const want = "C297F676-6373-4559-9B68-A7CAE3A39208"
	for _, id := range []string{"76F697C2736359459B68A7CAE3A39208", "0x76F697C2736359459B68A7CAE3A39208", want, strings.ToLower(want)} {
		s := sqlserver.NewAuditScanner(strings.NewReader("event_time,action_id,succeeded,connection_id\n2026-12-23 16:12:46,SL,1," + id + "\n"))
		if !s.Scan() || s.Entry().ConnectionID != want {
			t.Errorf("%s: %q %v", id, s.Entry().ConnectionID, s.Err())
		}
	}
}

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
