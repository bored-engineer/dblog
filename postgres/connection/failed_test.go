package connection

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/bored-engineer/dblog/postgres"
)

func TestParseFailed(t *testing.T) {
	for _, tc := range []struct {
		msg, detail string
		want        Entry
	}{
		{`password authentication failed for user "a"b"`, "Password does not match for user \"a\".\nConnection matched file \"/etc/pg hba.conf\" line 7: \"host all\"",
			Entry{FailureReason: FailureAuthentication, AuthMethod: "password", User: `a"b`, HBAFile: "/etc/pg hba.conf", HBALine: 7}},
		{`"trust" authentication failed for user "a"`, `Connection matched pg_hba.conf line 3: "x"`,
			Entry{FailureReason: FailureAuthentication, AuthMethod: "trust", User: "a", HBAFile: "pg_hba.conf", HBALine: 3}},
		{`OAuth bearer authentication failed for user "a"`, "", Entry{FailureReason: FailureAuthentication, AuthMethod: "oauth", User: "a"}},
		{`certificate authentication failed for user "alice": client certificate contains no user name`, "", Entry{FailureReason: FailureAuthentication, AuthMethod: "certificate", User: "alice"}},
		{`certificate authentication failed for user "alice": unable to retrieve subject DN`, "", Entry{FailureReason: FailureAuthentication, AuthMethod: "certificate", User: "alice"}},
		{`authentication failed for user "a": host rejected`, "", Entry{FailureReason: FailureHBARejected, User: "a"}},
		{`no pg_hba.conf entry for host "::1", user "a", database "d", SSL off`, "", Entry{FailureReason: FailureNoHBAEntry, User: "a", Dbname: "d", RemoteHost: "::1"}},
		{`no pg_hba.conf entry for replication connection from host "::1", user "a", no encryption`, "", Entry{FailureReason: FailureNoHBAEntry, User: "a", RemoteHost: "::1"}},
		{`pg_hba.conf rejects replication connection for host "h", user "a", SSL encryption`, "", Entry{FailureReason: FailureHBARejected, User: "a", RemoteHost: "h"}},
		{`role "a" does not exist`, "", Entry{FailureReason: FailureUnknownRole, User: "a"}},
		{`database "d" does not exist`, "", Entry{FailureReason: FailureUnknownDatabase, Dbname: "d"}},
		{`role "a" is not permitted to log in`, "", Entry{FailureReason: FailureLoginNotPermitted, User: "a"}},
		{`permission denied for database "d"`, "User does not have CONNECT privilege.", Entry{FailureReason: FailurePermissionDenied, Dbname: "d"}},
		{`database "d" is not currently accepting connections`, "", Entry{FailureReason: FailureDatabaseUnavailable, Dbname: "d"}},
		{`cannot connect to invalid database "d"`, "", Entry{FailureReason: FailureDatabaseUnavailable, Dbname: "d"}},
		{`too many connections for role "a"`, "", Entry{FailureReason: FailureTooManyConnections, User: "a"}},
		{`too many connections for database "d"`, "", Entry{FailureReason: FailureTooManyConnections, Dbname: "d"}},
		{`sorry, too many clients already`, "", Entry{FailureReason: FailureTooManyConnections}},
		{`remaining connection slots are reserved for non-replication superuser connections`, "", Entry{FailureReason: FailureTooManyConnections}},
		{`remaining connection slots are reserved for roles with the SUPERUSER attribute`, "", Entry{FailureReason: FailureTooManyConnections}},
		{`number of requested standby connections exceeds "max_wal_senders" (currently 1)`, "", Entry{FailureReason: FailureTooManyConnections}},
	} {
		tc.want.Event = EventFailed
		if got, ok := Parse(postgres.Entry{ErrorSeverity: "FATAL", Message: tc.msg, Detail: tc.detail}); !ok || got != tc.want {
			t.Errorf("%s: ok=%v\ngot  %+v\nwant %+v", tc.msg, ok, got, tc.want)
		}
		if got, ok := Parse(postgres.Entry{ErrorSeverity: "ERROR", Message: tc.msg}); ok {
			t.Errorf("accepted an ERROR: %+v", got)
		}
	}
	if got, ok := Parse(postgres.Entry{ErrorSeverity: "FATAL", Message: "the database system is starting up"}); ok {
		t.Errorf("%+v", got)
	}
}

func TestParseInvalid(t *testing.T) {
	for _, msg := range []string{
		"connection received: port=1",
		"connection authenticated: nobody",
		`connection authenticated: identity="a"`,
		"connection authorized: database=d",
		"connection ready: setup total, fork=1 s, authentication=x ms",
		"disconnection: session time: 0:00:01.500",
		"disconnection: session time: 0:00:01.500 user=a",
		"disconnection: session time: 0:00:61.500 user=a database=b",
		"disconnection: session time: 1.500 user=a database=b",
	} {
		if e, ok := Parse(postgres.Entry{ErrorSeverity: "LOG", Message: msg}); ok {
			t.Errorf("accepted %q: %+v", msg, e)
		}
	}
}

func TestRealFailures(t *testing.T) {
	for major := 13; major <= 18; major++ {
		f, err := os.Open(filepath.Join("..", "testdata", "versions", fmt.Sprintf("pg%d", major), "postgresql.csv"))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		got := map[string]Entry{}
		for s := postgres.NewCSVScanner(f); s.Scan(); {
			if e, ok := Parse(s.Entry()); ok && e.Event == EventFailed {
				got[e.FailureReason] = e
			}
		}
		for _, reason := range []string{FailureAuthentication, FailureNoHBAEntry, FailureHBARejected, FailureUnknownRole, FailureUnknownDatabase} {
			if _, ok := got[reason]; !ok {
				t.Errorf("%d: no %s", major, reason)
			}
		}
		if e := got[FailureAuthentication]; e.User != "pwuser" || e.HBALine != 1 {
			t.Errorf("%d: %+v", major, e)
		}
	}
}
