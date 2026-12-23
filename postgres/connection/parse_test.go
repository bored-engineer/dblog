package connection

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bored-engineer/dblog/postgres"
)

func TestParseEvents(t *testing.T) {
	t.Run("received", func(t *testing.T) {
		e, ok := Parse(postgres.Entry{ErrorSeverity: "LOG", Message: "connection received: host=203.0.113.10 port=51979"})
		if !ok || e.Event != "received" || e.RemoteHost != "203.0.113.10" || e.RemotePort != 51979 {
			t.Fatalf("%+v", e)
		}
		e, ok = Parse(postgres.Entry{ErrorSeverity: "LOG", Message: "connection received: host=[local]"})
		if !ok || e.Event != "received" || e.RemoteHost != "[local]" || e.RemotePort != 0 {
			t.Fatalf("%+v", e)
		}
	})

	t.Run("authenticated", func(t *testing.T) {
		e, ok := Parse(postgres.Entry{ErrorSeverity: "LOG", Message: `connection authenticated: identity="iam_user" method=pam (/rdsdbdata/config/pg_hba.conf:13)`})
		if !ok || e.Event != "authenticated" || e.Identity != "iam_user" || e.AuthMethod != "pam" || e.HBAFile != "/rdsdbdata/config/pg_hba.conf" || e.HBALine != 13 {
			t.Fatalf("%+v", e)
		}
		e, ok = Parse(postgres.Entry{ErrorSeverity: "LOG", Message: `connection authenticated: user="alice@example.com" method=trust (/etc/pg_hba.conf:119)`})
		if !ok || e.Event != "authenticated" || e.Identity != "alice@example.com" || e.AuthMethod != "trust" || e.HBALine != 119 {
			t.Fatalf("%+v", e)
		}
	})

	t.Run("authorized with SSL and GSS", func(t *testing.T) {
		e, ok := Parse(postgres.Entry{
			ErrorSeverity: "LOG",
			Message:       "connection authorized: user=iam_user database=postgres application_name=my app SSL enabled (protocol=TLSv1.3, cipher=TLS_AES_256_GCM_SHA384, bits=256)",
		})
		if !ok || e.Event != "authorized" || e.User != "iam_user" || e.Dbname != "postgres" || e.ApplicationName != "my app" || !e.SSL || e.SSLProtocol != "TLSv1.3" || e.SSLCipher != "TLS_AES_256_GCM_SHA384" || e.SSLBits != 256 {
			t.Fatalf("%+v", e)
		}
		e, ok = Parse(postgres.Entry{
			ErrorSeverity: "LOG",
			Message:       "replication connection authorized: user=repl GSS (authenticated=yes, encrypted=yes, delegated_credentials=no, principal=repl@EXAMPLE.COM)",
		})
		if !ok || e.Event != "replication_authorized" || e.User != "repl" || !e.GSS || !e.GSSAuthenticated || !e.GSSEncrypted || e.GSSDelegated == nil || *e.GSSDelegated || e.GSSPrincipal != "repl@EXAMPLE.COM" {
			t.Fatalf("%+v", e)
		}
	})

	t.Run("ready", func(t *testing.T) {
		e, ok := Parse(postgres.Entry{ErrorSeverity: "LOG", Message: "connection ready: setup total=205.962 ms, fork=0.655 ms, authentication=64.321 ms"})
		if !ok || e.Event != "ready" || e.SetupTotal == nil || *e.SetupTotal != 205962*time.Microsecond || *e.ForkTime != 655*time.Microsecond || *e.AuthTime != 64321*time.Microsecond {
			t.Fatalf("%+v", e)
		}
	})

	t.Run("disconnected", func(t *testing.T) {
		e, ok := Parse(postgres.Entry{ErrorSeverity: "LOG", Message: "disconnection: session time: 0:00:11.160 user=iam_user database=postgres host=203.0.113.10 port=52006"})
		if !ok || e.Event != "disconnected" || e.SessionTime == nil || *e.SessionTime != 11160*time.Millisecond || e.User != "iam_user" || e.Dbname != "postgres" || e.RemoteHost != "203.0.113.10" || e.RemotePort != 52006 {
			t.Fatalf("%+v", e)
		}
		// Overflowing hours or malformed milliseconds are rejected.
		for _, bad := range []string{
			"disconnection: session time: 999999999:00:00.000 user=u database=d host=h",
			"disconnection: session time: 0:00:01.5 user=u database=d host=h",
		} {
			if e, ok := Parse(postgres.Entry{ErrorSeverity: "LOG", Message: bad}); ok {
				t.Fatalf("accepted %q: %+v", bad, e)
			}
		}
	})

	t.Run("delimiter strings in values", func(t *testing.T) {
		e, ok := Parse(postgres.Entry{
			ErrorSeverity: "LOG",
			Message:       `connection authorized: user=alice database=db application_name=x SSL enabled (fake) SSL enabled (protocol=TLSv1.3, cipher=AES, bits=256)`,
		})
		if !ok || e.ApplicationName != "x SSL enabled (fake)" || !e.SSL || e.SSLProtocol != "TLSv1.3" || e.SSLBits != 256 {
			t.Fatalf("%+v %v", e, ok)
		}
		e, ok = Parse(postgres.Entry{
			ErrorSeverity: "LOG",
			Message:       `connection authenticated: identity="a" method=fake" method=scram-sha-256 (/etc/pg_hba.conf:5)`,
		})
		if !ok || e.Identity != `a" method=fake` || e.AuthMethod != "scram-sha-256" || e.HBALine != 5 {
			t.Fatalf("%+v %v", e, ok)
		}
		// A username containing " port=" must not break local disconnection parsing.
		e, ok = Parse(postgres.Entry{
			ErrorSeverity: "LOG",
			Message:       "disconnection: session time: 0:00:01.000 user=foo port=123 database=mydb host=[local]",
		})
		if !ok || e.User != "foo port=123" || e.Dbname != "mydb" || e.RemoteHost != "[local]" || e.RemotePort != 0 {
			t.Fatalf("local disconnection with port= in user: %+v %v", e, ok)
		}
	})

	t.Run("real RDS IAM capture", func(t *testing.T) {
		f, err := os.Open(filepath.Join("..", "testdata", "rds-iam", "postgresql.log"))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		s := postgres.NewTextScanner(f)
		counts := map[string]int{}
		for s.Scan() {
			if c, ok := Parse(s.Entry()); ok {
				counts[c.Event]++
			}
		}
		if s.Err() != nil {
			t.Fatal(s.Err())
		}
		for _, want := range []string{"received", "authenticated", "authorized", "ready", "disconnected"} {
			if counts[want] == 0 {
				t.Errorf("expected %s events in rds-iam capture, got %v", want, counts)
			}
		}
	})
}

func FuzzParse(f *testing.F) {
	f.Add("connection received: host=127.0.0.1 port=5432")
	f.Add(`connection authenticated: identity="alice" method=scram-sha-256 (/etc/pg_hba.conf:1)`)
	f.Add("connection authorized: user=alice database=db SSL enabled (protocol=TLSv1.3, cipher=TLS_AES_256_GCM_SHA384, bits=256)")
	f.Add("connection ready: setup total=1.234 ms, fork=0.100 ms, authentication=0.500 ms")
	f.Add("disconnection: session time: 1:02:03.456 user=alice database=db host=127.0.0.1 port=5432")
	f.Fuzz(func(t *testing.T, msg string) {
		e, ok := Parse(postgres.Entry{ErrorSeverity: "LOG", Message: msg})
		if ok && e.Event == "" {
			t.Fatalf("empty event: %+v", e)
		}
	})
}

func TestConnectionSuffixes(t *testing.T) {
	const prefix = "connection authorized: user=u database=db application_name="
	for _, app := range []string{"client SSL enabled (fake)", "client GSS (test)"} {
		e, ok := Parse(postgres.Entry{Message: prefix + app})
		if !ok || e.ApplicationName != app || e.SSL || e.GSS {
			t.Errorf("%+v", e)
		}
	}
	e, ok := Parse(postgres.Entry{Message: prefix + "app GSS (authenticated=yes, encrypted=no, principal=last, first)"})
	if !ok || !e.GSS || e.GSSDelegated != nil || e.GSSPrincipal != "last, first" {
		t.Errorf("%+v", e)
	}
	for _, msg := range []string{"connection ready: fork=1 ms, other=2 ms", "connection ready: fork=1 ms, fork=2 ms", "connection ready: fork=1 ms, authentication=x ms"} {
		if _, ok := Parse(postgres.Entry{Message: msg}); ok {
			t.Errorf("partial parse of %q", msg)
		}
	}
}

func TestRepeatedConnectionLabels(t *testing.T) {
	for _, pg := range []postgres.Entry{
		{User: "alice", Dbname: "shop", ApplicationName: "client application_name=worker", Message: "connection authorized: user=alice database=shop application_name=client application_name=worker"},
		{User: "alice", Dbname: "shop database=test", Message: "connection authorized: user=alice database=shop database=test"},
		{User: "alice", Dbname: "shop database=test", Message: "disconnection: session time: 0:00:01.000 user=alice database=shop database=test host=h"},
		{User: "alice database=test", Dbname: "shop", Message: "connection authorized: user=alice database=test database=shop"},
	} {
		if e, ok := Parse(pg); !ok || e.User != pg.User || e.Dbname != pg.Dbname || e.ApplicationName != pg.ApplicationName {
			t.Errorf("misparsed %q: %+v", pg.Message, e)
		}
		if _, ok := Parse(postgres.Entry{Message: pg.Message}); ok {
			t.Errorf("guessed ambiguous fields in %q", pg.Message)
		}
	}
}

func TestPG13SSLCompression(t *testing.T) {
	for _, comp := range []string{"off", "on"} {
		msg := "connection authorized: user=alice database=shop SSL enabled (protocol=TLSv1.3, cipher=TLS_AES_256_GCM_SHA384, bits=256, compression=" + comp + ")"
		e, ok := Parse(postgres.Entry{ErrorSeverity: "LOG", Message: msg})
		if !ok || !e.SSL || e.SSLProtocol != "TLSv1.3" || e.SSLCipher != "TLS_AES_256_GCM_SHA384" || e.SSLBits != 256 || e.User != "alice" || e.Dbname != "shop" {
			t.Errorf("compression=%s: ok=%v got %+v", comp, ok, e)
		}
	}
}

func TestUnrecognizedSuffixAndEnvelopeMismatch(t *testing.T) {
	// Future SSL/GSS suffix fields must not be swallowed into application_name or database.
	for _, pg := range []postgres.Entry{
		{ErrorSeverity: "LOG", Message: "connection authorized: user=alice database=shop SSL enabled (protocol=TLSv1.3, cipher=TLS_AES_256_GCM_SHA384, bits=256, alpn=postgresql)"},
		{ErrorSeverity: "LOG", Message: "connection authorized: user=alice database=shop application_name=app GSS (authenticated=yes, encrypted=yes, future=1)"},
		{ErrorSeverity: "LOG", User: "alice", Dbname: "shop", ApplicationName: "app", Message: "connection authorized: user=alice database=shop application_name=app SSL enabled (alpn=postgresql)"},
		{ErrorSeverity: "LOG", User: "bob", Dbname: "shop", Message: "connection authorized: user=alice database=shop"},
		{ErrorSeverity: "LOG", User: "alice", Dbname: "other", Message: "disconnection: session time: 0:00:01.000 user=alice database=shop host=127.0.0.1 port=5432"},
	} {
		if e, ok := Parse(pg); ok {
			t.Errorf("accepted mangled/mismatched entry %q: %+v", pg.Message, e)
		}
	}
	// Logical replication omits database= in the message even when envelope Dbname is set.
	e, ok := Parse(postgres.Entry{
		ErrorSeverity: "LOG",
		User:          "repl",
		Dbname:        "shop",
		Message:       "replication connection authorized: user=repl application_name=sub1",
	})
	if !ok || e.Event != EventReplicationAuthorized || e.User != "repl" || e.Dbname != "shop" || e.ApplicationName != "sub1" {
		t.Fatalf("logical replication authorized: ok=%v got %+v", ok, e)
	}
}
