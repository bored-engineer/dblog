package logon_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/bored-engineer/dblog/sqlserver"
	"github.com/bored-engineer/dblog/sqlserver/logon"
)

func ExampleParse() {
	errNum, sev, state := int32(18456), int32(14), int32(8)
	e := sqlserver.Entry{
		Timestamp:   time.Date(2026, 7, 18, 14, 23, 5, 0, time.UTC),
		Stream:      sqlserver.ErrorLog,
		ProcessInfo: "Logon",
		ErrorNumber: &errNum,
		Severity:    &sev,
		State:       &state,
		Message:     "Login failed for user 'sa'. Reason: Password did not match that for the login provided. [CLIENT: 10.0.0.5]",
	}
	if auth, ok := logon.Parse(e); ok {
		fmt.Println(auth.Event, auth.User, auth.Client)
	}
	// Output: failed sa 10.0.0.5
}

func TestParseLogon(t *testing.T) {
	cases := []struct {
		name string
		msg  string
		want logon.Entry
		ok   bool
	}{
		{
			name: "sql auth succeeded",
			msg:  "Login succeeded for user 'app'. Connection made using SQL Server authentication. [CLIENT: 10.0.0.8]",
			want: logon.Entry{Event: logon.EventSucceeded, User: "app", AuthMethod: logon.AuthSQL, Client: "10.0.0.8"},
			ok:   true,
		},
		{
			name: "windows auth succeeded local",
			msg:  `Login succeeded for user 'CONTOSO\svc_app'. Connection made using Windows authentication. [CLIENT: <local machine>]`,
			want: logon.Entry{Event: logon.EventSucceeded, User: `CONTOSO\svc_app`, AuthMethod: logon.AuthWindows, Client: "<local machine>"},
			ok:   true,
		},
		{
			name: "entra auth succeeded",
			msg:  "Login succeeded for user 'bob@contoso.com'. Connection made using Microsoft Entra authentication. [CLIENT: 203.0.113.9]",
			want: logon.Entry{Event: logon.EventSucceeded, User: "bob@contoso.com", AuthMethod: logon.AuthEntra, Client: "203.0.113.9"},
			ok:   true,
		},
		{
			name: "failed explicit database",
			msg:  "Login failed for user 'app'. Reason: Failed to open the explicitly specified database 'shop'. [CLIENT: 10.0.0.8]",
			want: logon.Entry{
				Event:    logon.EventFailed,
				User:     "app",
				Database: "shop",
				Reason:   "Failed to open the explicitly specified database 'shop'.",
				Client:   "10.0.0.8",
			},
			ok: true,
		},
		{
			name: "failed without reason",
			msg:  `Login failed for user 'NT AUTHORITY\ANONYMOUS LOGON'. [CLIENT: 10.0.0.12]`,
			want: logon.Entry{Event: logon.EventFailed, User: `NT AUTHORITY\ANONYMOUS LOGON`, Client: "10.0.0.12"},
			ok:   true,
		},
		{
			name: "untrusted domain login failed",
			msg:  "Login failed. The login is from an untrusted domain and cannot be used with Windows authentication. [CLIENT: 10.0.0.15]",
			want: logon.Entry{
				Event:  logon.EventFailed,
				Reason: "The login is from an untrusted domain and cannot be used with Windows authentication.",
				Client: "10.0.0.15",
			},
			ok: true,
		},
		{
			name: "sspi handshake failed",
			msg:  "SSPI handshake failed with error code 0x8009030c, state 14 while establishing a connection with integrated security; the connection has been closed. Reason: AcceptSecurityContext failed. [CLIENT: 10.0.0.20]",
			want: logon.Entry{
				Event:      logon.EventHandshakeFailed,
				AuthMethod: logon.AuthIntegrated,
				OSCode:     "0x8009030c",
				Reason:     "AcceptSecurityContext failed.",
				Client:     "10.0.0.20",
			},
			ok: true,
		},
		{
			name: "encryption handshake failed",
			msg:  "Encryption is required to connect to this server but the client library does not support encryption; the connection has been closed. Please upgrade your client library. [CLIENT: 10.0.0.30]",
			want: logon.Entry{
				Event:  logon.EventHandshakeFailed,
				Reason: "Encryption is required to connect to this server but the client library does not support encryption; the connection has been closed. Please upgrade your client library.",
				Client: "10.0.0.30",
			},
			ok: true,
		},
		{
			name: "unrelated message",
			msg:  "Starting up database 'shop'.",
			ok:   false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := logon.Parse(sqlserver.Entry{Stream: sqlserver.ErrorLog, Message: tc.msg})
			if ok != tc.ok {
				t.Fatalf("ok=%v, want %v (got=%+v)", ok, tc.ok, got)
			}
			if ok && got != tc.want {
				t.Fatalf("got  %+v\nwant %+v", got, tc.want)
			}
		})
	}
}

func FuzzParse(f *testing.F) {
	f.Add("Login succeeded for user 'app'. Connection made using SQL Server authentication. [CLIENT: 10.0.0.8]")
	f.Add("Login failed for user 'sa'. Reason: Password did not match. [CLIENT: 10.0.0.5]")
	f.Add("SSPI handshake failed with error code 0x8009030c, state 14 while establishing a connection with integrated security; the connection has been closed. Reason: AcceptSecurityContext failed. [CLIENT: 10.0.0.20]")
	f.Fuzz(func(t *testing.T, msg string) {
		got, ok := logon.Parse(sqlserver.Entry{Stream: sqlserver.ErrorLog, Message: msg})
		if ok && (got.Event == "" || got.Client == "") {
			t.Fatalf("incomplete parsed entry %+v from %q", got, msg)
		}
	})
}
