// Package logon parses SQL Server authentication and connection handshake
// messages from ERRORLOG entries.
package logon

import (
	"regexp"
	"strings"
	"time"

	"github.com/bored-engineer/dblog/sqlserver"
)

// Logon event types.
const (
	EventSucceeded       = "succeeded"
	EventFailed          = "failed"
	EventHandshakeFailed = "handshake_failed"
)

// Authentication methods reported by "Login succeeded".
const (
	AuthSQL        = "sql"
	AuthWindows    = "windows"
	AuthIntegrated = "integrated"
	AuthEntra      = "entra"
)

// Entry holds context and structured login or connection handshake details.
type Entry struct {
	Timestamp   time.Time
	ProcessInfo string
	SPID        *int32
	ErrorNumber *int32
	Severity    *int32
	State       *int32
	// Event is "succeeded", "failed", or "handshake_failed".
	Event string
	User  string
	// AuthMethod is "sql", "windows", "integrated", "entra", or the raw
	// method string if unrecognized.
	AuthMethod string
	// Database is set when a login fails opening an explicit database.
	Database string
	Reason   string
	// OSCode is the hex Windows/SSPI status code (e.g. "0x8009030c") when present.
	OSCode string
	// Client is the "[CLIENT: ...]" address or transport (e.g. "10.0.0.5",
	// "<local machine>", "<named pipe>").
	Client string
}

var (
	sspiRE   = regexp.MustCompile(`^SSPI handshake failed with error code (0x[0-9a-fA-F]+)(?:, state \d+)? while establishing a connection with integrated security; the connection has been closed\.(?:\s*Reason:\s*(.*))?$`)
	openDBRE = regexp.MustCompile(`^Failed to open the explicitly specified database '(.*)'\.$`)
)

// Parse extracts a logon or connection handshake event from a SQL Server
// ErrorLog entry.
func Parse(src sqlserver.Entry) (Entry, bool) {
	if src.Stream != "" && src.Stream != sqlserver.ErrorLog {
		return Entry{}, false
	}
	msg := strings.TrimSpace(src.Message)
	if msg == "" || strings.Contains(msg, "\n") {
		return Entry{}, false
	}
	client, body, hasClient := cutClient(msg)
	if !hasClient {
		return Entry{}, false
	}
	e := Entry{
		Timestamp:   src.Timestamp,
		ProcessInfo: src.ProcessInfo,
		SPID:        src.SPID,
		ErrorNumber: src.ErrorNumber,
		Severity:    src.Severity,
		State:       src.State,
		Client:      client,
	}
	switch {
	case strings.HasPrefix(body, "Login succeeded for user '"):
		rest := body[len("Login succeeded for user '"):]
		rest, ok := strings.CutSuffix(rest, " authentication.")
		if !ok {
			return Entry{}, false
		}
		idx := strings.LastIndex(rest, "'. Connection made using ")
		if idx < 0 {
			return Entry{}, false
		}
		user := rest[:idx]
		rawMethod := rest[idx+len("'. Connection made using "):]
		if rawMethod == "" {
			return Entry{}, false
		}
		e.Event = EventSucceeded
		e.User = user
		e.AuthMethod = normalizeAuthMethod(rawMethod)
		return e, true

	case strings.HasPrefix(body, "Login failed for user '"):
		rest := body[len("Login failed for user '"):]
		e.Event = EventFailed
		// The client chooses the user name, which can hold a reason of its
		// own. The server's is the last. A locked-out account's message lacks
		// the space.
		sep := "'. Reason: "
		i := strings.LastIndex(rest, sep)
		if i < 0 {
			sep = "'.Reason: "
			i = strings.LastIndex(rest, sep)
		}
		ok := i >= 0
		var user, reason string
		if ok {
			user, reason = rest[:i], rest[i+len(sep):]
		}
		if ok {
			e.User = user
			e.Reason = strings.TrimSpace(reason)
			if m := openDBRE.FindStringSubmatch(e.Reason); m != nil {
				e.Database = m[1]
			}
			return e, true
		}
		if user, ok := strings.CutSuffix(rest, "'."); ok {
			e.User = user
			return e, true
		}
		return Entry{}, false

	case strings.HasPrefix(body, "Login failed. "):
		reason := strings.TrimSpace(strings.TrimPrefix(body, "Login failed. "))
		if reason == "" {
			return Entry{}, false
		}
		e.Event = EventFailed
		e.Reason = reason
		return e, true

	case strings.HasPrefix(body, "SSPI handshake failed "):
		m := sspiRE.FindStringSubmatch(body)
		if m == nil {
			return Entry{}, false
		}
		e.Event = EventHandshakeFailed
		e.AuthMethod = AuthIntegrated
		e.OSCode = m[1]
		e.Reason = strings.TrimSpace(m[2])
		return e, true

	case strings.HasPrefix(body, "Encryption is required to connect to this server "),
		strings.HasPrefix(body, "Length specified in network packet payload did not match "),
		strings.HasPrefix(body, "The client was unable to establish a connection because of an error during connection initialization process before login."):
		e.Event = EventHandshakeFailed
		e.Reason = body
		return e, true
	}
	return Entry{}, false
}

func cutClient(msg string) (client, before string, ok bool) {
	if !strings.HasSuffix(msg, "]") {
		return "", "", false
	}
	idx := strings.LastIndex(msg, "[CLIENT:")
	if idx <= 0 {
		return "", "", false
	}
	client = strings.TrimSpace(msg[idx+len("[CLIENT:") : len(msg)-1])
	if client == "" {
		return "", "", false
	}
	before = strings.TrimSpace(msg[:idx])
	return client, before, before != ""
}

func normalizeAuthMethod(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "sql server":
		return AuthSQL
	case "windows":
		return AuthWindows
	case "integrated":
		return AuthIntegrated
	case "microsoft entra", "azure active directory":
		return AuthEntra
	default:
		return strings.ToLower(strings.TrimSpace(s))
	}
}
