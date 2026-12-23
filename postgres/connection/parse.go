// Package connection parses PostgreSQL log_connections and log_disconnections
// lifecycle events (received, authenticated, authorized, ready, disconnected),
// and failed connection attempts.
package connection

import (
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/bored-engineer/dblog/postgres"
	"github.com/bored-engineer/dblog/postgres/internal/pgtime"
)

// Connection lifecycle event types.
const (
	EventReceived              = "received"
	EventAuthenticated         = "authenticated"
	EventAuthorized            = "authorized"
	EventReplicationAuthorized = "replication_authorized"
	EventReady                 = "ready"
	EventDisconnected          = "disconnected"
	EventFailed                = "failed"
)

// Reasons for an EventFailed.
const (
	FailureAuthentication  = "authentication_failed"
	FailureNoHBAEntry      = "no_hba_entry"
	FailureHBARejected     = "hba_rejected"
	FailureUnknownRole     = "unknown_role"
	FailureUnknownDatabase = "unknown_database"
	// FailureLoginNotPermitted reports a role without the LOGIN attribute.
	FailureLoginNotPermitted = "login_not_permitted"
	// FailurePermissionDenied reports a role without CONNECT on the database.
	FailurePermissionDenied = "permission_denied"
	// FailureTooManyConnections reports a server, role or database limit.
	FailureTooManyConnections = "too_many_connections"
	// FailureDatabaseUnavailable reports a database that is invalid or does
	// not allow connections.
	FailureDatabaseUnavailable = "database_unavailable"
)

// Entry holds session context and structured connection lifecycle details.
type Entry struct {
	Timestamp       time.Time
	User            string
	Dbname          string
	Pid             int32
	RemoteHost      string
	RemotePort      uint16
	SessionID       string
	ApplicationName string
	// Event is "received", "authenticated", "authorized",
	// "replication_authorized", "ready", "disconnected", or "failed".
	Event            string
	Identity         string
	AuthMethod       string
	HBAFile          string
	HBALine          int32
	SSL              bool
	SSLProtocol      string
	SSLCipher        string
	SSLBits          uint16
	GSS              bool
	GSSAuthenticated bool
	GSSEncrypted     bool
	GSSDelegated     *bool // nil when the server omitted delegated_credentials
	GSSPrincipal     string
	SessionTime      *time.Duration
	SetupTotal       *time.Duration
	ForkTime         *time.Duration
	AuthTime         *time.Duration
	// FailureReason is one of the Failure constants if Event is "failed".
	FailureReason string
}

// Parse extracts a connection lifecycle event from a PostgreSQL log record.
func Parse(pg postgres.Entry) (Entry, bool) {
	if pg.ErrorSeverity != "" && pg.ErrorSeverity != "LOG" && pg.ErrorSeverity != "FATAL" {
		return Entry{}, false
	}
	e := Entry{
		Timestamp:       pg.Timestamp,
		User:            pg.User,
		Dbname:          pg.Dbname,
		Pid:             pg.Pid,
		RemoteHost:      pg.RemoteHost,
		RemotePort:      pg.RemotePort,
		SessionID:       pg.SessionID,
		ApplicationName: pg.ApplicationName,
	}
	msg := pg.Message
	if pg.ErrorSeverity == "FATAL" {
		return parseFailed(e, msg, pg.Detail)
	}
	switch {
	case strings.HasPrefix(msg, "connection received: "):
		return parseReceived(e, msg[len("connection received: "):])
	case strings.HasPrefix(msg, "connection authenticated: "):
		return parseAuthenticated(e, msg[len("connection authenticated: "):])
	case strings.HasPrefix(msg, "connection authorized: "):
		e.Event = EventAuthorized
		return parseAuthorized(e, msg[len("connection authorized: "):])
	case strings.HasPrefix(msg, "replication connection authorized: "):
		e.Event = EventReplicationAuthorized
		return parseAuthorized(e, msg[len("replication connection authorized: "):])
	case strings.HasPrefix(msg, "connection ready: "):
		return parseReady(e, msg[len("connection ready: "):])
	case strings.HasPrefix(msg, "disconnection: session time: "):
		return parseDisconnection(e, msg[len("disconnection: session time: "):])
	}
	return Entry{}, false
}

var (
	authFailedRE = regexp.MustCompile(`(?s)^(?:"?([A-Za-z]+)"?(?: bearer)? )?authentication failed for user "(.*)"(: host rejected|: invalid authentication method|: client certificate contains no user name|: unable to retrieve subject DN)?$`)
	hbaRE        = regexp.MustCompile(`(?s)^(no pg_hba\.conf entry for|pg_hba\.conf rejects)(?: replication)?(?: connection (?:for|from))? host "([^"]*)", user "(.*?)"(?:, database "(.*)")?, [^"]*$`)
	unknownRE    = regexp.MustCompile(`(?s)^(role|database) "(.*)" does not exist$`)
	noLoginRE    = regexp.MustCompile(`(?s)^role "(.*)" is not permitted to log in$`)
	noConnectRE  = regexp.MustCompile(`(?s)^permission denied for database "(.*)"$`)
	noDatabaseRE = regexp.MustCompile(`(?s)^(?:database "(.*)" is not currently accepting connections|cannot connect to invalid database "(.*)")$`)
	limitRE      = regexp.MustCompile(`(?s)^(?:too many connections for (?:role "(.*)"|database "(.*)")|sorry, too many clients already|remaining connection slots are reserved for .*|number of requested standby connections exceeds .*)$`)
	hbaLineRE    = regexp.MustCompile(`(?m)^Connection matched (?:file "(.*?)"|(pg_hba\.conf)) line (\d+): `)
)

// parseFailed parses the FATAL errors that end a connection attempt.
func parseFailed(e Entry, msg, detail string) (Entry, bool) {
	e.Event = EventFailed
	if m := authFailedRE.FindStringSubmatch(msg); m != nil {
		e.FailureReason = FailureAuthentication
		e.AuthMethod, e.User = strings.ToLower(m[1]), m[2]
		if m[3] == ": host rejected" {
			e.FailureReason = FailureHBARejected
		}
	} else if m := hbaRE.FindStringSubmatch(msg); m != nil {
		e.FailureReason = FailureNoHBAEntry
		if m[1] == "pg_hba.conf rejects" {
			e.FailureReason = FailureHBARejected
		}
		e.RemoteHost, e.User = m[2], m[3]
		if m[4] != "" {
			e.Dbname = m[4]
		}
	} else if m := unknownRE.FindStringSubmatch(msg); m != nil {
		if m[1] == "role" {
			e.FailureReason, e.User = FailureUnknownRole, m[2]
		} else {
			e.FailureReason, e.Dbname = FailureUnknownDatabase, m[2]
		}
	} else if m := noLoginRE.FindStringSubmatch(msg); m != nil {
		e.FailureReason, e.User = FailureLoginNotPermitted, m[1]
	} else if m := noConnectRE.FindStringSubmatch(msg); m != nil {
		e.FailureReason, e.Dbname = FailurePermissionDenied, m[1]
	} else if m := noDatabaseRE.FindStringSubmatch(msg); m != nil {
		e.FailureReason, e.Dbname = FailureDatabaseUnavailable, m[1]+m[2]
	} else if m := limitRE.FindStringSubmatch(msg); m != nil {
		e.FailureReason = FailureTooManyConnections
		if m[1] != "" {
			e.User = m[1]
		}
		if m[2] != "" {
			e.Dbname = m[2]
		}
	} else {
		return Entry{}, false
	}
	if m := hbaLineRE.FindStringSubmatch(detail); m != nil {
		if n, err := strconv.ParseInt(m[3], 10, 32); err == nil {
			e.HBAFile, e.HBALine = m[1]+m[2], int32(n)
		}
	}
	return e, true
}

func parseReceived(e Entry, rest string) (Entry, bool) {
	rest, ok := strings.CutPrefix(rest, "host=")
	if !ok || rest == "" {
		return Entry{}, false
	}
	e.Event = EventReceived
	return parseEndpoint(e, rest)
}

// Only look for the port inside the host field. A database or user
// name may itself contain " port=".
func parseEndpoint(e Entry, rest string) (Entry, bool) {
	host, port, found := strings.Cut(rest, " port=")
	if host == "" {
		return Entry{}, false
	}
	if found {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil {
			return Entry{}, false
		}
		e.RemotePort = uint16(n)
	}
	e.RemoteHost = host
	return e, true
}

func lastCut(s, sep string) (before, after string, ok bool) {
	if i := strings.LastIndex(s, sep); i >= 0 {
		return s[:i], s[i+len(sep):], true
	}
	return s, "", false
}

func parseAuthenticated(e Entry, rest string) (Entry, bool) {
	var afterPrefix string
	switch {
	case strings.HasPrefix(rest, `identity="`):
		afterPrefix = rest[len(`identity="`):]
	case strings.HasPrefix(rest, `user="`):
		afterPrefix = rest[len(`user="`):]
	default:
		return Entry{}, false
	}
	id, after, ok := lastCut(afterPrefix, `" method=`)
	if !ok {
		return Entry{}, false
	}
	e.Event = EventAuthenticated
	e.Identity = id
	if method, loc, ok := strings.Cut(after, " ("); ok {
		if !strings.HasSuffix(loc, ")") {
			return Entry{}, false
		}
		e.AuthMethod = method
		inner := loc[:len(loc)-1]
		if i := strings.LastIndexByte(inner, ':'); i > 0 {
			if n, err := strconv.ParseInt(inner[i+1:], 10, 32); err == nil && n > 0 {
				e.HBAFile = inner[:i]
				e.HBALine = int32(n)
			}
		}
		if e.HBALine == 0 {
			return Entry{}, false
		}
	} else {
		e.AuthMethod = after
	}
	return e, e.AuthMethod != "" && !strings.ContainsAny(e.AuthMethod, " \t\n")
}

// Match the full suffixes written by PerformAuthentication in postinit.c.
// PostgreSQL 13, for example, does not include delegated_credentials.
var (
	sslRE = regexp.MustCompile(`^protocol=([^, ]+), cipher=([^, ]+), bits=([0-9]+)(?:, compression=(?:on|off))?\)$`)
	gssRE = regexp.MustCompile(`(?s)^authenticated=(yes|no), encrypted=(yes|no)(?:, delegated_credentials=(yes|no))?(?:, principal=(.*))?\)$`)
)

// Connection fields are unquoted. If the label occurs more than once,
// use the independently logged field to locate the boundary. Without
// that evidence, leave the original message for the caller.
func splitField(s, label, known string) (before, value string, ok bool) {
	before, value, ok = strings.Cut(s, label)
	if !ok || !strings.Contains(value, label) {
		return before, value, ok
	}
	if known != "" {
		if prefix, found := strings.CutSuffix(s, label+known); found {
			return prefix, known, true
		}
	}
	return "", "", false
}

func parseAuthorized(e Entry, rest string) (Entry, bool) {
	if !strings.HasPrefix(rest, "user=") {
		return Entry{}, false
	}
	knownUser, knownDB, knownApp := e.User, e.Dbname, e.ApplicationName
	// Strip optional trailing GSS (...) and SSL enabled (...) suffixes first,
	// since application_name may contain spaces.
	if before, body, ok := lastCut(rest, " GSS ("); ok {
		if m := gssRE.FindStringSubmatch(body); m != nil {
			rest = before
			e.GSS = true
			e.GSSAuthenticated = m[1] == "yes"
			e.GSSEncrypted = m[2] == "yes"
			if m[3] != "" {
				e.GSSDelegated = new(m[3] == "yes")
			}
			e.GSSPrincipal = m[4]
		} else if strings.HasSuffix(body, ")") && strings.HasPrefix(body, "authenticated=") &&
			(knownApp == "" || !strings.HasSuffix(knownApp, " GSS ("+body)) {
			// Leave unrecognized GSS suffixes in the original message rather than
			// swallowing them into application_name, database, or user.
			return Entry{}, false
		}
	}
	if before, body, ok := lastCut(rest, " SSL enabled ("); ok {
		if m := sslRE.FindStringSubmatch(body); m != nil {
			bits, err := strconv.ParseUint(m[3], 10, 16)
			if err != nil {
				return Entry{}, false
			}
			rest = before
			e.SSL = true
			e.SSLProtocol, e.SSLCipher, e.SSLBits = m[1], m[2], uint16(bits)
		} else if strings.HasSuffix(body, ")") && strings.HasPrefix(body, "protocol=") &&
			(knownApp == "" || !strings.HasSuffix(knownApp, " SSL enabled ("+body)) {
			return Entry{}, false
		}
	}
	if strings.Contains(rest, " application_name=") {
		before, app, ok := splitField(rest, " application_name=", knownApp)
		if !ok || (knownApp != "" && app != knownApp) {
			return Entry{}, false
		}
		rest, e.ApplicationName = before, app
	}
	if strings.Contains(rest, " database=") {
		before, db, ok := splitField(rest, " database=", knownDB)
		if !ok || db == "" || (knownDB != "" && db != knownDB) {
			return Entry{}, false
		}
		rest, e.Dbname = before, db
	}
	user, ok := strings.CutPrefix(rest, "user=")
	if !ok || user == "" || (knownUser != "" && user != knownUser) {
		return Entry{}, false
	}
	e.User = user
	return e, true
}

func parseReady(e Entry, rest string) (Entry, bool) {
	e.Event = EventReady
	for part := range strings.SplitSeq(rest, ", ") {
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			return Entry{}, false
		}
		ms, ok := strings.CutSuffix(v, " ms")
		if !ok {
			return Entry{}, false
		}
		d, ok := pgtime.Milliseconds(ms)
		if !ok {
			return Entry{}, false
		}
		switch {
		case k == "setup total" && e.SetupTotal == nil:
			e.SetupTotal = &d
		case k == "fork" && e.ForkTime == nil:
			e.ForkTime = &d
		case k == "authentication" && e.AuthTime == nil:
			e.AuthTime = &d
		default:
			return Entry{}, false
		}
	}
	return e, true
}

func parseDisconnection(e Entry, rest string) (Entry, bool) {
	knownUser, knownDB := e.User, e.Dbname
	durStr, after, ok := strings.Cut(rest, " user=")
	if !ok {
		return Entry{}, false
	}
	dur, ok := parseSessionTime(durStr)
	if !ok {
		return Entry{}, false
	}
	e.Event = EventDisconnected
	e.SessionTime = &dur
	if before, host, found := lastCut(after, " host="); found {
		after = before
		e, ok = parseEndpoint(e, host)
		if !ok {
			return Entry{}, false
		}
	}
	if user, db, ok := splitField(after, " database=", knownDB); ok && user != "" {
		if (knownUser != "" && user != knownUser) || (knownDB != "" && db != knownDB) {
			return Entry{}, false
		}
		e.User = user
		e.Dbname = db
		return e, true
	}
	return Entry{}, false
}

func parseSessionTime(s string) (time.Duration, bool) {
	// ParseInt also accepts signs, including negative zero.
	if strings.ContainsAny(s, "+-") {
		return 0, false
	}
	parts := strings.SplitN(s, ":", 4)
	if len(parts) != 3 {
		return 0, false
	}
	h, err1 := strconv.ParseInt(parts[0], 10, 64)
	m, err2 := strconv.ParseInt(parts[1], 10, 64)
	secStr, msStr, ok := strings.Cut(parts[2], ".")
	const maxHours = math.MaxInt64/int64(time.Hour) - 1
	if !ok || len(msStr) != 3 || err1 != nil || err2 != nil || h < 0 || h > maxHours || m < 0 || m >= 60 {
		return 0, false
	}
	sec, err3 := strconv.ParseInt(secStr, 10, 64)
	ms, err4 := strconv.ParseInt(msStr, 10, 64)
	if err3 != nil || err4 != nil || sec < 0 || sec >= 60 || ms < 0 || ms > 999 {
		return 0, false
	}
	return time.Duration(h)*time.Hour + time.Duration(m)*time.Minute + time.Duration(sec)*time.Second + time.Duration(ms)*time.Millisecond, true
}
