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

	"github.com/bored-engineer/pglog"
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
	GSSDelegated     bool
	GSSPrincipal     string
	SessionTime      *time.Duration
	SetupTotal       *time.Duration
	ForkTime         *time.Duration
	AuthTime         *time.Duration
	// FailureReason is one of the Failure constants if Event is "failed".
	FailureReason string
}

// Parse extracts a connection lifecycle event from a PostgreSQL log record.
func Parse(pg pglog.Entry) (Entry, bool) {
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
	authFailedRE = regexp.MustCompile(`(?s)^(?:"?([A-Za-z]+)"?(?: bearer)? )?authentication failed for user "(.*)"(: host rejected|: invalid authentication method)?$`)
	hbaRE        = regexp.MustCompile(`(?s)^(no pg_hba\.conf entry for|pg_hba\.conf rejects)(?: replication)?(?: connection (?:for|from))? host "([^"]*)", user "(.*?)"(?:, database "(.*)")?, [^"]*$`)
	unknownRE    = regexp.MustCompile(`(?s)^(role|database) "(.*)" does not exist$`)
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
	if host, portStr, ok := lastCut(rest, " port="); ok {
		if p, err := strconv.ParseUint(portStr, 10, 16); err == nil {
			e.RemoteHost = host
			e.RemotePort = uint16(p)
			return e, true
		}
	}
	e.RemoteHost = rest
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
	if method, loc, ok := strings.Cut(after, " ("); ok && strings.HasSuffix(loc, ")") {
		e.AuthMethod = method
		inner := loc[:len(loc)-1]
		if i := strings.LastIndexByte(inner, ':'); i > 0 {
			if n, err := strconv.ParseInt(inner[i+1:], 10, 32); err == nil && n > 0 {
				e.HBAFile = inner[:i]
				e.HBALine = int32(n)
			}
		}
	} else {
		e.AuthMethod = after
	}
	return e, e.AuthMethod != ""
}

func parseAuthorized(e Entry, rest string) (Entry, bool) {
	if !strings.HasPrefix(rest, "user=") {
		return Entry{}, false
	}
	// Strip optional trailing GSS (...) and SSL enabled (...) suffixes first,
	// since application_name may contain spaces.
	if before, gssBody, ok := lastCut(rest, " GSS ("); ok && strings.HasSuffix(gssBody, ")") {
		rest = before
		e.GSS = true
		for _, part := range strings.Split(gssBody[:len(gssBody)-1], ", ") {
			k, v, ok := strings.Cut(part, "=")
			if !ok {
				continue
			}
			switch k {
			case "authenticated":
				e.GSSAuthenticated = v == "yes"
			case "encrypted":
				e.GSSEncrypted = v == "yes"
			case "delegated_credentials":
				e.GSSDelegated = v == "yes"
			case "principal":
				e.GSSPrincipal = v
			}
		}
	}
	if before, sslBody, ok := lastCut(rest, " SSL enabled ("); ok && strings.HasSuffix(sslBody, ")") {
		rest = before
		e.SSL = true
		for _, part := range strings.Split(sslBody[:len(sslBody)-1], ", ") {
			k, v, ok := strings.Cut(part, "=")
			if !ok {
				continue
			}
			switch k {
			case "protocol":
				e.SSLProtocol = v
			case "cipher":
				e.SSLCipher = v
			case "bits":
				if n, err := strconv.ParseUint(v, 10, 16); err == nil {
					e.SSLBits = uint16(n)
				}
			}
		}
	}
	if before, app, ok := lastCut(rest, " application_name="); ok {
		rest = before
		e.ApplicationName = app
	}
	if before, db, ok := lastCut(rest, " database="); ok {
		rest = before
		e.Dbname = db
	}
	user, ok := strings.CutPrefix(rest, "user=")
	if !ok {
		return Entry{}, false
	}
	e.User = user
	return e, true
}

func parseReady(e Entry, rest string) (Entry, bool) {
	e.Event = EventReady
	parsed := 0
	for _, part := range strings.Split(rest, ", ") {
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		msStr, ok := strings.CutSuffix(v, " ms")
		if !ok {
			continue
		}
		dur, ok := parseMillis(msStr)
		if !ok {
			continue
		}
		switch k {
		case "setup total":
			e.SetupTotal = &dur
			parsed++
		case "fork":
			e.ForkTime = &dur
			parsed++
		case "authentication":
			e.AuthTime = &dur
			parsed++
		}
	}
	return e, parsed > 0
}

func parseDisconnection(e Entry, rest string) (Entry, bool) {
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
	if before, portStr, ok := lastCut(after, " port="); ok {
		if p, err := strconv.ParseUint(portStr, 10, 16); err == nil {
			after = before
			e.RemotePort = uint16(p)
		}
	}
	if before, host, ok := lastCut(after, " host="); ok {
		after = before
		e.RemoteHost = host
	}
	if user, db, ok := lastCut(after, " database="); ok {
		e.User = user
		e.Dbname = db
		return e, true
	}
	return Entry{}, false
}

func parseSessionTime(s string) (time.Duration, bool) {
	parts := strings.Split(s, ":")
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

func parseMillis(s string) (time.Duration, bool) {
	if s == "" || strings.Trim(s, "0123456789.") != "" {
		return 0, false
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0, false
	}
	ns := v * float64(time.Millisecond)
	if ns > float64(math.MaxInt64) {
		return 0, false
	}
	return time.Duration(math.Round(ns)), true
}
