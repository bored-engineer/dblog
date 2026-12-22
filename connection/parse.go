// Package connection parses PostgreSQL log_connections and log_disconnections
// lifecycle events (received, authenticated, authorized, ready, disconnected).
package connection

import (
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/bored-engineer/pglog"
)

// Entry holds session context and structured connection lifecycle details.
type Entry struct {
	Timestamp       time.Time
	User            string
	Dbname          string
	Pid             int
	RemoteHost      string
	RemotePort      int
	SessionID       string
	ApplicationName string
	// Event is "received", "authenticated", "authorized",
	// "replication_authorized", "ready", or "disconnected".
	Event string
	// Authentication details (Event == "authenticated").
	Identity   string
	AuthMethod string
	HBAFile    string
	HBALine    int
	// TLS details (Event == "authorized" or "replication_authorized").
	SSL         bool
	SSLProtocol string
	SSLCipher   string
	SSLBits     int
	// GSSAPI details (Event == "authorized" or "replication_authorized").
	GSS              bool
	GSSAuthenticated bool
	GSSEncrypted     bool
	GSSDelegated     bool
	GSSPrincipal     string
	// Disconnection duration (Event == "disconnected").
	SessionTime *time.Duration
	// Connection setup timings from PostgreSQL 18+ (Event == "ready").
	SetupTotal *time.Duration
	ForkTime   *time.Duration
	AuthTime   *time.Duration
}

// Parse extracts a connection lifecycle event from a PostgreSQL log record.
func Parse(pg pglog.Entry) (Entry, bool) {
	if pg.ErrorSeverity != "" && pg.ErrorSeverity != "LOG" {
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
	switch {
	case strings.HasPrefix(msg, "connection received: "):
		return parseReceived(e, msg[len("connection received: "):])
	case strings.HasPrefix(msg, "connection authenticated: "):
		return parseAuthenticated(e, msg[len("connection authenticated: "):])
	case strings.HasPrefix(msg, "connection authorized: "):
		e.Event = "authorized"
		return parseAuthorized(e, msg[len("connection authorized: "):])
	case strings.HasPrefix(msg, "replication connection authorized: "):
		e.Event = "replication_authorized"
		return parseAuthorized(e, msg[len("replication connection authorized: "):])
	case strings.HasPrefix(msg, "connection ready: "):
		return parseReady(e, msg[len("connection ready: "):])
	case strings.HasPrefix(msg, "disconnection: session time: "):
		return parseDisconnection(e, msg[len("disconnection: session time: "):])
	}
	return Entry{}, false
}

func parseReceived(e Entry, rest string) (Entry, bool) {
	rest, ok := strings.CutPrefix(rest, "host=")
	if !ok || rest == "" {
		return Entry{}, false
	}
	e.Event = "received"
	if host, portStr, ok := strings.Cut(rest, " port="); ok {
		e.RemoteHost = host
		if p, err := strconv.Atoi(portStr); err == nil && p >= 0 {
			e.RemotePort = p
		}
	} else {
		e.RemoteHost = rest
	}
	return e, true
}

func parseAuthenticated(e Entry, rest string) (Entry, bool) {
	// Format: identity="<id>" method=<m> (<file>:<line>)
	// or      user="<u>" method=<m> (<file>:<line>)
	var afterPrefix string
	switch {
	case strings.HasPrefix(rest, `identity="`):
		afterPrefix = rest[len(`identity="`):]
	case strings.HasPrefix(rest, `user="`):
		afterPrefix = rest[len(`user="`):]
	default:
		return Entry{}, false
	}
	id, after, ok := strings.Cut(afterPrefix, `" method=`)
	if !ok {
		return Entry{}, false
	}
	e.Event = "authenticated"
	e.Identity = id
	if method, loc, ok := strings.Cut(after, " ("); ok && strings.HasSuffix(loc, ")") {
		e.AuthMethod = method
		inner := loc[:len(loc)-1]
		if i := strings.LastIndexByte(inner, ':'); i > 0 {
			if n, err := strconv.Atoi(inner[i+1:]); err == nil && n > 0 {
				e.HBAFile = inner[:i]
				e.HBALine = n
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
	if before, gssBody, ok := strings.Cut(rest, " GSS ("); ok && strings.HasSuffix(gssBody, ")") {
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
	if before, sslBody, ok := strings.Cut(rest, " SSL enabled ("); ok && strings.HasSuffix(sslBody, ")") {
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
				if n, err := strconv.Atoi(v); err == nil && n >= 0 {
					e.SSLBits = n
				}
			}
		}
	}
	if before, app, ok := strings.Cut(rest, " application_name="); ok {
		rest = before
		e.ApplicationName = app
	}
	if before, db, ok := strings.Cut(rest, " database="); ok {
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
	// Format (PostgreSQL 18+): setup total=205.962 ms, fork=0.655 ms, authentication=64.321 ms
	e.Event = "ready"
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
	// Format: H:MM:SS.mmm user=<u> database=<d> host=<h>[ port=<p>]
	durStr, after, ok := strings.Cut(rest, " user=")
	if !ok {
		return Entry{}, false
	}
	dur, ok := parseSessionTime(durStr)
	if !ok {
		return Entry{}, false
	}
	e.Event = "disconnected"
	e.SessionTime = &dur
	if before, portStr, ok := strings.Cut(after, " port="); ok {
		after = before
		if p, err := strconv.Atoi(portStr); err == nil && p >= 0 {
			e.RemotePort = p
		}
	}
	if before, host, ok := strings.Cut(after, " host="); ok {
		after = before
		e.RemoteHost = host
	}
	if user, db, ok := strings.Cut(after, " database="); ok {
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
	if !ok || err1 != nil || err2 != nil || h < 0 || m < 0 || m >= 60 {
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
