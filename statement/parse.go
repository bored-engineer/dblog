// Package statement parses PostgreSQL log_statement, log_duration, and
// log_min_duration_statement log entries, including extended query protocol
// messages (parse/bind/execute) and bound parameters in DETAIL.
package statement

import (
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/bored-engineer/pglog"
)

// Statement and duration event kinds.
const (
	KindStatement    = "statement"
	KindParse        = "parse"
	KindBind         = "bind"
	KindExecute      = "execute"
	KindExecuteFetch = "execute fetch"
	KindDuration     = "duration"
	KindFastpath     = "fastpath"
)

// Parameter is one bound parameter parsed from PostgreSQL's
// "DETAIL:  Parameters: $1 = 'value', $2 = NULL".
type Parameter struct {
	Name  string
	Value string
	Null  bool
	// Truncated reports that log_parameter_max_length cut Value. It is also
	// set for a whole value that ends in "...", which reads the same.
	Truncated bool
}

// Entry holds session context and a parsed statement or duration event.
type Entry struct {
	Timestamp       time.Time
	User            string
	Dbname          string
	Pid             int32
	RemoteHost      string
	RemotePort      uint16
	SessionID       string
	ApplicationName string
	QueryID         int64
	// Kind is "statement", "parse", "bind", "execute", "execute fetch",
	// "fastpath", or "duration".
	Kind          string
	Duration      *time.Duration
	StatementName string
	PortalName    string
	SQL           string
	Parameters    []Parameter
	ParametersRaw string
	// FunctionName and FunctionOID are set for fastpath function calls.
	FunctionName string
	FunctionOID  uint32
	// PreparedSQL is the PREPARE statement DETAIL reports for an EXECUTE.
	PreparedSQL string
}

// Parse extracts a statement or duration event from a PostgreSQL log record.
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
		QueryID:         pg.QueryID,
	}
	msg := pg.Message
	if rest, ok := strings.CutPrefix(msg, "duration: "); ok {
		if msStr, ok := strings.CutSuffix(rest, " ms"); ok {
			if dur, ok := parseMillis(msStr); ok {
				e.Kind = KindDuration
				e.Duration = &dur
				return e, true
			}
		}
		msStr, after, ok := strings.Cut(rest, " ms  ")
		if !ok {
			return Entry{}, false
		}
		if strings.HasPrefix(after, "plan:\n") {
			return Entry{}, false
		}
		dur, ok := parseMillis(msStr)
		if !ok {
			return Entry{}, false
		}
		e.Duration = &dur
		msg = after
	}

	if !parseBody(&e, msg) {
		return Entry{}, false
	}
	raw, ok := strings.CutPrefix(pg.Detail, "Parameters: ")
	if !ok {
		// Before PostgreSQL 17.
		raw, ok = strings.CutPrefix(pg.Detail, "parameters: ")
	}
	if ok {
		e.ParametersRaw = raw
		e.Parameters = parseParameters(raw)
	} else if sql, ok := strings.CutPrefix(pg.Detail, "prepare: "); ok {
		e.PreparedSQL = sql
	}
	return e, true
}

func parseBody(e *Entry, msg string) bool {
	switch {
	case strings.HasPrefix(msg, `fastpath function call: "`):
		call := msg[len(`fastpath function call: "`):]
		// Function names may contain quotes, so split at the last OID.
		i := strings.LastIndex(call, `" (OID `)
		if i < 0 {
			return false
		}
		digits, ok := strings.CutSuffix(call[i+len(`" (OID `):], ")")
		oid, err := strconv.ParseUint(digits, 10, 32)
		if !ok || err != nil {
			return false
		}
		e.Kind = KindFastpath
		e.FunctionName = call[:i]
		e.FunctionOID = uint32(oid)
		return true
	case strings.HasPrefix(msg, "statement: "):
		e.Kind = KindStatement
		e.SQL = msg[len("statement: "):]
		return true
	case strings.HasPrefix(msg, "parse "):
		name, sql, ok := strings.Cut(msg[len("parse "):], ": ")
		if !ok || name == "" {
			return false
		}
		e.Kind = KindParse
		e.StatementName = name
		e.SQL = sql
		return true
	case strings.HasPrefix(msg, "bind "):
		target, sql, ok := strings.Cut(msg[len("bind "):], ": ")
		if !ok || target == "" {
			return false
		}
		e.Kind = KindBind
		e.StatementName, e.PortalName = splitTarget(target)
		e.SQL = sql
		return true
	case strings.HasPrefix(msg, "execute fetch from "):
		target, sql, ok := strings.Cut(msg[len("execute fetch from "):], ": ")
		if !ok || target == "" {
			return false
		}
		e.Kind = KindExecuteFetch
		e.StatementName, e.PortalName = splitTarget(target)
		e.SQL = sql
		return true
	case strings.HasPrefix(msg, "execute "):
		target, sql, ok := strings.Cut(msg[len("execute "):], ": ")
		if !ok || target == "" {
			return false
		}
		e.Kind = KindExecute
		e.StatementName, e.PortalName = splitTarget(target)
		e.SQL = sql
		return true
	}
	return false
}

func splitTarget(target string) (stmt, portal string) {
	if s, p, ok := strings.Cut(target, "/"); ok {
		return s, p
	}
	return target, ""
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

func parseParameters(s string) []Parameter {
	var out []Parameter
	i := 0
	for i < len(s) {
		for i < len(s) && (s[i] == ' ' || s[i] == ',') {
			i++
		}
		if i >= len(s) {
			break
		}
		eq := strings.Index(s[i:], " = ")
		if eq < 0 {
			break
		}
		name := s[i : i+eq]
		i += eq + 3
		if i >= len(s) {
			out = append(out, Parameter{Name: name})
			break
		}
		if s[i] == '\'' {
			i++
			var b strings.Builder
			for i < len(s) {
				if s[i] == '\'' {
					if i+1 < len(s) && s[i+1] == '\'' {
						b.WriteByte('\'')
						i += 2
						continue
					}
					i++
					break
				}
				b.WriteByte(s[i])
				i++
			}
			// log_parameter_max_length cuts a value and ends it with "..."
			// inside the quotes, so a whole value that ends that way looks cut.
			value, truncated := strings.CutSuffix(b.String(), "...")
			if strings.HasPrefix(s[i:], "...") {
				truncated = true
				i += 3
			}
			out = append(out, Parameter{Name: name, Value: value, Truncated: truncated})
			if strings.HasPrefix(s[i:], ", ") {
				i += 2
			}
			continue
		}
		next := strings.Index(s[i:], ", ")
		var val string
		if next < 0 {
			val = s[i:]
			i = len(s)
		} else {
			val = s[i : i+next]
			i += next + 2
		}
		if val == "NULL" {
			out = append(out, Parameter{Name: name, Null: true})
		} else {
			out = append(out, Parameter{Name: name, Value: val})
		}
	}
	return out
}
