// Package statement parses PostgreSQL log_statement, log_duration, and
// log_min_duration_statement log entries, including extended query protocol
// messages (parse/bind/execute) and bound parameters in DETAIL.
package statement

import (
	"strconv"
	"strings"
	"time"

	"github.com/bored-engineer/dblog/postgres"
	"github.com/bored-engineer/dblog/postgres/internal/pgtime"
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
	// DetailParsed reports whether postgres.Entry.Detail was fully parsed into
	// Parameters or PreparedSQL.
	DetailParsed bool
}

// Parse extracts a statement or duration event from a PostgreSQL log record.
func Parse(pg postgres.Entry) (Entry, bool) {
	if pg.ErrorSeverity != "" && pg.ErrorSeverity != "LOG" {
		return Entry{}, false
	}
	if pg.StateCode != "" && pg.StateCode != "00000" {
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
			if dur, ok := pgtime.Milliseconds(msStr); ok {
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
		dur, ok := pgtime.Milliseconds(msStr)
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
		e.Parameters, e.DetailParsed = parseParameters(raw)
	} else if sql, ok := strings.CutPrefix(pg.Detail, "prepare: "); ok {
		e.PreparedSQL = sql
		e.DetailParsed = true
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
		if !ok || !validTarget(name, e.Duration != nil) {
			return false
		}
		e.Kind = KindParse
		e.StatementName = name
		e.SQL = sql
		return true
	case strings.HasPrefix(msg, "bind "):
		target, sql, ok := strings.Cut(msg[len("bind "):], ": ")
		if !ok || !validTarget(target, e.Duration != nil) {
			return false
		}
		e.Kind = KindBind
		e.StatementName, e.PortalName = splitTarget(target)
		e.SQL = sql
		return true
	case strings.HasPrefix(msg, "execute fetch from "):
		target, sql, ok := strings.Cut(msg[len("execute fetch from "):], ": ")
		if !ok || !validTarget(target, e.Duration != nil) {
			return false
		}
		e.Kind = KindExecuteFetch
		e.StatementName, e.PortalName = splitTarget(target)
		e.SQL = sql
		return true
	case strings.HasPrefix(msg, "execute "):
		target, sql, ok := strings.Cut(msg[len("execute "):], ": ")
		if !ok || !validTarget(target, e.Duration != nil) {
			return false
		}
		e.Kind = KindExecute
		e.StatementName, e.PortalName = splitTarget(target)
		e.SQL = sql
		return true
	}
	return false
}

// validTarget rejects multi-word prose (such as "execute command failed: ...")
// when there is no "duration: X.XXX ms  " prefix to prove PostgreSQL wrote it.
func validTarget(target string, hasDuration bool) bool {
	if target == "" {
		return false
	}
	return hasDuration || !strings.ContainsAny(target, " \t\r\n")
}

func splitTarget(target string) (stmt, portal string) {
	if s, p, ok := strings.Cut(target, "/"); ok {
		return s, p
	}
	return target, ""
}

func parseParameters(s string) ([]Parameter, bool) {
	if s == "" {
		return nil, false
	}
	var out []Parameter
	complete := true
	i := 0
	for i < len(s) {
		if len(out) > 0 {
			if !strings.HasPrefix(s[i:], ", ") {
				return out, false
			}
			i += 2
		}
		eq := strings.Index(s[i:], " = ")
		if eq <= 0 {
			return out, false
		}
		name := s[i : i+eq]
		// A missing assignment must not merge two parameters into
		// one name and cause the writer to drop the original DETAIL.
		if len(name) < 2 || name[0] != '$' || name[1] == '0' || strings.Trim(name[1:], "0123456789") != "" {
			return out, false
		}
		i += eq + 3
		if i >= len(s) {
			out = append(out, Parameter{Name: name})
			return out, false
		}
		if s[i] == '\'' {
			i++
			var b strings.Builder
			closed := false
			for i < len(s) {
				if s[i] == '\'' {
					if i+1 < len(s) && s[i+1] == '\'' {
						b.WriteByte('\'')
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				b.WriteByte(s[i])
				i++
			}
			// log_parameter_max_length cuts a value and ends it with "..."
			// inside the quotes, so a whole value that ends that way looks cut.
			value, truncated := b.String(), false
			if closed {
				if strings.HasPrefix(s[i:], "...") {
					// An external marker leaves any literal trailing dots intact.
					truncated = true
					i += 3
				} else {
					value, truncated = strings.CutSuffix(value, "...")
				}
			}
			out = append(out, Parameter{Name: name, Value: value, Truncated: truncated})
			if !closed {
				return out, false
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
			i += next
		}
		if val == "" {
			return out, false
		}
		if val == "NULL" {
			out = append(out, Parameter{Name: name, Null: true})
		} else {
			// PostgreSQL only leaves NULL unquoted; keep the value but do not
			// claim full lossless parsing.
			complete = false
			out = append(out, Parameter{Name: name, Value: val})
		}
	}
	return out, complete && len(out) > 0
}
