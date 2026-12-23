// Package autoexplain parses PostgreSQL contrib/auto_explain log entries.
package autoexplain

import (
	"encoding/json"
	"encoding/xml"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/bored-engineer/dblog/postgres"
	"github.com/bored-engineer/dblog/postgres/internal/pgtime"
)

// auto_explain plan formats.
const (
	FormatText = "text"
	FormatJSON = "json"
	FormatYAML = "yaml"
	FormatXML  = "xml"
)

// Entry holds session context and the parsed auto_explain payload.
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
	Duration        time.Duration
	// Format is "text", "json", "yaml", or "xml".
	Format          string
	QueryText       string
	QueryParameters string
	Plan            string
}

// Parse extracts an auto_explain entry from a PostgreSQL log record.
func Parse(pg postgres.Entry) (Entry, bool) {
	if !allowedSeverity(pg.ErrorSeverity) {
		return Entry{}, false
	}
	rest, ok := strings.CutPrefix(pg.Message, "duration: ")
	if !ok {
		return Entry{}, false
	}
	msStr, plan, ok := strings.Cut(rest, " ms  plan:\n")
	if !ok || plan == "" {
		return Entry{}, false
	}
	dur, ok := pgtime.Milliseconds(msStr)
	if !ok {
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
		Duration:        dur,
		Plan:            plan,
	}
	trimmed := strings.TrimSpace(plan)
	switch {
	case strings.HasPrefix(trimmed, "{") && strings.HasSuffix(trimmed, "}"):
		e.Format = FormatJSON
		var meta struct {
			QueryText       string `json:"Query Text"`
			QueryParameters string `json:"Query Parameters"`
		}
		if json.Unmarshal([]byte(trimmed), &meta) == nil {
			e.QueryText = meta.QueryText
			e.QueryParameters = meta.QueryParameters
		}
	case strings.HasPrefix(trimmed, "<explain"):
		e.Format = FormatXML
		e.QueryText, e.QueryParameters = parseXMLMeta(trimmed)
	default:
		if isYAMLPlan(plan) {
			e.Format = FormatYAML
			e.QueryText, e.QueryParameters = parseYAMLMeta(plan)
		} else {
			e.Format = FormatText
			e.QueryText, e.QueryParameters = parseTextMeta(plan)
		}
	}
	return e, true
}

func allowedSeverity(sev string) bool {
	switch sev {
	case "", "LOG", "INFO", "NOTICE", "WARNING", "DEBUG", "DEBUG1", "DEBUG2", "DEBUG3", "DEBUG4", "DEBUG5":
		return true
	case "ERROR", "FATAL", "PANIC", "DETAIL", "HINT", "CONTEXT", "STATEMENT", "QUERY", "LOCATION", "BACKTRACE":
		return false
	default:
		// Preserve compatibility with ambiguous localized severities (e.g. Georgian NOTICE/WARNING).
		return true
	}
}

func isXMLChar(r rune) bool {
	return r == '\t' || r == '\n' || r == '\r' || r >= 0x20 && r <= 0xd7ff || r >= 0xe000 && r <= 0xfffd || r >= 0x10000 && r <= utf8.MaxRune
}

// repairXML replaces control characters and invalid UTF-8 that XML 1.0 forbids;
// PostgreSQL's escape_xml leaves raw control bytes untouched.
func repairXML(s string) string {
	return strings.Map(func(r rune) rune {
		if isXMLChar(r) {
			return r
		}
		return utf8.RuneError
	}, s)
}

func parseXMLMeta(s string) (queryText, queryParams string) {
	dec := xml.NewDecoder(strings.NewReader(repairXML(s)))
	dec.Strict = false
	for {
		tok, err := dec.Token()
		if err == io.EOF || err != nil {
			return queryText, queryParams
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch se.Name.Local {
		case "Query-Text":
			var v string
			if dec.DecodeElement(&v, &se) == nil {
				queryText = v
			}
		case "Query-Parameters":
			var v string
			if dec.DecodeElement(&v, &se) == nil {
				queryParams = v
			}
		case "Plan":
			return queryText, queryParams
		}
	}
}

// PostgreSQL writes a space after the colon.
func isYAMLPlanKey(line string) bool {
	line = strings.TrimSuffix(line, " ")
	return line == "Plan:" || line == "- Plan:"
}

func isYAMLPlan(plan string) bool {
	// PostgreSQL quotes YAML query text on a single line. A multiline
	// SQL literal in a text plan can contain an entire YAML fragment.
	first, _, _ := strings.Cut(plan, "\n")
	if q, ok := strings.CutPrefix(first, "Query Text: "); ok && (len(q) < 2 || q[0] != '"' || q[len(q)-1] != '"') {
		return false
	}
	previousPlan := false
	for line := range strings.SplitSeq(plan, "\n") {
		if previousPlan && isYAMLIndentedKey(line) {
			return true
		}
		previousPlan = isYAMLPlanKey(line)
	}
	return false
}

func isYAMLIndentedKey(line string) bool {
	if !strings.HasPrefix(line, "  ") {
		return false
	}
	trimmed := strings.TrimLeft(line, " ")
	key, _, ok := strings.Cut(trimmed, ":")
	return ok && key != ""
}

func parseYAMLMeta(plan string) (queryText, queryParams string) {
	for line := range strings.SplitSeq(plan, "\n") {
		if isYAMLPlanKey(line) {
			break
		}
		if v, ok := strings.CutPrefix(line, "Query Text: "); ok {
			queryText = unquoteYAML(v)
		} else if v, ok := strings.CutPrefix(line, "Query Parameters: "); ok {
			queryParams = unquoteYAML(v)
		}
	}
	return queryText, queryParams
}

func unquoteYAML(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		var out string
		if json.Unmarshal([]byte(s), &out) == nil {
			return out
		}
	}
	return s
}

func isPlanRootLine(line string) bool {
	if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
		return false
	}
	return strings.Contains(line, "  (cost=") || strings.Contains(line, "  (actual ") || strings.Contains(line, "  (never executed)")
}

func parseTextMeta(plan string) (queryText, queryParams string) {
	rest, ok := strings.CutPrefix(plan, "Query Text: ")
	if !ok {
		return "", ""
	}
	// Work with offsets into the original text. Splitting newline-heavy
	// plans into a slice can cost many times the size of the record.
	first, tail, _ := strings.Cut(rest, "\n")
	const label = "Query Parameters: "
	// A newline terminates a parameter list when the number of quotes
	// since its label is even (doubled quotes count twice). Track both
	// parities so a label inside SQL cannot hide the actual parameters.
	candidate := [2]int{-1, -1}
	parity, fallback, firstParams := 0, -1, -1
	for tail != "" {
		end := len(rest) - len(tail) - 1
		line, next, _ := strings.Cut(tail, "\n")
		if isPlanRootLine(line) {
			if start := candidate[parity]; start >= 0 {
				return rest[:start], rest[start+1+len(label) : end]
			}
			if candidate[1-parity] < 0 {
				return rest[:end], ""
			}
		}
		if fallback < 0 && (strings.Contains(line, "(cost=") || strings.Contains(line, "(actual ")) {
			fallback = end
		}
		candidate[parity] = -1
		if strings.HasPrefix(line, label) && strings.Contains(line, " = ") {
			candidate[parity] = end
			if firstParams < 0 {
				firstParams = end
			}
		}
		parity ^= strings.Count(line, "'") % 2
		tail = next
	}
	// Without a recognizable root (e.g. costs disabled), use the first
	// assignment and stop at its first unquoted newline.
	if firstParams >= 0 {
		params := rest[firstParams+1+len(label):]
		return rest[:firstParams], params[:parametersEnd(params)]
	}
	if fallback >= 0 {
		return rest[:fallback], ""
	}
	return first, ""
}

// parametersEnd returns the length of the parameter list that starts s. The
// list ends at the first newline outside a quoted value.
func parametersEnd(s string) int {
	quoted := false
	for i := range len(s) {
		switch s[i] {
		case '\'':
			// A doubled quote toggles twice.
			quoted = !quoted
		case '\n':
			if !quoted {
				return i
			}
		}
	}
	if quoted {
		// Unbalanced: fall back to the first line.
		if i := strings.IndexByte(s, '\n'); i >= 0 {
			return i
		}
	}
	return len(s)
}
