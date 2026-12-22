// Package autoexplain parses PostgreSQL contrib/auto_explain log entries.
package autoexplain

import (
	"encoding/json"
	"encoding/xml"
	"io"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/bored-engineer/pglog"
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
func Parse(pg pglog.Entry) (Entry, bool) {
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
	dur, ok := parseMillis(msStr)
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
	lines := strings.Split(plan, "\n")
	for i, line := range lines {
		if !isYAMLPlanKey(line) {
			continue
		}
		if i+1 < len(lines) && isYAMLIndentedKey(lines[i+1]) {
			return true
		}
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
	for _, line := range strings.Split(plan, "\n") {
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
	const paramSep = "\nQuery Parameters: "
	if idx := strings.Index(rest, paramSep); idx >= 0 {
		// Prefer a split whose following line is a plan root node, in case the SQL contains the marker.
		best := idx
		for off := idx; ; {
			after := rest[off+len(paramSep):]
			end := parametersEnd(after)
			if next, ok := strings.CutPrefix(after[end:], "\n"); ok {
				firstLine, _, _ := strings.Cut(next, "\n")
				if isPlanRootLine(firstLine) {
					best = off
					break
				}
			}
			rel := strings.Index(rest[off+1:], paramSep)
			if rel < 0 {
				break
			}
			off += 1 + rel
		}
		after := rest[best+len(paramSep):]
		return rest[:best], after[:parametersEnd(after)]
	}
	lines := strings.Split(rest, "\n")
	for i := 1; i < len(lines); i++ {
		if isPlanRootLine(lines[i]) {
			return strings.Join(lines[:i], "\n"), ""
		}
	}
	for i := 1; i < len(lines); i++ {
		if strings.Contains(lines[i], "(cost=") || strings.Contains(lines[i], "(actual ") {
			return strings.Join(lines[:i], "\n"), ""
		}
	}
	return lines[0], ""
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
