package myconvert

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/bored-engineer/dblog/internal/logfile"
	"github.com/bored-engineer/dblog/internal/nulskip"
	"github.com/bored-engineer/dblog/mariadb"
)

// Rotated names end in a number, a date (logrotate's dateext) or "old".
var rotation = regexp.MustCompile(`(?:[.-][0-9][-0-9.]*|[.-]old)$`)

// Audit plugins insert the rotation time after the base name.
var auditRotation = regexp.MustCompile(`^(audit[^.]*)\.[0-9]{8}t[0-9]{6}(?:-[0-9]+)?\.`)

// detect returns the kind of a file by its name. The names of cloud exports
// don't tell which log they hold.
func (o options) detect(path string) string {
	if o.cloud == "" {
		return detect(path)
	}
	if detect(path) == "json" || o.cloud == "cloudwatch" && logfile.CloudWatchObject(path) {
		return o.format
	}
	return ""
}

func detect(path string) string {
	name := strings.ToLower(filepath.Base(path))
	for _, suffix := range logfile.CompressionSuffixes {
		if base, ok := strings.CutSuffix(name, suffix); ok {
			name = base
			break
		}
	}
	name = rotation.ReplaceAllString(name, "")
	name = auditRotation.ReplaceAllString(name, "$1.")
	switch filepath.Ext(name) {
	case ".json", ".jsonl", ".ndjson":
		return "json"
	case ".err":
		return "error"
	case ".xz", ".bz2", ".zip", ".zst", ".gz", ".lz4", ".enc", ".parquet":
		return ""
	}
	if strings.HasSuffix(name, "-slow.log") {
		return "slow"
	}
	for _, pair := range [][2]string{
		{"error.log", "error"},
		{"mysqld.log", "error"},
		{"mariadb.log", "error"},
		{"mariadbd.log", "error"},
		{"general.log", "general"},
		{"slow.log", "slow"},
		{"slowquery.log", "slow"},
		{"slow_query.log", "slow"},
		{"mysql-slow.log", "slow"},
		{"mysql_slow.log", "slow"},
		{"slow-query.log", "slow"},
		{"mysql-error.log", "error"},
		{"mysql_error.log", "error"},
		{"mysql-error-running.log", "error"},
		{"mysql-general.log", "general"},
		{"mysql_general.log", "general"},
		{"mysql-slowquery.log", "slow"},
		{"mysql.log", "general"},
		{"server_audit.log", "audit"},
		{"audit.log", "audit"},
		{"audit.csv", "audit"},
		{"audit_log.csv", "audit"},
		{"audit_filter.xml", "audit"},
		{"audit_filter.log", "audit"},
		{"audit_log.xml", "audit"},
		{"audit.xml", "audit"},
		{"mysql-audit.log", "audit"},
	} {
		if name == pair[0] || strings.HasPrefix(name, pair[0]+".") {
			return pair[1]
		}
	}
	return ""
}

// activeName reports whether path lacks every mark of a rotated file.
func activeName(path string) bool {
	name := strings.ToLower(filepath.Base(path))
	for _, suffix := range logfile.CompressionSuffixes {
		if strings.HasSuffix(name, suffix) {
			return false
		}
	}
	return !rotation.MatchString(name) && !auditRotation.MatchString(name)
}

var sniffLimit = 64 << 20

// sniffJSON identifies whether a JSON file is a MySQL JSON error log ("json"),
// a MySQL Enterprise / Percona JSON audit log ("audit"), or unrelated ("").
// Empty files return "json" so convert handles them as nonfatal empty logs.
func sniffJSON(path string, o options) (string, error) {
	kind, err := sniffJSONLines(path, o)
	if err != nil || kind != "" {
		return kind, err
	}
	// Percona writes each audit event across several lines.
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	r, closeInput, err := logfile.Open(f, path)
	if err != nil {
		return "", err
	}
	defer closeInput()
	cr := &contextReader{ctx: o.ctx, r: r}
	s := mariadb.NewAuditScanner(io.LimitReader(cr, int64(sniffLimit)))
	s.SkipInvalid = true
	s.KeepRaw = true
	for s.Scan() {
		e := s.Entry()
		if e.Class != "" || strings.Contains(e.Raw, `"audit_record"`) || (strings.Contains(e.Raw, `"operation"`) && strings.Contains(e.Raw, `"connectionid"`)) {
			return "audit", nil
		}
	}
	// Report read errors, but not the size limit, which unrelated files can hit.
	return "", cr.err
}

// contextReader stops at cancellation and remembers the error it returned.
type contextReader struct {
	ctx context.Context
	r   io.Reader
	err error
}

func (r *contextReader) Read(p []byte) (int, error) {
	if r.err = r.ctx.Err(); r.err != nil {
		return 0, r.err
	}
	n, err := r.r.Read(p)
	if err != io.EOF {
		r.err = err
	}
	return n, err
}

// sniffJSONLines recognizes logs with one event per line. A first line cut
// short by rotation does not hide the events after it.
func sniffJSONLines(path string, o options) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	r, closeInput, err := logfile.Open(f, path)
	if err != nil {
		return "", err
	}
	defer closeInput()
	cr := &contextReader{ctx: o.ctx, r: nulskip.NewReader(r)}
	lines := bufio.NewScanner(io.LimitReader(cr, int64(sniffLimit)))
	lines.Buffer(make([]byte, min(64<<10, sniffLimit)), sniffLimit)
	first, empty, sawArray, partial := true, true, false, false
	for lines.Scan() {
		if err := o.ctx.Err(); err != nil {
			return "", err
		}
		line := lines.Bytes()
		if first {
			line = bytes.TrimPrefix(line, []byte("\xef\xbb\xbf"))
			first = false
		}
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		empty = false
		if bytes.Equal(line, []byte("[")) {
			sawArray = true
			continue
		}
		if bytes.Equal(line, []byte("]")) {
			continue
		}
		candidate := line
		if sawArray || bytes.HasPrefix(candidate, []byte("[")) {
			sawArray = true
			candidate = bytes.TrimPrefix(candidate, []byte("["))
			candidate = bytes.TrimSuffix(candidate, []byte("]"))
			candidate = bytes.TrimSuffix(bytes.TrimSpace(candidate), []byte(","))
			candidate = bytes.TrimSpace(candidate)
		}
		var fields map[string]json.RawMessage
		if json.Valid(candidate) && json.Unmarshal(candidate, &fields) == nil {
			if hasJSONField(fields, "audit_record") ||
				(hasJSONField(fields, "class") && hasJSONField(fields, "event") && hasJSONField(fields, "timestamp")) ||
				(hasJSONField(fields, "operation") && hasJSONField(fields, "connectionid") && hasJSONField(fields, "timestamp")) {
				return "audit", nil
			}
			if !sawArray && (hasJSONField(fields, "msg") || hasJSONField(fields, "err_code") || hasJSONField(fields, "err_symbol")) {
				return "json", nil
			}
		}
		if !o.skipInvalid {
			if partial || sawArray || line[0] == '{' {
				return "", nil
			}
			partial = true
		}
	}
	if empty && cr.err == nil && lines.Err() == nil {
		return "json", nil
	}
	if errors.Is(lines.Err(), bufio.ErrTooLong) {
		return "", nil
	}
	return "", cr.err
}

func hasJSONField(fields map[string]json.RawMessage, key string) bool {
	v := bytes.TrimSpace(fields[key])
	return len(v) > 0 && !bytes.Equal(v, []byte("null"))
}
