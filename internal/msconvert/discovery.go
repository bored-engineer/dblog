package msconvert

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/bored-engineer/dblog/internal/logfile"
	"github.com/bored-engineer/dblog/internal/nulskip"
	"github.com/bored-engineer/dblog/sqlserver"
)

// Rotated names end in a number (ERRORLOG.1, SQLAGENT.1), a date, or "old".
var rotation = regexp.MustCompile(`(?:[.-][0-9][-0-9.]*|[.-]old)$`)

// detect returns the kind of a file by its name. Cloud export filenames do not
// distinguish which log stream they contain.
func (o options) detect(path string) string {
	if o.cloud == "" {
		return detect(path)
	}
	if isJSONExt(path) || o.cloud == "cloudwatch" && logfile.CloudWatchObject(path) {
		return o.format
	}
	return ""
}

func isJSONExt(path string) bool {
	name := stripCompressionAndRotation(path)
	switch filepath.Ext(name) {
	case ".json", ".jsonl", ".ndjson":
		return true
	}
	return false
}

func stripCompressionAndRotation(path string) string {
	name := strings.ToLower(filepath.Base(path))
	for _, suffix := range logfile.CompressionSuffixes {
		if base, ok := strings.CutSuffix(name, suffix); ok {
			name = base
			break
		}
	}
	return rotation.ReplaceAllString(name, "")
}

func detect(path string) string {
	name := stripCompressionAndRotation(path)
	switch filepath.Ext(name) {
	case ".json", ".jsonl", ".ndjson":
		return "json"
	case ".err":
		return "error"
	case ".xz", ".bz2", ".zip", ".zst", ".gz", ".lz4", ".enc", ".parquet", ".xel", ".sqlaudit", ".trc":
		return ""
	}
	// RDS names its error logs ERROR, ERROR.1 and so on.
	if name == "error" {
		return "error"
	}
	for _, pair := range [][2]string{
		{"errorlog", "error"},
		{"errorlog.log", "error"},
		{"error.log", "error"},
		{"sqlserver.log", "error"},
		{"sqlserver-error.log", "error"},
		{"sqlserver_error.log", "error"},
		{"mssql.log", "error"},
		{"mssql-error.log", "error"},
		{"mssql_error.log", "error"},
		{"fdlauncherrorlog", "error"},
		{"fdlauncherrorlog.log", "error"},
		{"sqlagent", "agent"},
		{"sqlagent.out", "agent"},
		{"sqlagent.log", "agent"},
		{"sqlserver-agent.log", "agent"},
		{"sqlserver_agent.log", "agent"},
		{"sqlserver-agent.out", "agent"},
		{"sqlserver_agent.out", "agent"},
		{"mssql-agent.log", "agent"},
		{"mssql_agent.log", "agent"},
		{"mssql-agent.out", "agent"},
		{"mssql_agent.out", "agent"},
		{"audit.csv", "audit"},
		{"sqlaudit.csv", "audit"},
		{"sql_audit.csv", "audit"},
		{"sqlserver-audit.csv", "audit"},
		{"sqlserver_audit.csv", "audit"},
		{"mssql-audit.csv", "audit"},
		{"mssql_audit.csv", "audit"},
	} {
		if name == pair[0] || strings.HasPrefix(name, pair[0]+".") {
			return pair[1]
		}
	}
	return ""
}

// activeName reports whether path lacks every mark of a rotated or compressed file.
func activeName(path string) bool {
	name := strings.ToLower(filepath.Base(path))
	for _, suffix := range logfile.CompressionSuffixes {
		if strings.HasSuffix(name, suffix) {
			return false
		}
	}
	return !rotation.MatchString(name)
}

var sniffLimit = 64 << 20

// sniffJSON identifies whether a JSON file is a SQL Server audit export
// ("audit") or unrelated (""). Empty files return "audit" so convert handles
// them as nonfatal empty logs.
func sniffJSON(path string, o options) (string, error) {
	empty, err := isWhitespaceOnly(path, o)
	if err != nil {
		return "", err
	}
	if empty {
		return "audit", nil
	}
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
	s := sqlserver.NewAuditScanner(io.LimitReader(cr, int64(sniffLimit)))
	s.SkipInvalid = o.skipInvalid
	s.Location = o.location
	for s.Scan() {
		if !s.Entry().AmbiguousJSON {
			return "audit", nil
		}
	}
	return "", cr.err
}

func isWhitespaceOnly(path string, o options) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	r, closeInput, err := logfile.Open(f, path)
	if err != nil {
		return false, err
	}
	defer closeInput()
	cr := &contextReader{ctx: o.ctx, r: nulskip.NewReader(r)}
	buf := make([]byte, 4096)
	first := true
	for {
		n, err := cr.Read(buf)
		chunk := buf[:n]
		if first && len(chunk) > 0 {
			first = false
			chunk = bytes.TrimPrefix(chunk, []byte{0xef, 0xbb, 0xbf})
			chunk = bytes.TrimPrefix(chunk, []byte{0xff, 0xfe})
			chunk = bytes.TrimPrefix(chunk, []byte{0xfe, 0xff})
		}
		for _, b := range chunk {
			switch b {
			case 0, ' ', '\t', '\r', '\n':
			default:
				return false, nil
			}
		}
		if err == io.EOF {
			return true, nil
		}
		if err != nil {
			return false, err
		}
	}
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
	err error
}

func (r *contextReader) Read(p []byte) (int, error) {
	if r.ctx != nil {
		if r.err = r.ctx.Err(); r.err != nil {
			return 0, r.err
		}
	}
	n, err := r.r.Read(p)
	if err != io.EOF {
		r.err = err
	}
	return n, err
}
