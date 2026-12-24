package ingest

import (
	"fmt"
	"path"
	"regexp"
	"strings"
	"time"
)

// DefaultPartitionTemplate is the default output layout matching
// "<account>/<region>/<instance>/<original file path>.parquet".
const DefaultPartitionTemplate = "{account}/{region}/{instance}/{file}"

// PartitionPresets maps short preset names to destination key templates.
var PartitionPresets = map[string]string{
	"instance": "{account}/{region}/{instance}/{file}",
	"day":      "dt={date}/{account}/{region}/{instance}/{file}",
	"hour":     "dt={date}/hr={hour}/{account}/{region}/{instance}/{file}",
	"hive":     "cloud={cloud}/account={account}/region={region}/instance={instance}/dt={date}/{file}",
	"org-day":  "org={org}/dt={date}/{stream}/{file}",
	"org-hour": "org={org}/dt={date}/hr={hour}/{stream}/{file}",
	"account":  "account={account}/dt={date}/{file}",
}

var allowedPlaceholders = map[string]bool{
	"cloud":          true,
	"org":            true,
	"account":        true,
	"project":        true, // alias for account
	"subscription":   true, // alias for account
	"region":         true,
	"resource_group": true, // alias for region
	"instance":       true,
	"engine":         true,
	"stream":         true,
	"date":           true,
	"year":           true,
	"month":          true,
	"day":            true,
	"hour":           true,
	"file":           true,
	"filename":       true,
}

var placeholderRe = regexp.MustCompile(`\{([a-z_]+)\}`)

// KeyContext provides all available metadata dimensions when rendering a
// destination object key from a PartitionTemplate.
type KeyContext struct {
	Prefix   string
	Cloud    string       // "aws", "gcp", "azure"
	Org      string       // Optional organization / tenant name
	Account  string       // AWS account, GCP project, or Azure subscription
	Region   string       // AWS region, GCP region, or Azure resource group
	Instance string       // DB instance / cluster ID
	Engine   EngineFamily // "postgres", "mariadb", "sqlserver"
	Stream   string       // e.g. "error", "postgresql", "mysql-slow", "pgaudit"
	Time     time.Time    // Timestamp for {date}/{year}/{month}/{day}/{hour} (defaults to now UTC)
	File     string       // Relative output file path (including .parquet suffix)
}

// PartitionTemplate renders destination object keys and directory prefixes
// according to a preset name or custom "{placeholder}/..." template.
type PartitionTemplate struct {
	raw     string
	dirTmpl string
}

// ParsePartitionTemplate parses a preset name (e.g. "instance", "day", "hour",
// "hive", "org-day", "org-hour", "account") or a custom template containing
// placeholders like "{date}" or "{account}". An empty string selects
// DefaultPartitionTemplate.
func ParsePartitionTemplate(spec string) (PartitionTemplate, error) {
	s := strings.TrimSpace(spec)
	if s == "" {
		s = DefaultPartitionTemplate
	}
	if preset, ok := PartitionPresets[strings.ToLower(s)]; ok {
		s = preset
	}
	s = strings.Trim(s, "/")
	if s == "" {
		return PartitionTemplate{}, fmt.Errorf("partition template cannot be empty")
	}

	// Validate all {placeholder} tokens.
	for _, m := range placeholderRe.FindAllStringSubmatch(s, -1) {
		if !allowedPlaceholders[m[1]] {
			return PartitionTemplate{}, fmt.Errorf("unknown partition placeholder {%s}", m[1])
		}
	}

	// Ensure {file} or {filename} is present; if omitted, append /{file} so
	// users can write shorthand directory templates like "dt={date}/hr={hour}".
	dirTmpl := s
	if !strings.Contains(s, "{file}") && !strings.Contains(s, "{filename}") {
		s = s + "/{file}"
	} else {
		// Strip the trailing file segment to compute the directory-only template
		// used for grouping streaming chunks and demuxed partitions.
		dirTmpl = stripFileSegment(s)
	}

	return PartitionTemplate{raw: s, dirTmpl: dirTmpl}, nil
}

// String returns the normalized template string.
func (t PartitionTemplate) String() string {
	if t.raw == "" {
		return DefaultPartitionTemplate
	}
	return t.raw
}

// RenderDir renders only the directory/partition prefix (without {file}),
// used to group records that belong in the same output partition/chunk.
func (t PartitionTemplate) RenderDir(kc KeyContext) string {
	tmpl := t.dirTmpl
	if tmpl == "" {
		tmpl = stripFileSegment(DefaultPartitionTemplate)
	}
	rendered := substitute(tmpl, kc)
	return joinPrefix(kc.Prefix, rendered)
}

// RenderKey renders the full destination object key (including prefix and file).
func (t PartitionTemplate) RenderKey(kc KeyContext) string {
	tmpl := t.raw
	if tmpl == "" {
		tmpl = DefaultPartitionTemplate
	}
	rendered := substitute(tmpl, kc)
	return joinPrefix(kc.Prefix, rendered)
}

func substitute(tmpl string, kc KeyContext) string {
	ts := kc.Time.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	cleanFile := strings.TrimPrefix(path.Clean("/"+kc.File), "/")
	if cleanFile == "." {
		cleanFile = ""
	}
	baseFile := path.Base(cleanFile)
	if baseFile == "." || baseFile == "/" {
		baseFile = ""
	}

	val := func(s, fallback string) string {
		s = strings.TrimSpace(s)
		if s == "" {
			return fallback
		}
		return sanitizeSegment(s)
	}

	vals := map[string]string{
		"cloud":          val(kc.Cloud, "unknown"),
		"org":            val(kc.Org, "default"),
		"account":        val(kc.Account, "unknown"),
		"project":        val(kc.Account, "unknown"),
		"subscription":   val(kc.Account, "unknown"),
		"region":         val(kc.Region, "unknown"),
		"resource_group": val(kc.Region, "unknown"),
		"instance":       val(kc.Instance, "unknown"),
		"engine":         val(string(kc.Engine), "unknown"),
		"stream":         val(kc.Stream, "logs"),
		"date":           ts.Format("2006-01-02"),
		"year":           ts.Format("2006"),
		"month":          ts.Format("01"),
		"day":            ts.Format("02"),
		"hour":           ts.Format("15"),
		"file":           cleanFile,
		"filename":       baseFile,
	}

	out := placeholderRe.ReplaceAllStringFunc(tmpl, func(tok string) string {
		name := tok[1 : len(tok)-1]
		return vals[name]
	})
	return strings.Trim(path.Clean("/"+out), "/")
}

func stripFileSegment(tmpl string) string {
	parts := strings.Split(tmpl, "/")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if strings.Contains(p, "{file}") || strings.Contains(p, "{filename}") {
			continue
		}
		out = append(out, p)
	}
	return strings.Join(out, "/")
}

func joinPrefix(prefix, key string) string {
	p := strings.Trim(prefix, "/")
	k := strings.Trim(key, "/")
	if p == "" {
		return k
	}
	if k == "" {
		return p
	}
	return p + "/" + k
}
