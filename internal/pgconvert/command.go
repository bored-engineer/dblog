package pgconvert

import (
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/bored-engineer/dblog/internal/cli"
	"github.com/bored-engineer/dblog/internal/logfile"
	"github.com/bored-engineer/dblog/internal/sourceflag"
	"github.com/bored-engineer/dblog/postgres"
	"github.com/spf13/cobra"
)

type options struct {
	input                                                 io.Reader
	stdin, removeActive, keepReplaced                     bool
	format, dir, prefix                                   string
	force, skipInvalid, keepMessage, removeSource, dryRun bool
	jobs                                                  int
	location                                              *time.Location
	source                                                sourceflag.Values
}

// NewCommand builds the engine's conversion subcommand.
func NewCommand() *cobra.Command {
	var o options
	cmd := &cobra.Command{
		Use:     "postgres FILE|DIRECTORY|- ...",
		Aliases: []string{"postgresql", "pg", "aurora-postgres"},
		Short:   "Convert PostgreSQL logs to Parquet",
		Args:    cobra.MinimumNArgs(1),
	}
	flags := cmd.Flags()
	flags.StringVarP(&o.dir, "out", "o", "", "output directory")
	zone := flags.String("timezone", "", "IANA zone for named log abbreviations")
	flags.BoolVar(&o.skipInvalid, "skip-invalid", false, "skip malformed or oversized records and text lines with invalid timestamps, and accept files that mostly do not match the log_line_prefix")
	flags.StringVar(&o.format, "format", "auto", "input format ("+strings.Join(formats, ", ")+")")
	flags.StringVar(&o.prefix, "prefix", "", "custom PostgreSQL log_line_prefix for text, syslog, cloudwatch, cloud-logging and azure-monitor logs")
	flags.BoolVar(&o.keepMessage, "keep-message", false, "keep raw message (and statement detail) columns when parsed into pgaudit, autoexplain, statement_log, or connection")
	flags.BoolVar(&o.removeSource, "remove-source", false, "remove completely converted rotated or compressed logs")
	flags.BoolVar(&o.removeActive, "remove-active", false, "with --remove-source, also remove logs without a rotation or compression suffix")
	flags.BoolVar(&o.keepReplaced, "keep-replaced", false, "preserve outputs whose source was rotated away or rewritten (always on with --remove-source and stdin)")
	flags.BoolVar(&o.dryRun, "dry-run", false, "list planned outputs and ignored files without converting")
	flags.IntVarP(&o.jobs, "jobs", "j", runtime.GOMAXPROCS(0), "number of parallel workers")
	flags.BoolVar(&o.force, "force", false, "replace existing output after successful conversion")
	source := sourceflag.Register(flags)

	cmd.RunE = func(cmd *cobra.Command, paths []string) error {
		if !validFormat(o.format) {
			return fmt.Errorf("unknown --format %q, want one of %s", o.format, strings.Join(formats, ", "))
		}
		var err error
		if o.source, err = source(); err != nil {
			return err
		}
		if o.jobs < 1 {
			return fmt.Errorf("invalid --jobs %d", o.jobs)
		}
		if *zone != "" {
			loc, err := time.LoadLocation(*zone)
			if err != nil {
				return err
			}
			o.location = loc
		}
		if o.prefix != "" {
			if _, err := postgres.NewTextScannerWithPrefix(strings.NewReader(""), o.prefix); err != nil {
				return err
			}
			if !prefixHasTime(o.prefix) {
				return fmt.Errorf("--prefix %q must include %%m, %%t or %%n before any %%q", o.prefix)
			}
		}
		o.input = cmd.InOrStdin()
		return cli.ConversionError(run(cmd.Context(), paths, o, cmd.OutOrStdout()))
	}
	return cmd
}

// prefixHasTime reports whether every line written with a valid
// log_line_prefix carries a timestamp.
func prefixHasTime(prefix string) bool {
	for i := 0; i < len(prefix); i++ {
		if prefix[i] != '%' {
			continue
		}
		// Skip the padding between the percent sign and the escape.
		for i++; i < len(prefix) && (prefix[i] == '-' || prefix[i] >= '0' && prefix[i] <= '9'); i++ {
		}
		if i == len(prefix) || prefix[i] == 'q' {
			return false
		}
		if prefix[i] == 'm' || prefix[i] == 't' || prefix[i] == 'n' {
			return true
		}
	}
	return false
}

var formats = []string{"auto", "text", "csv", "json", "syslog", "cloudwatch", "cloud-logging", "azure-monitor", "cloudnativepg"}

func validFormat(s string) bool { return slices.Contains(formats, s) }

// nameKind is the format that detect reports for files of format. Syslog and
// cloud files share names with the plain ones, so they are never detected.
func nameKind(format string) string {
	switch format {
	case "syslog":
		return "text"
	case "cloudwatch", "cloud-logging", "azure-monitor", "cloudnativepg":
		return "json"
	}
	return format
}

// rotation matches suffixes such as ".1", logrotate's "-20260718", or ".old".
var rotation = regexp.MustCompile(`(?:[-.][0-9][-0-9.]*|[-.]old)$`)

// The date in a PostgreSQL filename like postgresql-2026-07-18.log
// does not mean the server has closed it.
func activeName(path string) bool {
	name := strings.ToLower(filepath.Base(path))
	for _, suffix := range logfile.CompressionSuffixes {
		if strings.HasSuffix(name, suffix) {
			return false
		}
	}
	return !rotation.MatchString(name)
}

// detectFor is like detect, but also recognizes names specific to format.
func detectFor(path, format string) string {
	if format == "cloudwatch" && logfile.CloudWatchObject(path) {
		return nameKind(format)
	}
	return detect(path)
}

func detect(path string) string {
	name := strings.ToLower(filepath.Base(path))
	for _, suffix := range logfile.CompressionSuffixes {
		if trimmed, ok := strings.CutSuffix(name, suffix); ok {
			name = trimmed
			break
		}
	}
	name = rotation.ReplaceAllString(name, "")
	switch filepath.Ext(name) {
	case ".csv", ".csvlog":
		return "csv"
	case ".json", ".jsonlog", ".jsonl", ".ndjson":
		return "json"
	case ".log", ".txt":
		return "text"
	case ".zip", ".bz2", ".xz", ".lz4", ".zst", ".gz", ".parquet":
		return ""
	}
	switch {
	case strings.HasPrefix(name, "postgresql.log."):
		return "text"
	case strings.HasPrefix(name, "postgresql.csv."):
		return "csv"
	case strings.HasPrefix(name, "postgresql.json."):
		return "json"
	}
	return ""
}
