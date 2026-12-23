// Command pglog2parquet converts local PostgreSQL logs into Parquet files.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata"

	"github.com/bored-engineer/pglog"
	"github.com/spf13/pflag"
)

type options struct {
	stdin, removeActive, keepReplaced                     bool
	format, dir, prefix                                   string
	force, skipInvalid, keepMessage, removeSource, dryRun bool
	jobs                                                  int
	location                                              *time.Location
}

func main() {
	os.Exit(realMain(os.Args[1:], os.Stdout, os.Stderr))
}

func realMain(args []string, stdout, stderr io.Writer) int {
	flags := pflag.NewFlagSet("pglog2parquet", pflag.ContinueOnError)
	flags.SetOutput(stderr)
	var o options
	flags.StringVarP(&o.dir, "out", "o", "", "output directory")
	zone := flags.String("timezone", "", "IANA zone for named log abbreviations")
	flags.BoolVar(&o.skipInvalid, "skip-invalid", false, "skip malformed or oversized records and text lines with invalid timestamps, and accept files that mostly do not match the log_line_prefix")
	flags.StringVar(&o.format, "format", "auto", "input format (auto, text, csv, json, syslog, cloud)")
	flags.StringVar(&o.prefix, "prefix", "", "custom PostgreSQL log_line_prefix for text, syslog and cloud logs")
	flags.BoolVar(&o.keepMessage, "keep-message", false, "keep raw message (and statement detail) columns when parsed into pgaudit, autoexplain, statement_log, or connection")
	flags.BoolVar(&o.removeSource, "remove-source", false, "remove completely converted rotated or compressed logs")
	flags.BoolVar(&o.removeActive, "remove-active", false, "with --remove-source, also remove logs without a rotation or compression suffix")
	flags.BoolVar(&o.keepReplaced, "keep-replaced", false, "preserve outputs whose source was rotated away or rewritten (always on with --remove-source and stdin)")
	flags.BoolVar(&o.dryRun, "dry-run", false, "list planned outputs and ignored files without converting")
	flags.IntVarP(&o.jobs, "jobs", "j", runtime.GOMAXPROCS(0), "number of parallel workers")
	flags.BoolVar(&o.force, "force", false, "replace existing output after successful conversion")
	showVersion := flags.Bool("version", false, "print the version and exit")
	flags.Usage = func() {
		fmt.Fprintln(stderr, "Usage: pglog2parquet [options] FILE|DIRECTORY|- ...")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, pflag.ErrHelp) {
			return 0
		}
		fmt.Fprintln(stderr, err)
		flags.Usage()
		return 2
	}
	if *showVersion {
		fmt.Fprintf(stdout, "pglog2parquet %s (%s)\n", version, revision)
		return 0
	}
	if !validFormat(o.format) {
		fmt.Fprintf(stderr, "unknown --format %q\n", o.format)
		flags.Usage()
		return 2
	}
	if o.jobs < 1 {
		fmt.Fprintf(stderr, "invalid --jobs %d\n", o.jobs)
		flags.Usage()
		return 2
	}
	if flags.NArg() == 0 {
		flags.Usage()
		return 2
	}
	if *zone != "" {
		loc, err := time.LoadLocation(*zone)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		o.location = loc
	}
	if o.prefix != "" {
		if _, err := pglog.NewTextScannerWithPrefix(strings.NewReader(""), o.prefix); err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		if !prefixHasTime(o.prefix) {
			fmt.Fprintf(stderr, "--prefix %q must include %%m, %%t or %%n before any %%q\n", o.prefix)
			return 2
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, flags.Args(), o, stdout)
	interrupted := ctx.Err() != nil
	stop()
	if err != nil {
		fmt.Fprintln(stderr, err)
		if interrupted {
			return 130
		}
		return 1
	}
	return 0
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

func validFormat(s string) bool {
	switch s {
	case "auto", "text", "csv", "json", "syslog", "cloud":
		return true
	}
	return false
}

// nameKind is the format that detect reports for files of format. Syslog and
// cloud files share names with the plain ones, so they are never detected.
func nameKind(format string) string {
	switch format {
	case "syslog":
		return "text"
	case "cloud":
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
	for _, suffix := range compressionSuffixes {
		if strings.HasSuffix(name, suffix) {
			return false
		}
	}
	return !rotation.MatchString(name)
}

func detect(path string) string {
	name := strings.ToLower(filepath.Base(path))
	for _, suffix := range compressionSuffixes {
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
