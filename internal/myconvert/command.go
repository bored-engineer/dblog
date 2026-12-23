package myconvert

import (
	"context"
	"fmt"
	"io"
	"regexp"
	"runtime"
	"strconv"
	"time"

	"github.com/bored-engineer/dblog/internal/cli"
	"github.com/bored-engineer/dblog/internal/sourceflag"
	"github.com/spf13/cobra"
)

// NewCommand builds the engine's conversion subcommand.
func NewCommand() *cobra.Command {
	var o options
	cmd := &cobra.Command{
		Use:     "mariadb FILE|DIRECTORY|- ...",
		Aliases: []string{"mysql", "percona", "aurora-mysql"},
		Short:   "Convert MariaDB, MySQL, Percona Server, and Aurora MySQL logs to Parquet",
		Args:    cobra.MinimumNArgs(1),
	}
	flags := cmd.Flags()
	flags.StringVarP(&o.dir, "out", "o", "", "output directory")
	flags.StringVar(&o.format, "format", "auto", "input format (auto, error, json, general, slow, audit)")
	flags.StringVar(&o.cloud, "cloud", "", "service the logs were exported from (cloudwatch, cloud-logging, azure-monitor); requires --format error, general, slow or audit")
	flags.BoolVar(&o.force, "force", false, "replace existing output after successful conversion")
	flags.BoolVar(&o.skipInvalid, "skip-invalid", false, "skip and count malformed JSON and audit records instead of failing the file")
	flags.BoolVar(&o.keepRaw, "keep-raw", false, "keep raw record text in Parquet output")
	flags.BoolVar(&o.removeSource, "remove-source", false, "remove each source file after conversion, unless records were skipped or invalid UTF-8, unpaired JSON surrogates or invalid XML characters were found")
	flags.BoolVar(&o.removeActive, "remove-active", false, "with --remove-source, also remove files without a rotation or compression suffix, which a server may still be writing")
	flags.BoolVar(&o.keepReplaced, "keep-replaced", false, "preserve outputs whose source was rotated away or rewritten (always on with --remove-source and stdin)")
	flags.BoolVar(&o.dryRun, "dry-run", false, "list planned outputs and ignored files without converting")
	flags.IntVarP(&o.jobs, "jobs", "j", runtime.GOMAXPROCS(0), "number of parallel workers")
	zone := flags.String("timezone", "UTC", "zone for timestamps without an offset (MySQL 5.5/5.6, MariaDB, self-hosted audit): an IANA name, Local or ±HH:MM")
	source := sourceflag.Register(flags)

	cmd.RunE = func(cmd *cobra.Command, paths []string) error {
		switch o.format {
		case "auto", "error", "json", "general", "slow", "audit":
		default:
			return fmt.Errorf("unknown --format %q", o.format)
		}
		if err := checkCloud(o.cloud, o.format); err != nil {
			return err
		}
		var err error
		if o.source, err = source(); err != nil {
			return err
		}
		if o.jobs < 1 {
			return fmt.Errorf("invalid --jobs %d", o.jobs)
		}
		loc, err := parseZone(*zone)
		if err != nil {
			return err
		}
		o.location = loc
		o.ctx = cmd.Context()
		o.input = cmd.InOrStdin()
		return cli.ConversionError(run(paths, o, cmd.OutOrStdout()))
	}
	return cmd
}

// checkCloud reports combinations that the service does not export.
func checkCloud(cloud, format string) error {
	switch cloud {
	case "":
		return nil
	case "cloudwatch", "cloud-logging", "azure-monitor":
	default:
		return fmt.Errorf("unknown --cloud %q", cloud)
	}
	switch format {
	case "slow", "audit":
		return nil
	case "error", "general":
		if cloud == "azure-monitor" {
			return fmt.Errorf("--cloud azure-monitor requires --format slow or audit")
		}
		return nil
	}
	return fmt.Errorf("--cloud requires --format error, general, slow or audit")
}

type options struct {
	input        io.Reader
	stdin        bool
	ctx          context.Context
	dir          string
	format       string
	cloud        string
	force        bool
	skipInvalid  bool
	keepRaw      bool
	removeSource bool
	removeActive bool
	keepReplaced bool
	dryRun       bool
	jobs         int
	location     *time.Location
	source       sourceflag.Values
}

var fixedZone = regexp.MustCompile(`^([+-])(\d\d):(\d\d)$`)

// parseZone accepts an IANA zone name, "Local", "UTC" or a fixed ±HH:MM offset.
func parseZone(v string) (*time.Location, error) {
	if m := fixedZone.FindStringSubmatch(v); m != nil {
		hours, _ := strconv.Atoi(m[2])
		minutes, _ := strconv.Atoi(m[3])
		if hours > 23 || minutes > 59 {
			return nil, fmt.Errorf("invalid --timezone offset %q", v)
		}
		offset := (hours*60 + minutes) * 60
		if m[1] == "-" {
			offset = -offset
		}
		return time.FixedZone(v, offset), nil
	}
	loc, err := time.LoadLocation(v)
	if err != nil || v == "" {
		return nil, fmt.Errorf("invalid --timezone %q: use an IANA name such as America/New_York, Local, UTC or ±HH:MM", v)
	}
	return loc, nil
}
