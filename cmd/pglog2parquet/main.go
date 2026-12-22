// Command pglog2parquet converts local PostgreSQL logs into Parquet files.
package main

import (
	"bufio"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata"

	"github.com/bored-engineer/pglog"
	"github.com/bored-engineer/pglog/pgaudit"
	kzstd "github.com/klauspost/compress/zstd"
	"github.com/parquet-go/parquet-go"
	"github.com/parquet-go/parquet-go/compress/zstd"
	"github.com/spf13/pflag"
)

type options struct {
	format, dir, prefix string
	force, skipInvalid  bool
	location            *time.Location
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
	flags.BoolVar(&o.skipInvalid, "skip-invalid", false, "skip malformed CSV and JSON records")
	flags.StringVar(&o.format, "format", "auto", "input format (auto, text, csv, json)")
	flags.StringVar(&o.prefix, "prefix", "", "custom PostgreSQL log_line_prefix for text logs")
	flags.BoolVar(&o.force, "force", false, "refresh both outputs after conversion, removing stale outputs with no matching records")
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
	if !validFormat(o.format) {
		fmt.Fprintf(stderr, "unknown --format %q\n", o.format)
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

func validFormat(s string) bool { return s == "auto" || s == "text" || s == "csv" || s == "json" }

// compressionSuffixes are stripped before detecting the format; the
// compression itself is detected from the file's first bytes.
var compressionSuffixes = []string{".gz", ".zst", ".bz2"}

var rotation = regexp.MustCompile(`\.[0-9][-0-9.]*$`)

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
	case ".zip", ".bz2", ".xz", ".zst", ".gz", ".parquet":
		return ""
	}
	if strings.HasPrefix(name, "postgresql.log.") {
		return "text"
	}
	return ""
}

func run(ctx context.Context, paths []string, o options, out io.Writer) error {
	if err := validateInputs(paths, o.dir); err != nil {
		return err
	}
	if len(paths) == 1 && paths[0] == "-" {
		if o.dir == "" {
			o.dir = "."
		}
		return fromStdin(ctx, o.format, o.dir, func(path string) error { return convert(ctx, path, "stdin", "stdin", o.format, o, out) })
	}
	format := o.format
	var errs []error
	matched := 0
	visit := func(path, relative string, explicit bool) {
		if strings.HasSuffix(strings.ToLower(path), ".parquet") {
			return
		}
		kind := detect(path)
		if kind == "" && !explicit {
			return
		}
		if format != "auto" {
			if !explicit && kind != format {
				return
			}
			kind = format
		}
		if kind == "" {
			errs = append(errs, fmt.Errorf("%s: unknown extension, specify --format", path))
			return
		}
		matched++
		if err := convert(ctx, path, path, relative, kind, o, out); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", path, err))
		}
	}
	for _, root := range paths {
		if ctx.Err() != nil {
			break
		}
		walkRoot, err := resolveRoot(root)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if walkRoot == "" {
			// An explicit symlink to a regular file.
			visit(root, filepath.Base(root), true)
			continue
		}
		// Errors are collected so one unreadable entry does not stop the walk.
		walkErr := filepath.WalkDir(walkRoot, func(path string, d fs.DirEntry, err error) error {
			if ctx.Err() != nil {
				return filepath.SkipAll
			}
			display := path
			if walkRoot != root {
				rel, relErr := filepath.Rel(walkRoot, path)
				if relErr == nil {
					display = filepath.Join(root, rel)
				}
			}
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", display, unwrapPathError(err)))
				return nil
			}
			if d.Type().IsRegular() {
				rel := filepath.Base(root)
				if path != walkRoot {
					var err error
					rel, err = filepath.Rel(walkRoot, path)
					if err != nil {
						return err
					}
				}
				if path != walkRoot && len(paths) > 1 && o.dir != "" {
					rel = filepath.Join(filepath.Base(root), rel)
				}
				visit(display, rel, path == walkRoot)
			}
			return nil
		})
		if walkErr != nil {
			errs = append(errs, walkErr)
		}
	}
	if ctx.Err() != nil {
		errs = append(errs, errors.New("interrupted"))
	}
	if matched == 0 && len(errs) == 0 {
		return errors.New("no matching log files")
	}
	return errors.Join(errs...)
}

// Resolve directory symlinks. For files, return "" to write beside the link.
func resolveRoot(root string) (string, error) {
	info, err := os.Lstat(root)
	if err != nil {
		return "", err
	}
	if info.Mode()&fs.ModeSymlink == 0 {
		if !info.Mode().IsRegular() && !info.IsDir() {
			return "", fmt.Errorf("%s: not a regular file or directory", root)
		}
		return root, nil
	}
	target, err := os.Stat(root)
	if err != nil {
		return "", err
	}
	switch {
	case target.Mode().IsRegular():
		return "", nil
	case target.IsDir():
		return filepath.EvalSymlinks(root)
	}
	return "", fmt.Errorf("%s: not a regular file or directory", root)
}

func unwrapPathError(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return fmt.Errorf("%s: %w", pe.Op, pe.Err)
	}
	return err
}

func decompress(path string, r io.Reader) (io.Reader, func(), error) {
	br := bufio.NewReader(r)
	magic, _ := br.Peek(4)
	nop := func() {}
	switch {
	case bytes.HasPrefix(magic, []byte{0x1f, 0x8b}):
		gz, err := gzip.NewReader(br)
		if err != nil {
			return nil, nil, err
		}
		return gz, func() { gz.Close() }, nil
	case bytes.HasPrefix(magic, []byte{0x28, 0xb5, 0x2f, 0xfd}):
		zr, err := kzstd.NewReader(br, kzstd.WithDecoderConcurrency(1))
		if err != nil {
			return nil, nil, err
		}
		return zr, zr.Close, nil
	case bytes.HasPrefix(magic, []byte("BZh")):
		return bzip2.NewReader(br), nop, nil
	}
	lower := strings.ToLower(path)
	for _, suffix := range compressionSuffixes {
		if strings.HasSuffix(lower, suffix) {
			return nil, nil, fmt.Errorf("file name ends in %s but the contents are not %s-compressed", suffix, strings.TrimPrefix(suffix, "."))
		}
	}
	return br, nop, nil
}

// Rotation can leave empty files, so errEmpty is normally nonfatal.
var errEmpty = errors.New("empty PostgreSQL log")

func convert(ctx context.Context, path, display, relative, kind string, o options, out io.Writer) error {
	force := o.force
	base, err := outputBase(path, relative, o.dir)
	if err != nil {
		return err
	}
	src, err := os.Open(path)
	if err != nil {
		return err
	}
	defer src.Close()
	before, err := src.Stat()
	if err != nil {
		return err
	}
	raw := &sourceReader{ctx: ctx, file: src, sum: sha256.New()}
	pg := output[row]{path: base + ".postgres.parquet"}
	audit := output[auditRow]{path: base + ".pgaudit.parquet"}
	defer pg.cleanup()
	defer audit.cleanup()
	if err := pg.prepare(); err != nil {
		return err
	}
	if err := audit.prepare(); err != nil {
		return err
	}
	meta := provenance(kind)
	meta["source.path"] = filepath.ToSlash(relative)
	meta["source.skip_invalid"] = strconv.FormatBool(o.skipInvalid)
	if o.location != nil {
		meta["source.timezone"] = o.location.String()
	} else {
		meta["source.timezone"] = "strict"
	}
	if kind == "text" && o.prefix != "" {
		meta["source.prefix"] = o.prefix
	}
	if !force && (pg.existing != nil || audit.existing != nil) {
		if err := raw.preflight(); err != nil {
			return err
		}
		// A matching footer can still have a missing sibling.
		meta["output.streams"] = streams(pg.existing != nil, audit.existing != nil)
		current := true
		for _, dest := range []struct {
			path, stream string
			info         fs.FileInfo
		}{{pg.path, "postgres", pg.existing}, {audit.path, "pgaudit", audit.existing}} {
			if dest.info == nil {
				continue
			}
			meta["output.stream"] = dest.stream
			match, err := meta.matches(dest.path, raw.expected)
			if err != nil {
				return err
			}
			current = current && match && unchanged(dest.path, dest.info)
		}
		if current {
			if err := checkInput(path, before); err != nil {
				return err
			}
			fmt.Fprintln(out, "skipped", display)
			return nil
		}
	}
	input, closeInput, err := decompress(display, raw)
	if err != nil {
		return err
	}
	defer closeInput()
	stats, err := writeParquet(ctx, input, kind, meta["source.path"], o, &pg, &audit)
	if errors.Is(err, errEmpty) {
		if pg.existing != nil || audit.existing != nil {
			return errors.New("input has no records; previous output retained")
		}
		fmt.Fprintln(out, "skipped", display, "(empty)")
		return nil
	}
	if err != nil {
		return err
	}
	meta["output.streams"] = streams(pg.count > 0, audit.count > 0)
	meta["output.stream"] = "postgres"
	if err := pg.finish(meta, raw); err != nil {
		return err
	}
	meta["output.stream"] = "pgaudit"
	if err := audit.finish(meta, raw); err != nil {
		return err
	}
	if testHookConverted != nil {
		testHookConverted(path)
	}
	if err := checkInput(path, before); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if stats.skipped > 0 {
		fmt.Fprintf(out, "%s: skipped %d unrecognized lines\n", display, stats.skipped)
	}
	if stats.invalid > 0 {
		fmt.Fprintf(out, "%s: %d invalid skipped\n", display, stats.invalid)
	}
	if stats.repaired > 0 {
		fmt.Fprintf(out, "%s: replaced invalid UTF-8 with U+FFFD in %d records\n", display, stats.repaired)
	}
	if err := audit.publish(force, out); err != nil {
		return err
	}
	return pg.publish(force, out)
}

// flushBytes is the approximate row group size at which output is flushed.
var flushBytes int64 = 64 << 20

// testHookConverted runs before the final input check.
var testHookConverted func(path string)

func checkInput(path string, before os.FileInfo) error {
	after, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !os.SameFile(before, after) || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		return errors.New("input changed during conversion")
	}
	return nil
}

func streams(pg, audit bool) string {
	if pg && audit {
		return "postgres,pgaudit"
	}
	if pg {
		return "postgres"
	}
	return "pgaudit"
}

type output[T any] struct {
	path     string
	existing fs.FileInfo
	tmp      *os.File
	w        *parquet.GenericWriter[T]
	count    int
	start    int64
	buf      [1]T
}

func (o *output[T]) prepare() error {
	info, err := os.Lstat(o.path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("destination is not a regular file: %s", o.path)
	}
	o.existing = info

	return nil
}

func (o *output[T]) cleanup() {
	if o.tmp != nil {
		o.tmp.Close()
		os.Remove(o.tmp.Name())
	}
}

func (o *output[T]) add(r T) error {

	if o.w == nil {
		tmp, err := os.CreateTemp(filepath.Dir(o.path), ".pglog2parquet.tmp-*")
		if err != nil {
			return err
		}
		o.tmp = tmp
		o.w = parquet.NewGenericWriter[T](tmp, parquet.CreatedBy(repository, version, revision), parquet.Compression(&zstd.Codec{}), parquet.MaxRowsPerRowGroup(128*1024))
	}
	o.buf[0] = r
	if _, err := o.w.Write(o.buf[:]); err != nil {
		return err
	}
	o.count++
	if o.count%128 == 0 && o.w.Size()-o.start >= flushBytes {
		if err := o.w.Flush(); err != nil {
			return err
		}
		o.start = o.w.Size()
	}
	return nil
}

func (o *output[T]) finish(meta metadata, raw *sourceReader) error {
	if o.w == nil {
		return nil
	}
	if err := meta.stamp(o.w, raw); err != nil {
		return err
	}
	if err := o.w.Close(); err != nil {
		return err
	}
	if err := o.tmp.Sync(); err != nil {
		return err
	}
	return o.tmp.Close()
}

func (o *output[T]) publish(force bool, out io.Writer) error {
	if o.existing != nil {
		if !unchanged(o.path, o.existing) {
			return fmt.Errorf("output changed during conversion: %s", o.path)
		}
		if o.tmp == nil {
			if err := os.Remove(o.path); err != nil {
				return err
			}
			syncDir(filepath.Dir(o.path))
			return nil
		}
		if err := os.Rename(o.tmp.Name(), o.path); err != nil {
			return err
		}
		o.tmp = nil
	} else if o.tmp == nil {
		return nil
	} else if force {
		if err := os.Rename(o.tmp.Name(), o.path); err != nil {
			return err
		}
		o.tmp = nil
	} else {
		if err := os.Link(o.tmp.Name(), o.path); err != nil {
			return err
		}
		_ = os.Remove(o.tmp.Name())
		o.tmp = nil
	}
	syncDir(filepath.Dir(o.path))
	fmt.Fprintf(out, "%s (%d records)\n", o.path, o.count)
	return nil
}

// Some filesystems do not support directory sync.
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
}

type convertStats struct {
	invalid int64
	// skipped counts text log lines that matched no supported prefix.
	skipped int64
	// repaired counts records with bytes that were not valid UTF-8.
	repaired int
}

func writeParquet(ctx context.Context, src io.Reader, kind, relative string, o options, pg *output[row], audit *output[auditRow]) (stats convertStats, err error) {
	var s pglog.Scanner
	switch kind {
	case "text":
		var scanner *pglog.TextScanner
		if o.prefix != "" {
			var err error
			scanner, err = pglog.NewTextScannerWithPrefix(src, o.prefix)
			if err != nil {
				return convertStats{}, err
			}
		} else {
			scanner = pglog.NewTextScanner(src)
		}
		scanner.Location = o.location
		s = scanner
	case "csv":
		scanner := pglog.NewCSVScanner(src)
		scanner.Location = o.location
		scanner.SkipInvalid = o.skipInvalid
		s = scanner
	case "json":
		scanner := pglog.NewJSONScanner(src)
		scanner.Location = o.location
		scanner.SkipInvalid = o.skipInvalid
		s = scanner
	default:
		return convertStats{}, fmt.Errorf("unknown format %q", kind)
	}
	n := 0
	for s.Scan() {
		n++
		if n%1024 == 0 {
			if err := ctx.Err(); err != nil {
				return convertStats{}, err
			}
		}
		entry := s.Entry()
		// Parquet strings require valid UTF-8.
		if repairUTF8(&entry) {
			stats.repaired++
		}
		r, err := makeRow(entry)
		if err != nil {
			if o.skipInvalid && kind != "text" {
				stats.invalid++
				continue
			}
			return convertStats{}, fmt.Errorf("record %d: %w", n, err)
		}
		r.LogFile = relative
		r.LogLine = s.Line()
		if a, ok := pgaudit.Parse(entry); ok {
			err = audit.add(makeAuditRow(r, a))
		} else {
			err = pg.add(r)
		}
		if err != nil {
			return convertStats{}, err
		}
	}
	if err := s.Err(); err != nil {
		return convertStats{}, fmt.Errorf("record %d: %w", n+1, err)
	}
	if ts, ok := s.(*pglog.TextScanner); ok {
		stats.skipped = ts.Skipped()
	} else {
		stats.invalid += s.Skipped()
	}
	if pg.count+audit.count == 0 {
		if stats.invalid > 0 {
			return stats, fmt.Errorf("no valid records (%d invalid skipped)", stats.invalid)
		}
		if stats.skipped > 0 {
			return convertStats{}, fmt.Errorf("no PostgreSQL records recognized in %d lines; check that log_line_prefix is supported", stats.skipped)
		}
		return convertStats{}, errEmpty
	}
	return stats, ctx.Err()
}
