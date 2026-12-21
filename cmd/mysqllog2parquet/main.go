// Command mysqllog2parquet converts local MySQL logs to adjacent Parquet files.
package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // -timezone works without a system zone database

	"github.com/bored-engineer/mysqllog"
	"github.com/parquet-go/parquet-go"
	"github.com/parquet-go/parquet-go/compress/zstd"
)

func main() {
	os.Exit(realMain(os.Args[1:], os.Stdout, os.Stderr))
}

func realMain(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("mysqllog2parquet", flag.ContinueOnError)
	flags.SetOutput(stderr)
	var o options
	flags.StringVar(&o.format, "format", "auto", "input format (auto, error, json, general, slow, audit)")
	flags.BoolVar(&o.force, "force", false, "replace existing output after successful conversion")
	flags.BoolVar(&o.skipInvalid, "skip-invalid", false, "skip and count malformed JSON and audit records instead of failing the file")
	zone := flags.String("timezone", "UTC", "zone for timestamps without an offset (MySQL 5.5/5.6, MariaDB, self-hosted audit): an IANA name, Local or ±HH:MM")
	flags.Usage = func() {
		fmt.Fprintln(stderr, "Usage: mysqllog2parquet [options] FILE|DIRECTORY ...")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	switch o.format {
	case "auto", "error", "json", "general", "slow", "audit":
	default:
		fmt.Fprintf(stderr, "unknown -format %q\n", o.format)
		flags.Usage()
		return 2
	}
	if flags.NArg() == 0 {
		flags.Usage()
		return 2
	}
	loc, err := parseZone(*zone)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	o.location = loc
	if err := run(flags.Args(), o, stdout); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

type options struct {
	format      string
	force       bool
	skipInvalid bool
	location    *time.Location
}

var fixedZone = regexp.MustCompile(`^([+-])(\d\d):(\d\d)$`)

// parseZone accepts an IANA zone name, "Local", "UTC" or a fixed ±HH:MM offset.
func parseZone(v string) (*time.Location, error) {
	if m := fixedZone.FindStringSubmatch(v); m != nil {
		// The regexp guarantees two digits each.
		hours, _ := strconv.Atoi(m[2])
		minutes, _ := strconv.Atoi(m[3])
		if hours > 23 || minutes > 59 {
			return nil, fmt.Errorf("invalid -timezone offset %q", v)
		}
		offset := (hours*60 + minutes) * 60
		if m[1] == "-" {
			offset = -offset
		}
		return time.FixedZone(v, offset), nil
	}
	loc, err := time.LoadLocation(v)
	if err != nil || v == "" {
		return nil, fmt.Errorf("invalid -timezone %q: use an IANA name such as America/New_York, Local, UTC or ±HH:MM", v)
	}
	return loc, nil
}

const tmpPrefix = ".mysqllog2parquet.tmp-"

func detect(path string) string {
	name := strings.TrimSuffix(strings.ToLower(filepath.Base(path)), ".gz")
	switch filepath.Ext(name) {
	case ".json", ".jsonl", ".ndjson":
		return "json"
	case ".xz", ".bz2", ".zip", ".zst":
		return ""
	}
	for _, pair := range [][2]string{{"mysql-error.log", "error"}, {"mysql-error-running.log", "error"}, {"mysql-general.log", "general"}, {"mysql-slowquery.log", "slow"}, {"server_audit.log", "audit"}, {"audit.log", "audit"}} {
		if name == pair[0] || strings.HasPrefix(name, pair[0]+".") {
			return pair[1]
		}
	}
	return ""
}

// errEmpty marks input without records. It is reported, not treated as failure,
// because rotation routinely leaves empty files.
var errEmpty = errors.New("empty MySQL log")

// beforePublish is a test hook that runs after conversion, before the
// input check and the output link or rename.
var beforePublish func(tmp, dst string)

func run(paths []string, o options, out io.Writer) error {
	var errs []error
	matched := 0
	for _, root := range paths {
		// Stat follows symlinks, so a linked file or directory argument works.
		// Symlinks inside a directory are not followed, avoiding loops and
		// duplicate conversions.
		info, err := os.Stat(root)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !info.IsDir() {
			if !info.Mode().IsRegular() {
				errs = append(errs, fmt.Errorf("%s: not a regular file", root))
				continue
			}
			kind := o.format
			if kind == "auto" {
				kind = detect(root)
			}
			if kind == "" {
				errs = append(errs, fmt.Errorf("%s: unrecognized filename, specify -format", root))
				continue
			}
			matched++
			if err := process(root, filepath.Base(root), kind, o, out); err != nil {
				errs = append(errs, err)
			}
			continue
		}
		// os.DirFS opens the root through symlinks.
		err = fs.WalkDir(os.DirFS(root), ".", func(rel string, d fs.DirEntry, err error) error {
			path := filepath.Join(root, filepath.FromSlash(rel))
			if err != nil {
				// Report and keep converting the rest of the tree. DirFS
				// errors name the relative path; show the real one.
				if pe, ok := errors.AsType[*fs.PathError](err); ok {
					pe.Path = path
				}
				errs = append(errs, err)
				return nil
			}
			name := d.Name()
			if !d.Type().IsRegular() || strings.HasSuffix(strings.ToLower(name), ".parquet") || strings.HasPrefix(name, tmpPrefix) {
				return nil
			}
			kind := detect(path)
			if kind == "" || (o.format != "auto" && kind != o.format) {
				return nil
			}
			if kind == "json" && o.format == "auto" {
				// Extension matching alone would claim unrelated JSON files.
				ok, err := sniffJSON(path)
				if err != nil {
					errs = append(errs, fmt.Errorf("%s: %w", path, err))
					return nil
				}
				if !ok {
					fmt.Fprintln(out, "skipped", path, "(not a MySQL JSON error log)")
					return nil
				}
			}
			matched++
			if err := process(path, rel, kind, o, out); err != nil {
				errs = append(errs, err)
			}
			return nil
		})
		if err != nil {
			errs = append(errs, err)
		}
	}
	if matched == 0 && len(errs) == 0 {
		return errors.New("no matching MySQL log files")
	}
	return errors.Join(errs...)
}

func process(path, relative, kind string, o options, out io.Writer) error {
	suffix := ".mysql.parquet"
	if kind == "audit" {
		suffix = ".mysql_audit.parquet"
	}
	dst := path + suffix
	n, skipped, err := convert(path, dst, kind, filepath.ToSlash(relative), o)
	switch {
	case errors.Is(err, errCurrent):
		fmt.Fprintln(out, "skipped", dst)
		return nil
	case errors.Is(err, errEmpty):
		fmt.Fprintln(out, "skipped", path, "(empty)")
		return nil
	case err != nil:
		return fmt.Errorf("%s: %w", path, err)
	case skipped > 0:
		fmt.Fprintf(out, "%s (%d records, %d invalid skipped)\n", dst, n, skipped)
	default:
		fmt.Fprintf(out, "%s (%d records)\n", dst, n)
	}
	return nil
}

// openInput returns the decompressed contents of path.
func openInput(src io.Reader, path string) (io.Reader, func() error, error) {
	if !strings.HasSuffix(strings.ToLower(path), ".gz") {
		return src, func() error { return nil }, nil
	}
	gz, err := gzip.NewReader(src)
	if err != nil {
		return nil, nil, err
	}
	return gz, gz.Close, nil
}

// sniffJSON reports whether the first nonblank line is an object with a
// field the MySQL JSON scanner requires.
func sniffJSON(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	r, closeInput, err := openInput(f, path)
	if err != nil {
		return false, err
	}
	defer closeInput()
	br := bufio.NewReader(io.LimitReader(r, 1<<20))
	for first := true; ; first = false {
		line, err := br.ReadBytes('\n')
		if first {
			line = bytes.TrimPrefix(line, []byte("\xef\xbb\xbf"))
		}
		if line = bytes.TrimSpace(line); len(line) > 0 {
			var fields map[string]json.RawMessage
			if json.Unmarshal(line, &fields) != nil {
				return false, nil
			}
			_, msg := fields["msg"]
			_, code := fields["err_code"]
			_, symbol := fields["err_symbol"]
			return msg || code || symbol, nil
		}
		if err == io.EOF {
			// Empty files are left to convert, which reports them.
			return true, nil
		}
		if err != nil {
			return false, err
		}
	}
}

var errCurrent = errors.New("output already current")

func convert(path, dst, kind, relative string, o options) (n int, skipped int64, err error) {
	src, err := os.Open(path)
	if err != nil {
		return 0, 0, err
	}
	defer src.Close()
	before, err := src.Stat()
	if err != nil {
		return 0, 0, err
	}
	raw := &sourceReader{file: src, ctx: context.Background(), sum: sha256.New()}
	meta := provenance(kind)
	meta["source.path"] = relative
	zone := o.location
	if zone == nil {
		zone = time.UTC
	}
	meta["source.timezone"] = zone.String()
	meta["source.skip_invalid"] = strconv.FormatBool(o.skipInvalid)
	existing, err := os.Lstat(dst)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return 0, 0, err
	}
	if existing != nil {
		if !existing.Mode().IsRegular() {
			return 0, 0, fmt.Errorf("destination is not a regular file: %s", dst)
		}
		if !o.force {
			if err := raw.preflight(); err != nil {
				return 0, 0, err
			}
			current, err := meta.matches(dst, raw.expected)
			if err != nil {
				return 0, 0, err
			}
			if current {
				if err := checkInput(path, before); err != nil {
					return 0, 0, err
				}
				if !unchanged(dst, existing) {
					return 0, 0, errors.New("output changed during conversion")
				}
				return 0, 0, errCurrent
			}
		}
	}
	input, closeInput, err := openInput(raw, path)
	if err != nil {
		return 0, 0, err
	}
	defer closeInput()
	tmp, err := os.CreateTemp(filepath.Dir(path), tmpPrefix+"*")
	if err != nil {
		return 0, 0, err
	}
	defer os.Remove(tmp.Name())
	if kind == "audit" {
		s := mysqllog.NewAuditScanner(input)
		s.SkipInvalid = o.skipInvalid
		s.Location = o.location
		n, err = write(tmp, raw, meta, s, func() auditRecord { return auditRecord{s.Entry(), location{relative, s.Line()}} })
		skipped = s.Skipped()
	} else {
		s := mysqllog.NewScanner(input, "mysql-"+kind)
		s.SkipInvalid = o.skipInvalid
		s.Location = o.location
		recognized := 0
		n, err = write(tmp, raw, meta, s, func() record {
			if s.Matched() {
				recognized++
			}
			return record{s.Entry(), location{relative, s.Line()}}
		})
		skipped = s.Skipped()
		if err == nil && recognized == 0 {
			// Text scanners accept any input, so check that it had the right shape.
			err = fmt.Errorf("no %s log records recognized; check -format and compression", kind)
		}
	}
	if err == nil {
		// Persist the data and footer before publishing the file.
		err = tmp.Sync()
	}
	closeErr := tmp.Close()
	if errors.Is(err, errEmpty) && existing != nil {
		return 0, skipped, errors.New("input has no records; previous output retained")
	}
	if err != nil {
		return n, skipped, err
	}
	if closeErr != nil {
		return n, skipped, closeErr
	}
	if beforePublish != nil {
		beforePublish(tmp.Name(), dst)
	}
	if err := checkInput(path, before); err != nil {
		return n, skipped, err
	}
	if existing != nil && !unchanged(dst, existing) {
		return n, skipped, errors.New("output changed during conversion")
	}
	if existing != nil {
		err = os.Rename(tmp.Name(), dst)
	} else {
		err = os.Link(tmp.Name(), dst)
	}
	if err != nil {
		return n, skipped, err
	}
	syncDir(filepath.Dir(dst))
	return n, skipped, nil
}

// syncDir makes a new directory entry durable. Some platforms and
// filesystems cannot sync directories, so failures are ignored.
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
}

// parquet-go inlines anonymous fields, keeping input provenance out of the parser.
type location struct {
	File string `parquet:"log_file,dict"`
	Line int64  `parquet:"log_line,delta"`
}
type record struct {
	mysqllog.Entry
	location
}
type auditRecord struct {
	mysqllog.AuditEntry
	location
}

type scanner interface {
	Scan() bool
	Err() error
}

func write[T any](dst io.Writer, raw *sourceReader, meta metadata, s scanner, current func() T) (int, error) {
	w := parquet.NewGenericWriter[T](dst, parquet.CreatedBy(repository, version, revision), parquet.Compression(&zstd.Codec{}), parquet.MaxRowsPerRowGroup(128*1024))
	var buf [1]T
	var start int64
	n := 0
	for s.Scan() {
		buf[0] = current()
		if _, err := w.Write(buf[:]); err != nil {
			return n, err
		}
		n++
		if n%128 == 0 && w.Size()-start >= 64<<20 {
			if err := w.Flush(); err != nil {
				return n, err
			}
			start = w.Size()
		}
	}
	if err := s.Err(); err != nil {
		return n, err
	}
	if n == 0 {
		return 0, errEmpty
	}
	if err := meta.stamp(w, raw); err != nil {
		return n, err
	}
	return n, w.Close()
}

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
