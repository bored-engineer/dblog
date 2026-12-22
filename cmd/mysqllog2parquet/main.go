// Command mysqllog2parquet converts local MySQL logs to Parquet files.
package main

import (
	"bufio"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	_ "time/tzdata" // --timezone works without a system zone database

	"github.com/bored-engineer/mysqllog"
	kzstd "github.com/klauspost/compress/zstd"
	"github.com/parquet-go/parquet-go"
	"github.com/parquet-go/parquet-go/compress/zstd"
	"github.com/spf13/pflag"
)

func main() {
	os.Exit(realMain(os.Args[1:], os.Stdout, os.Stderr))
}

func realMain(args []string, stdout, stderr io.Writer) int {
	flags := pflag.NewFlagSet("mysqllog2parquet", pflag.ContinueOnError)
	flags.SetOutput(stderr)
	var o options
	flags.StringVarP(&o.dir, "out", "o", "", "output directory")
	flags.StringVar(&o.format, "format", "auto", "input format (auto, error, json, general, slow, audit)")
	flags.BoolVar(&o.force, "force", false, "replace existing output after successful conversion")
	flags.BoolVar(&o.skipInvalid, "skip-invalid", false, "skip and count malformed JSON and audit records instead of failing the file")
	flags.BoolVar(&o.keepRaw, "keep-raw", false, "keep raw record text in Parquet output")
	flags.BoolVar(&o.removeSource, "remove-source", false, "remove each source file after successful conversion")
	flags.IntVarP(&o.jobs, "jobs", "j", runtime.GOMAXPROCS(0), "number of parallel workers")
	zone := flags.String("timezone", "UTC", "zone for timestamps without an offset (MySQL 5.5/5.6, MariaDB, self-hosted audit): an IANA name, Local or ±HH:MM")
	flags.Usage = func() {
		fmt.Fprintln(stderr, "Usage: mysqllog2parquet [options] FILE|DIRECTORY|- ...")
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
	switch o.format {
	case "auto", "error", "json", "general", "slow", "audit":
	default:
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
	loc, err := parseZone(*zone)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	o.location = loc
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	o.ctx = ctx
	if err := run(flags.Args(), o, stdout); err != nil {
		fmt.Fprintln(stderr, err)
		if ctx.Err() != nil {
			return 130
		}
		return 1
	}
	return 0
}

type options struct {
	ctx          context.Context
	dir          string
	format       string
	force        bool
	skipInvalid  bool
	keepRaw      bool
	removeSource bool
	jobs         int
	location     *time.Location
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

const tmpPrefix = ".mysqllog2parquet.tmp-"

var rotation = regexp.MustCompile(`\.[0-9][-0-9.]*$`)
var compressionSuffixes = []string{".gz", ".bz2", ".zst"}

func detect(path string) string {
	name := strings.ToLower(filepath.Base(path))
	for _, suffix := range compressionSuffixes {
		if base, ok := strings.CutSuffix(name, suffix); ok {
			name = base
			break
		}
	}
	name = rotation.ReplaceAllString(name, "")
	switch filepath.Ext(name) {
	case ".json", ".jsonl", ".ndjson":
		return "json"
	case ".err":
		return "error"
	case ".xz", ".bz2", ".zip", ".zst", ".gz", ".parquet":
		return ""
	}
	if strings.HasSuffix(name, "-slow.log") {
		return "slow"
	}
	for _, pair := range [][2]string{
		{"error.log", "error"},
		{"mysqld.log", "error"},
		{"mariadb.log", "error"},
		{"general.log", "general"},
		{"slow.log", "slow"},
		{"mysql-slow.log", "slow"},
		{"slow-query.log", "slow"},
		{"mysql-error.log", "error"},
		{"mysql-error-running.log", "error"},
		{"mysql-general.log", "general"},
		{"mysql-slowquery.log", "slow"},
		{"server_audit.log", "audit"},
		{"audit.log", "audit"},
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

// Rotation can leave empty files, so errEmpty is normally nonfatal.
var errEmpty = errors.New("empty MySQL log")

// beforePublish lets tests change the input before the final check.
var beforePublish func(tmp, dst string)

func run(paths []string, o options, out io.Writer) error {
	if o.ctx == nil {
		o.ctx = context.Background()
	}
	if err := validateInputs(paths, o.dir); err != nil {
		return err
	}
	if len(paths) == 1 && paths[0] == "-" {
		if o.dir == "" {
			o.dir = "."
		}
		return fromStdin(o.ctx, o.format, o.dir, func(path string) error { return process(path, "stdin", "stdin", o.format, o, out) })
	}
	var mu sync.Mutex
	var errs []error
	addErr := func(err error) {
		mu.Lock()
		errs = append(errs, err)
		mu.Unlock()
	}
	type fileJob struct {
		path, relative, kind string
	}
	var ch chan fileJob
	var wg sync.WaitGroup
	if o.jobs > 1 {
		ch = make(chan fileJob, o.jobs)
		for range o.jobs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for j := range ch {
					if o.ctx.Err() != nil {
						continue
					}
					var buf bytes.Buffer
					err := process(j.path, j.path, j.relative, j.kind, o, &buf)
					mu.Lock()
					if buf.Len() > 0 {
						_, _ = out.Write(buf.Bytes())
					}
					if err != nil {
						errs = append(errs, err)
					}
					mu.Unlock()
				}
			}()
		}
	}
	dispatch := func(path, relative, kind string) {
		if ch != nil {
			select {
			case ch <- fileJob{path: path, relative: relative, kind: kind}:
			case <-o.ctx.Done():
			}
			return
		}
		if err := process(path, path, relative, kind, o, out); err != nil {
			addErr(err)
		}
	}
	matched := 0
	for _, root := range paths {
		// Follow explicit symlinks only.
		if o.ctx.Err() != nil {
			break
		}
		info, err := os.Stat(root)
		if err != nil {
			addErr(err)
			continue
		}
		if !info.IsDir() {
			if !info.Mode().IsRegular() {
				addErr(fmt.Errorf("%s: not a regular file", root))
				continue
			}
			kind := o.format
			if kind == "auto" {
				kind = detect(root)
			}
			if kind == "" {
				addErr(fmt.Errorf("%s: unrecognized filename, specify --format", root))
				continue
			}
			matched++
			dispatch(root, filepath.Base(root), kind)
			continue
		}
		err = fs.WalkDir(os.DirFS(root), ".", func(rel string, d fs.DirEntry, err error) error {
			if o.ctx.Err() != nil {
				return fs.SkipAll
			}
			path := filepath.Join(root, filepath.FromSlash(rel))
			if err != nil {
				var pe *fs.PathError
				if errors.As(err, &pe) {
					pe.Path = path
				}
				addErr(err)
				return nil
			}
			name := d.Name()
			if !d.Type().IsRegular() || strings.HasSuffix(strings.ToLower(name), ".parquet") || strings.HasPrefix(name, tmpPrefix) {
				return nil
			}
			kind := detect(path)
			if kind == "" {
				return nil
			}
			if kind == "json" && (o.format == "auto" || o.format == "audit") {
				sniffed, err := sniffJSON(path, o)
				if err != nil {
					addErr(fmt.Errorf("%s: %w", path, err))
					return nil
				}
				if sniffed == "" {
					if o.format == "auto" {
						mu.Lock()
						fmt.Fprintln(out, "skipped", path, "(not a MySQL JSON log)")
						mu.Unlock()
					}
					return nil
				}
				kind = sniffed
			}
			if o.format != "auto" && kind != o.format {
				return nil
			}
			matched++
			if len(paths) > 1 && o.dir != "" {
				rel = filepath.Join(filepath.Base(root), rel)
			}
			dispatch(path, rel, kind)
			return nil
		})
		if err != nil {
			addErr(err)
		}
	}
	if ch != nil {
		close(ch)
		wg.Wait()
	}
	if o.ctx.Err() != nil {
		return o.ctx.Err()
	}
	if matched == 0 && len(errs) == 0 {
		return errors.New("no matching MySQL log files")
	}
	return errors.Join(errs...)
}

func outputSuffix(kind string) string {
	switch kind {
	case "audit":
		return ".mysql_audit.parquet"
	case "general":
		return ".mysql_general.parquet"
	case "slow":
		return ".mysql_slow.parquet"
	default:
		return ".mysql_error.parquet"
	}
}

func process(path, display, relative, kind string, o options, out io.Writer) error {
	base, err := outputBase(path, relative, o.dir)
	if err != nil {
		return err
	}
	dst := base + outputSuffix(kind)
	var repaired int
	n, skipped, err := convert(path, display, dst, kind, filepath.ToSlash(relative), o, &repaired)
	if repaired > 0 && err == nil {
		fmt.Fprintf(out, "%s: replaced invalid UTF-8 in %d records\n", display, repaired)
	}
	switch {
	case errors.Is(err, errCurrent):
		fmt.Fprintln(out, "skipped", dst)
		return nil
	case errors.Is(err, errEmpty):
		fmt.Fprintln(out, "skipped", display, "(empty)")
		return nil
	case err != nil:
		return fmt.Errorf("%s: %w", display, err)
	case skipped > 0 && (kind == "audit" || kind == "json"):
		fmt.Fprintf(out, "%s (%d records, %d invalid skipped)\n", dst, n, skipped)
	case skipped > 0:
		fmt.Fprintf(out, "%s: skipped %d unrecognized lines\n", display, skipped)
		fmt.Fprintf(out, "%s (%d records)\n", dst, n)
	default:
		fmt.Fprintf(out, "%s (%d records)\n", dst, n)
	}
	return nil
}

func openInput(r io.Reader, path string) (io.Reader, func(), error) {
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

// sniffJSON identifies whether a JSON file is a MySQL JSON error log ("json"),
// a MySQL Enterprise / Percona JSON audit log ("audit"), or unrelated ("").
// Empty files return "json" so convert handles them as nonfatal empty logs.
func sniffJSON(path string, o options) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	r, closeInput, err := openInput(f, path)
	if err != nil {
		return "", err
	}
	defer closeInput()
	lines := bufio.NewScanner(r)
	lines.Buffer(make([]byte, 64<<10), 64<<20)
	first, empty, sawArray := true, true, false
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
			if fields["audit_record"] != nil || (fields["class"] != nil && fields["event"] != nil && fields["timestamp"] != nil) {
				return "audit", nil
			}
			if !sawArray && (fields["msg"] != nil || fields["err_code"] != nil || fields["err_symbol"] != nil) {
				return "json", nil
			}
		}
		if !o.skipInvalid {
			return "", nil
		}
	}
	if empty {
		return "json", lines.Err()
	}
	return "", lines.Err()
}

var errCurrent = errors.New("output already current")

func convert(path, display, dst, kind, relative string, o options, repaired *int) (n int, skipped int64, err error) {
	src, err := os.Open(path)
	if err != nil {
		return 0, 0, err
	}
	defer src.Close()
	before, err := src.Stat()
	if err != nil {
		return 0, 0, err
	}
	raw := &sourceReader{file: src, ctx: o.ctx, sum: sha256.New()}
	meta := provenance(kind)
	meta["source.path"] = relative
	zone := o.location
	if zone == nil {
		zone = time.UTC
	}
	meta["source.timezone"] = zone.String()
	meta["source.skip_invalid"] = strconv.FormatBool(o.skipInvalid)
	if kind != "audit" {
		meta["source.keep_raw"] = strconv.FormatBool(o.keepRaw)
	}
	existing, err := os.Lstat(dst)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return 0, 0, err
	}
	if existing != nil {
		if !existing.Mode().IsRegular() {
			return 0, 0, fmt.Errorf("destination is not a regular file: %s", dst)
		}
		// Populate the file ID eagerly on Windows before dst can be replaced.
		_ = os.SameFile(existing, existing)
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
				if o.removeSource && display != "stdin" {
					_ = src.Close()
					if err := os.Remove(path); err != nil {
						return 0, 0, err
					}
				}
				return 0, 0, errCurrent
			}
		}
	}
	input, closeInput, err := openInput(raw, display)
	if err != nil {
		return 0, 0, err
	}
	defer closeInput()
	tmp, err := os.CreateTemp(filepath.Dir(dst), tmpPrefix+"*")
	if err != nil {
		return 0, 0, err
	}
	defer os.Remove(tmp.Name())
	if kind == "audit" {
		s := mysqllog.NewAuditScanner(input)
		s.SkipInvalid = o.skipInvalid
		s.Location = o.location
		n, err = write(tmp, raw, meta, s, auditBloomFilters, func() auditRecord {
			e := s.Entry()
			repairUTF8(repaired,
				&e.ServerHost, &e.Username, &e.Host, &e.Operation, &e.Database, &e.Object, &e.ExtraFields,
				&e.Class, &e.SQLCommand, &e.IP, &e.OSUser, &e.ProxyUser)
			return makeAuditRecord(e, relative, s.Line())
		})
		skipped = s.Skipped()
	} else {
		s := mysqllog.NewScanner(input, "mysql-"+kind)
		s.SkipInvalid = o.skipInvalid
		s.Location = o.location
		switch kind {
		case "general":
			n, err = writeEntries(tmp, raw, meta, s, relative, o.keepRaw, repaired, generalBloomFilters, makeGeneralRecord)
		case "slow":
			n, err = writeEntries(tmp, raw, meta, s, relative, o.keepRaw, repaired, slowBloomFilters, makeSlowRecord)
		default:
			n, err = writeEntries(tmp, raw, meta, s, relative, o.keepRaw, repaired, errorBloomFilters, makeErrorRecord)
		}
		skipped = s.Skipped()
	}
	if err == nil {
		err = tmp.Sync()
	}
	closeErr := tmp.Close()
	if errors.Is(err, errEmpty) && skipped > 0 {
		if kind == "audit" || kind == "json" {
			return 0, skipped, fmt.Errorf("no valid records (%d invalid skipped)", skipped)
		}
		return 0, skipped, fmt.Errorf("no %s log records recognized in %d lines; check --format and compression", kind, skipped)
	}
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
	if err := o.ctx.Err(); err != nil {
		return n, skipped, err
	}
	if existing != nil && !unchanged(dst, existing) {
		return n, skipped, errors.New("output changed during conversion")
	}
	if existing != nil || o.force {
		err = os.Rename(tmp.Name(), dst)
	} else {
		err = os.Link(tmp.Name(), dst)
		if err == nil {
			_ = os.Remove(tmp.Name())
		}
	}
	if err != nil {
		return n, skipped, err
	}
	syncDir(filepath.Dir(dst))
	if o.removeSource && display != "stdin" {
		_ = src.Close()
		if err := os.Remove(path); err != nil {
			return n, skipped, err
		}
	}
	return n, skipped, nil
}

// Some filesystems do not support directory sync.
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
}

type scanner interface {
	Scan() bool
	Err() error
}

var (
	errorBloomFilters = parquet.BloomFilters(
		parquet.SplitBlockFilter(10, "thread_id"),
		parquet.SplitBlockFilter(10, "error_code"),
		parquet.SplitBlockFilter(10, "err_symbol"),
		parquet.SplitBlockFilter(10, "user_host"),
	)
	generalBloomFilters = parquet.BloomFilters(
		parquet.SplitBlockFilter(10, "thread_id"),
	)
	slowBloomFilters = parquet.BloomFilters(
		parquet.SplitBlockFilter(10, "thread_id"),
		parquet.SplitBlockFilter(10, "user_host"),
		parquet.SplitBlockFilter(10, "database"),
	)
	auditBloomFilters = parquet.BloomFilters(
		parquet.SplitBlockFilter(10, "username"),
		parquet.SplitBlockFilter(10, "host"),
		parquet.SplitBlockFilter(10, "ip"),
		parquet.SplitBlockFilter(10, "connection_id"),
		parquet.SplitBlockFilter(10, "database"),
	)
)

func writeEntries[T any](dst io.Writer, raw *sourceReader, meta metadata, s *mysqllog.Scanner, relative string, keepRaw bool, repaired *int, filters parquet.WriterOption, makeRow func(mysqllog.Entry, string, int64) T) (int, error) {
	return write(dst, raw, meta, s, filters, func() T {
		e := s.Entry()
		if !keepRaw {
			e.Raw = ""
		}
		repairUTF8(repaired,
			&e.Stream, &e.ThreadID, &e.Severity, &e.Code, &e.Component, &e.Command, &e.UserHost, &e.Message, &e.Raw,
			&e.ErrSymbol, &e.SQLState, &e.SourceFile, &e.Function, &e.Database)
		return makeRow(e, relative, s.Line())
	})
}

func write[T any](dst io.Writer, raw *sourceReader, meta metadata, s scanner, filters parquet.WriterOption, current func() T) (int, error) {
	w := parquet.NewGenericWriter[T](dst, parquet.CreatedBy(repository, version, revision), parquet.Compression(&zstd.Codec{}), parquet.MaxRowsPerRowGroup(128*1024), filters)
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

func repairUTF8(count *int, fields ...*string) {
	changed := false
	for _, field := range fields {
		v := strings.ToValidUTF8(*field, "�")
		if v != *field {
			*field = v
			changed = true
		}
	}
	if changed {
		(*count)++
	}
}
