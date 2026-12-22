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
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	_ "time/tzdata" // --timezone works without a system zone database

	"github.com/bored-engineer/mysqllog"
	"github.com/bored-engineer/mysqllog/internal/nulskip"
	mysqlparquet "github.com/bored-engineer/mysqllog/parquet"
	kzstd "github.com/klauspost/compress/zstd"
	"github.com/parquet-go/parquet-go"
	"github.com/pierrec/lz4/v4"
	"github.com/spf13/pflag"
	"github.com/ulikunitz/xz"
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
	flags.BoolVar(&o.removeSource, "remove-source", false, "remove each source file after conversion, unless lines or records were skipped")
	flags.BoolVar(&o.removeActive, "remove-active", false, "with --remove-source, also remove files without a rotation or compression suffix, which a server may still be writing")
	flags.BoolVar(&o.keepReplaced, "keep-replaced", false, "preserve outputs whose source was rotated away or rewritten (always on with --remove-source and stdin)")
	flags.BoolVar(&o.dryRun, "dry-run", false, "list planned outputs and ignored files without converting")
	showVersion := flags.Bool("version", false, "print the version and exit")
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
	if *showVersion {
		fmt.Fprintf(stdout, "mysqllog2parquet %s (%s)\n", version, revision)
		return 0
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
	removeActive bool
	keepReplaced bool
	dryRun       bool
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

// Rotated names end in a number, a date (logrotate's dateext) or "old".
var rotation = regexp.MustCompile(`(?:[.-][0-9][-0-9.]*|[.-]old)$`)

// Audit plugins insert the rotation time after the base name.
var auditRotation = regexp.MustCompile(`^(audit[^.]*)\.[0-9]{8}t[0-9]{6}(?:-[0-9]+)?\.`)

var compressionSuffixes = []string{".gz", ".bz2", ".zst", ".xz", ".lz4"}

func detect(path string) string {
	name := strings.ToLower(filepath.Base(path))
	for _, suffix := range compressionSuffixes {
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
		if o.dryRun {
			return errors.New("--dry-run does not support stdin")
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
	if o.jobs > 1 && !o.dryRun {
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
	seen := make(map[string]bool)
	dispatch := func(path, relative, kind string) {
		// Overlapping arguments name the same file more than once.
		key := sourceKey(path)
		if seen[key] {
			return
		}
		seen[key] = true
		if o.dryRun {
			fmt.Fprintf(out, "%s -> %s\n", path, outputPath(path, relative, o.dir)+outputSuffix(kind))
			return
		}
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
	matched, ignored := 0, 0
	for _, root := range paths {
		// Follow explicit symlinks only.
		if o.ctx.Err() != nil {
			break
		}
		info, err := os.Stat(root)
		if err != nil {
			// --remove-source may already have converted and removed it.
			if !o.removeSource || !seen[sourceKey(root)] || !errors.Is(err, fs.ErrNotExist) {
				addErr(err)
			}
			continue
		}
		if !info.IsDir() {
			if !info.Mode().IsRegular() {
				addErr(fmt.Errorf("%s: not a regular file", root))
				continue
			}
			if seen[sourceKey(root)] {
				continue
			}
			kind := o.format
			if kind == "auto" {
				kind = detect(root)
				if kind == "json" {
					sniffed, err := sniffJSON(root, o)
					if err != nil {
						addErr(fmt.Errorf("%s: %w", root, err))
						continue
					}
					// Convert unrecognized contents anyway to report the bad line.
					if sniffed != "" {
						kind = sniffed
					}
				}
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
			// Links are not followed, so say which logs that leaves out.
			if d.Type()&fs.ModeSymlink != 0 && detect(path) != "" {
				mu.Lock()
				fmt.Fprintln(out, "skipped", path, "(symbolic link; name it as an argument to convert it)")
				mu.Unlock()
				return nil
			}
			if !d.Type().IsRegular() || strings.HasSuffix(strings.ToLower(name), ".parquet") || strings.HasPrefix(name, tmpPrefix) || seen[sourceKey(path)] {
				return nil
			}
			kind := detect(path)
			if kind == "" {
				if !strings.HasPrefix(name, ".") {
					ignored++
					if o.dryRun {
						fmt.Fprintln(out, "ignored", path, "(unrecognized filename)")
					}
				}
				return nil
			}
			if kind == "json" && (o.format == "auto" || o.format == "audit" || o.format == "json") {
				sniffed, err := sniffJSON(path, o)
				if err != nil {
					addErr(fmt.Errorf("%s: %w", path, err))
					return nil
				}
				if sniffed == "" {
					mu.Lock()
					fmt.Fprintln(out, "skipped", path, "(not a MySQL JSON log)")
					mu.Unlock()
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
		// Keep the failures already found in other files.
		errs = slices.DeleteFunc(errs, func(err error) bool { return errors.Is(err, context.Canceled) })
		return errors.Join(append(errs, o.ctx.Err())...)
	}
	if ignored > 0 && !o.dryRun {
		fmt.Fprintf(out, "ignored %d files with unrecognized names (list them with --dry-run)\n", ignored)
	}
	if matched == 0 && len(errs) == 0 {
		return errors.New("no matching MySQL log files")
	}
	return errors.Join(errs...)
}

// sourceKey resolves symlinked directories but keeps the file's own name,
// which determines the output name.
func sourceKey(path string) string {
	dir, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err == nil {
		dir, err = filepath.Abs(dir)
	}
	if err != nil {
		return path
	}
	return filepath.Join(dir, filepath.Base(path))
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
	var keptSymlink bool
	var archived string
	// Removing a log that the server holds open would discard its later writes.
	keptActive := o.removeSource && !o.removeActive && display != "stdin" && activeName(path)
	if keptActive {
		o.removeSource, o.keepReplaced = false, true
	}
	n, skipped, err := convert(path, display, dst, kind, filepath.ToSlash(relative), o, &repaired, &keptSymlink, &archived)
	if archived != "" {
		fmt.Fprintln(out, "preserved previous output as", archived)
	}
	if keptActive && skipped == 0 && (err == nil || errors.Is(err, errCurrent)) {
		defer fmt.Fprintf(out, "kept %s (may still be in use; pass --remove-active to remove it)\n", display)
	}
	if keptSymlink {
		defer fmt.Fprintf(out, "kept %s (symbolic link)\n", display)
	} else if (o.removeSource || keptActive) && display != "stdin" && skipped > 0 && (err == nil || errors.Is(err, errCurrent)) {
		defer fmt.Fprintf(out, "kept %s (%d skipped lines or records are not in the output)\n", display, skipped)
	}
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
	magic, _ := br.Peek(6)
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
	case bytes.HasPrefix(magic, []byte{0xfd, '7', 'z', 'X', 'Z', 0}):
		xr, err := xz.NewReader(br)
		if err != nil {
			return nil, nil, err
		}
		return xr, nop, nil
	case bytes.HasPrefix(magic, lz4Magic):
		return &lz4Reader{src: br}, nop, nil
	}
	lower := strings.ToLower(path)
	for _, suffix := range compressionSuffixes {
		if strings.HasSuffix(lower, suffix) {
			return nil, nil, fmt.Errorf("file name ends in %s but the contents are not %s-compressed", suffix, strings.TrimPrefix(suffix, "."))
		}
	}
	return br, nop, nil
}

var lz4Magic = []byte{0x04, 0x22, 0x4d, 0x18}

// lz4Reader reads concatenated frames. lz4.Reader stops after the first and
// must not be read again once it reports io.EOF.
type lz4Reader struct {
	src   *bufio.Reader
	frame *lz4.Reader
}

func (r *lz4Reader) Read(p []byte) (int, error) {
	for {
		if r.frame == nil {
			if _, err := r.src.Peek(1); err != nil {
				return 0, err
			}
			r.frame = lz4.NewReader(r.src)
		}
		n, err := r.frame.Read(p)
		if err == io.EOF {
			r.frame, err = nil, nil
		}
		if n > 0 || err != nil || len(p) == 0 {
			return n, err
		}
	}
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
	r, closeInput, err := openInput(f, path)
	if err != nil {
		return "", err
	}
	defer closeInput()
	cr := &contextReader{ctx: o.ctx, r: r}
	s := mysqllog.NewAuditScanner(io.LimitReader(cr, int64(sniffLimit)))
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
	r, closeInput, err := openInput(f, path)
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

var (
	errCurrent = errors.New("output already current")
	errSymlink = errors.New("symbolic link")
)

// activeName reports whether path lacks every mark of a rotated file.
func activeName(path string) bool {
	name := strings.ToLower(filepath.Base(path))
	for _, suffix := range compressionSuffixes {
		if strings.HasSuffix(name, suffix) {
			return false
		}
	}
	return !rotation.MatchString(name) && !auditRotation.MatchString(name)
}

func convert(path, display, dst, kind, relative string, o options, repaired *int, keptSymlink *bool, archived *string) (n int, skipped int64, err error) {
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
	meta["source.keep_raw"] = strconv.FormatBool(o.keepRaw)
	// An output must record that its source may be gone before that happens,
	// so one built without the flag is rebuilt.
	if o.removeSource && display != "stdin" {
		meta[removeSourceKey] = "true"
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
			current, skipped, err := meta.matches(dst, raw.expected)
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
				if o.removeSource && display != "stdin" && skipped == 0 {
					if err := removeSource(src, before); errors.Is(err, errSymlink) {
						*keptSymlink = true
					} else if err != nil {
						return 0, 0, err
					}
				}
				return 0, skipped, errCurrent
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
		s.Reference = before.ModTime()
		s.KeepRaw = o.keepRaw
		s.SkipInvalid = o.skipInvalid
		s.Location = o.location
		n, err = write(tmp, raw, meta, s, mysqlparquet.AuditWriterOptions(), func() mysqlparquet.AuditRow {
			r, rep := mysqlparquet.NewAuditRow(s.Entry(), relative, s.Line())
			if rep {
				(*repaired)++
			}
			return r
		})
		skipped = s.Skipped()
	} else {
		s := mysqllog.NewScanner(input, "mysql-"+kind)
		s.SkipInvalid = o.skipInvalid
		s.Location = o.location
		opts := mysqlparquet.Options{KeepRaw: o.keepRaw}
		switch kind {
		case "general":
			n, err = writeEntries(tmp, raw, meta, s, relative, opts, repaired, mysqlparquet.GeneralWriterOptions(), mysqlparquet.NewGeneralRow)
		case "slow":
			n, err = writeEntries(tmp, raw, meta, s, relative, opts, repaired, mysqlparquet.SlowWriterOptions(), mysqlparquet.NewSlowRow)
		default:
			n, err = writeEntries(tmp, raw, meta, s, relative, opts, repaired, mysqlparquet.ErrorWriterOptions(), mysqlparquet.NewErrorRow)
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
	if existing != nil {
		keep := o.keepReplaced || o.removeSource || display == "stdin"
		archive, err := replacedOutput(dst, outputSuffix(kind), path, keep)
		if err != nil {
			return n, skipped, err
		}
		if archive != "" {
			if err := preserve(dst, archive); err != nil {
				return n, skipped, err
			}
			*archived = archive
		}
	}
	if existing != nil || o.force {
		err = os.Rename(tmp.Name(), dst)
	} else {
		err = publish(tmp.Name(), dst)
	}
	if err != nil {
		return n, skipped, err
	}
	syncDir(filepath.Dir(dst))
	if o.removeSource && display != "stdin" && skipped == 0 {
		if err := removeSource(src, before); errors.Is(err, errSymlink) {
			*keptSymlink = true
		} else if err != nil {
			return n, skipped, err
		}
	}
	return n, skipped, nil
}

// Lines appended since the conversion are not in the output, so check again.
func removeSource(src *os.File, before os.FileInfo) error {
	_ = src.Close()
	info, err := os.Lstat(src.Name())
	if err != nil {
		return err
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		return errSymlink
	}
	if err := checkInput(src.Name(), before); err != nil {
		return fmt.Errorf("source kept: %w", err)
	}
	return os.Remove(src.Name())
}

// link lets tests simulate filesystems without hard links.
var link = os.Link

// publish moves tmp to dst without replacing a file another writer created.
func publish(tmp, dst string) error {
	err := link(tmp, dst)
	if err == nil {
		_ = os.Remove(tmp)
		return nil
	}
	if errors.Is(err, fs.ErrExist) {
		return err
	}
	// Without hard links, reserve the name before renaming over it.
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	f.Close()
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(dst)
		return err
	}
	return nil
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
	Skipped() int64
}

func writeEntries[T any](dst io.Writer, raw *sourceReader, meta metadata, s *mysqllog.Scanner, relative string, opts mysqlparquet.Options, repaired *int, writerOpts []parquet.WriterOption, makeRow func(mysqllog.Entry, string, int64, mysqlparquet.Options) (T, bool)) (int, error) {
	return write(dst, raw, meta, s, writerOpts, func() T {
		r, rep := makeRow(s.Entry(), relative, s.Line(), opts)
		if rep {
			(*repaired)++
		}
		return r
	})
}

func write[T any](dst io.Writer, raw *sourceReader, meta metadata, s scanner, writerOpts []parquet.WriterOption, current func() T) (int, error) {
	opts := append([]parquet.WriterOption{parquet.CreatedBy(repository, version, revision)}, writerOpts...)
	w := parquet.NewGenericWriter[T](dst, opts...)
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
	w.SetKeyValueMetadata(skippedKey, strconv.FormatInt(s.Skipped(), 10))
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
