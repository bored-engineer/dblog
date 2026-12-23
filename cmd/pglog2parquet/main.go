// Command pglog2parquet converts local PostgreSQL logs into Parquet files.
package main

import (
	"bufio"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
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
	_ "time/tzdata"

	"github.com/bored-engineer/pglog"
	pgparquet "github.com/bored-engineer/pglog/parquet"
	kzstd "github.com/klauspost/compress/zstd"
	"github.com/parquet-go/parquet-go"
	"github.com/pierrec/lz4/v4"
	"github.com/spf13/pflag"
	"github.com/ulikunitz/xz"
)

type options struct {
	stdin, removeActive                                   bool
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

// compressionSuffixes are stripped before detecting the format; the
// compression itself is detected from the file's first bytes.
var compressionSuffixes = []string{".gz", ".zst", ".bz2", ".xz", ".lz4"}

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

func run(ctx context.Context, paths []string, o options, out io.Writer) error {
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
		o.stdin, o.removeSource = true, false
		return fromStdin(ctx, o.format, o.dir, func(path string) error { return convert(ctx, path, "stdin", "stdin", o.format, o, out) })
	}
	format := o.format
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
					if ctx.Err() != nil {
						continue
					}
					var buf bytes.Buffer
					err := convert(ctx, j.path, j.path, j.relative, j.kind, o, &buf)
					mu.Lock()
					if buf.Len() > 0 {
						_, _ = out.Write(buf.Bytes())
					}
					if err != nil {
						errs = append(errs, fmt.Errorf("%s: %w", j.path, err))
					}
					mu.Unlock()
				}
			}()
		}
	}
	matched, ignored, firstIgnored := 0, 0, ""
	seen := make(map[string]bool)
	visit := func(path, relative string, explicit bool) {
		base := filepath.Base(path)
		if strings.HasSuffix(strings.ToLower(base), ".parquet") || strings.HasPrefix(base, ".pglog2parquet.tmp-") {
			return
		}
		kind := detect(path)
		if kind == "" && !explicit {
			if !strings.HasPrefix(filepath.Base(path), ".") {
				if ignored == 0 {
					firstIgnored = path
				}
				ignored++
				if o.dryRun {
					fmt.Fprintln(out, "ignored", path, "(unrecognized filename)")
				}
			}
			return
		}
		if format != "auto" {
			if !explicit && kind != nameKind(format) {
				return
			}
			kind = format
		}
		if kind == "" {
			addErr(fmt.Errorf("%s: unknown extension, specify --format", path))
			return
		}
		matched++
		// Overlapping arguments can name the same file more than once.
		key := sourceKey(path)
		if o.dir != "" && !o.removeSource {
			key += "\x00" + relative
		}
		if seen[key] {
			return
		}
		seen[key] = true
		if o.dryRun {
			fmt.Fprintf(out, "%s -> %s.postgres.parquet\n", path, outputPath(path, relative, o.dir))
			return
		}
		if ch != nil {
			select {
			case ch <- fileJob{path: path, relative: relative, kind: kind}:
			case <-ctx.Done():
			}
			return
		}
		if err := convert(ctx, path, path, relative, kind, o, out); err != nil {
			addErr(fmt.Errorf("%s: %w", path, err))
		}
	}
	for _, root := range paths {
		if ctx.Err() != nil {
			break
		}
		walkRoot, err := resolveRoot(root)
		if err != nil {
			// --remove-source may already have converted and removed an overlapping input.
			if !o.removeSource || !seen[sourceKey(root)] || !errors.Is(err, fs.ErrNotExist) {
				addErr(err)
			}
			continue
		}
		if walkRoot == "" {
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
				addErr(fmt.Errorf("%s: %w", display, unwrapPathError(err)))
				return nil
			}
			if d.Type()&fs.ModeSymlink != 0 && detect(display) != "" {
				mu.Lock()
				fmt.Fprintln(out, "skipped", display, "(symbolic link; name it as an argument to convert it)")
				mu.Unlock()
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
			addErr(walkErr)
		}
	}
	if ch != nil {
		close(ch)
		wg.Wait()
	}
	if ignored > 0 && !o.dryRun {
		fmt.Fprintf(out, "ignored %d files with unrecognized names, such as %s\n", ignored, firstIgnored)
	}
	if ctx.Err() != nil {
		errs = append(errs, fmt.Errorf("interrupted: %w", ctx.Err()))
	}
	if matched == 0 && len(errs) == 0 {
		return errors.New("no matching log files")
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
	magic, err := br.Peek(6)
	if err != nil && err != io.EOF {
		return nil, nil, err
	}
	nop := func() {}
	switch {
	case len(magic) == 0 && err == io.EOF:
		// Rotation can leave an empty file under a compressed name.
		return br, nop, nil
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
		tail := &xzTail{r: br}
		xr, err := xz.NewReader(tail)
		if err != nil {
			return nil, nil, err
		}
		return &xzReader{r: xr, tail: tail}, nop, nil
	case bytes.HasPrefix(magic, lz4Magic):
		return lz4.NewReader(br), nop, nil
	}
	lower := strings.ToLower(path)
	for _, suffix := range compressionSuffixes {
		if strings.HasSuffix(lower, suffix) {
			return nil, nil, fmt.Errorf("file name ends in %s but the contents are not %s-compressed", suffix, strings.TrimPrefix(suffix, "."))
		}
	}
	return br, nop, nil
}

// xzReader rejects truncated files. The decoder takes input that ends between
// two blocks for a complete stream.
type xzReader struct {
	r    io.Reader
	tail *xzTail
}

func (x *xzReader) Read(p []byte) (int, error) {
	n, err := x.r.Read(p)
	if err == io.EOF && !x.tail.isFooter() {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}

const xzFooterLen = 12

// xzTail keeps the last bytes read before any NUL stream padding.
type xzTail struct {
	r    io.Reader
	last []byte
	nuls int
}

func (t *xzTail) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	data := bytes.TrimRight(p[:n], "\x00")
	if len(data) == 0 {
		t.nuls += n
		return n, err
	}
	if len(data) < xzFooterLen {
		t.last = append(t.last, make([]byte, min(t.nuls, xzFooterLen))...)
	} else {
		t.last = t.last[:0]
	}
	t.last = append(t.last, data[max(0, len(data)-xzFooterLen):]...)
	if extra := len(t.last) - xzFooterLen; extra > 0 {
		t.last = t.last[:copy(t.last, t.last[extra:])]
	}
	t.nuls = n - len(data)
	return n, err
}

// isFooter checks the footer's magic bytes and the CRC32 of its other fields.
func (t *xzTail) isFooter() bool {
	f := t.last
	return len(f) == xzFooterLen && string(f[10:]) == "YZ" && crc32.ChecksumIEEE(f[4:10]) == binary.LittleEndian.Uint32(f)
}

var lz4Magic = []byte{0x04, 0x22, 0x4d, 0x18}

// Rotation can leave empty files, so errEmpty is normally nonfatal.
var errEmpty = errors.New("empty PostgreSQL log")

func convert(ctx context.Context, path, display, relative, kind string, o options, out io.Writer) error {
	remove := o.removeSource
	active := remove && !o.removeActive && activeName(path)
	const activeReason = "may still be in use (pass --remove-active to remove)"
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
	pg := output{path: base + ".postgres.parquet"}
	defer pg.cleanup()
	if err := pg.prepare(); err != nil {
		return err
	}
	meta := provenance(kind)
	// The spool is unlinked on return, so stdin also needs archive protection.
	if o.stdin {
		meta[archiveKey] = "true"
	}
	meta["source.path"] = filepath.ToSlash(relative)
	meta["source.skip_invalid"] = strconv.FormatBool(o.skipInvalid)
	meta["source.keep_message"] = strconv.FormatBool(o.keepMessage)
	if o.location != nil {
		meta["source.timezone"] = o.location.String()
	} else {
		meta["source.timezone"] = "strict"
	}
	if o.prefix != "" && kind != "csv" && kind != "json" {
		meta["source.prefix"] = o.prefix
	}
	protectCompleteArchive := false
	if !o.force && pg.existing != nil {
		if err := raw.preflight(); err != nil {
			return err
		}
		match, lost, err := meta.matches(pg.path, raw.expected)
		if err != nil {
			return err
		}
		protectCompleteArchive = meta[archiveKey] == "true" && lost.reason() == ""
		// A matching footer tells us nothing about the data pages. Rebuild
		// before deletion so even a damaged data page cannot cost the source.
		if match && (!remove || active || lost.reason() != "") {
			if !unchanged(pg.path, pg.existing) {
				return fmt.Errorf("output changed during conversion: %s", pg.path)
			}
			if err := checkInput(path, before); err != nil {
				return err
			}
			fmt.Fprintln(out, "skipped", display)
			if lost.dropped != "0" {
				fmt.Fprintf(out, "%s: existing output lacks %s lines or records\n", display, lost.dropped)
			}
			if remove {
				_ = src.Close()
				reason := lost.reason()
				if reason == "" && active {
					reason = activeReason
				}
				return pg.removeSource(ctx, path, display, before, reason, out)
			}
			return nil
		}
	}
	input, closeInput, err := decompress(display, raw)
	if err != nil {
		return err
	}
	defer closeInput()
	stats, err := writeParquet(ctx, input, kind, meta["source.path"], o, &pg)
	if errors.Is(err, errEmpty) {
		if pg.existing != nil {
			return errors.New("input has no records; previous output retained")
		}
		fmt.Fprintln(out, "skipped", display, "(empty)")
		return nil
	}
	if err != nil {
		return err
	}
	if raw.size != before.Size() {
		return errors.New("input changed or was not fully read during conversion")
	}
	lost := loss{
		dropped:  strconv.FormatInt(stats.skipped+stats.invalid, 10),
		repaired: strconv.Itoa(stats.repaired),
	}
	meta[droppedKey], meta[repairedKey] = lost.dropped, lost.repaired
	reason := lost.reason()
	if protectCompleteArchive && reason != "" {
		return fmt.Errorf("%s: refusing to replace a complete archive because %s; choose another --out or use --force to replace", pg.path, reason)
	}
	if reason == "" && active {
		reason = activeReason
	}
	if reason == "" && stats.ambiguousJSON {
		reason = "ambiguous JSON records (specify --format json to remove)"
	}
	if remove && reason == "" {
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if info.Mode().IsRegular() {
			meta[archiveKey] = "true"
		}
	}
	if err := pg.finish(meta, raw); err != nil {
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
	if stats.mismatched > 0 {
		fmt.Fprintf(out, "%s: %d of them look like PostgreSQL records with another log_line_prefix; see --prefix\n", display, stats.mismatched)
	}
	if stats.invalid > 0 {
		fmt.Fprintf(out, "%s: %d invalid skipped\n", display, stats.invalid)
	}
	if stats.repaired > 0 {
		fmt.Fprintf(out, "%s: replaced invalid UTF-8 with U+FFFD in %d records\n", display, stats.repaired)
	}
	if err := pg.publish(out); err != nil {
		return err
	}
	if testHookPublished != nil {
		testHookPublished(path)
	}
	if remove {
		_ = src.Close()
		return pg.removeSource(ctx, path, display, before, reason, out)
	}
	return nil
}

// removeSource deletes a converted file unless that would lose data: when
// some of it is not in the output, which lost explains, or it is only a link
// to the log.
func (o *output) removeSource(ctx context.Context, path, display string, before os.FileInfo, lost string, out io.Writer) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		fmt.Fprintf(out, "%s: source kept, it is a symbolic link\n", display)
		return nil
	}
	if lost != "" {
		fmt.Fprintf(out, "%s: source kept, %s\n", display, lost)
		return nil
	}
	if !unchanged(o.path, o.existing) {
		return fmt.Errorf("source kept: output changed during conversion: %s", o.path)
	}
	if err := checkInput(path, before); err != nil {
		return fmt.Errorf("source kept: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return os.Remove(path)
}

var flushBytes int64 = 64 << 20

var testHookConverted, testHookPublished func(path string)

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

type output struct {
	path     string
	existing fs.FileInfo
	identity fs.FileInfo
	written  fs.FileInfo
	tmp      *os.File
	w        *parquet.GenericWriter[pgparquet.Row]
	count    int
	start    int64
	buf      [1]pgparquet.Row
}

func (o *output) prepare() error {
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
	// Populate the file ID eagerly on Windows before o.path can be replaced.
	_ = os.SameFile(info, info)
	o.existing = info

	return nil
}

func (o *output) cleanup() {
	if o.tmp != nil {
		o.tmp.Close()
		if o.written == nil || unchanged(o.tmp.Name(), o.written) {
			removeOwned(o.tmp.Name(), o.identity)
		}
	}
}

func (o *output) add(r pgparquet.Row) error {
	if o.w == nil {
		tmp, err := os.CreateTemp(filepath.Dir(o.path), ".pglog2parquet.tmp-*")
		if err != nil {
			return err
		}
		o.identity, err = tmp.Stat()
		if err != nil {
			tmp.Close()
			return err
		}
		o.tmp = tmp
		opts := append([]parquet.WriterOption{parquet.CreatedBy(repository, version, revision)}, pgparquet.WriterOptions()...)
		o.w = parquet.NewGenericWriter[pgparquet.Row](tmp, opts...)
	}
	o.buf[0] = r
	_, err := o.w.Write(o.buf[:])
	o.buf[0] = pgparquet.Row{}
	if err != nil {
		return err
	}
	o.count++
	return nil
}

// Size walks every column. Check periodically for small rows and after
// large reads so we don't buffer 128 large SQL statements before checking.
func (o *output) flushIfNeeded() error {
	if o.w.Size()-o.start >= flushBytes {
		if err := o.w.Flush(); err != nil {
			return err
		}
		o.start = o.w.Size()
	}
	return nil
}

func (o *output) finish(meta metadata, raw *sourceReader) error {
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
	// Get the identity from the open handle, not a later lookup by name.
	info, err := o.tmp.Stat()
	if err != nil {
		return err
	}
	if err := o.tmp.Close(); err != nil {
		return err
	}
	// Windows can defer the final modification time until close.
	finished, err := os.Lstat(o.tmp.Name())
	if err != nil {
		return err
	}
	if !os.SameFile(info, finished) || info.Size() != finished.Size() {
		o.tmp = nil
		return errors.New("temporary output changed during conversion")
	}
	o.written = finished
	return nil
}

func (o *output) publish(out io.Writer) error {
	if !unchanged(o.tmp.Name(), o.written) {
		return errors.New("temporary output changed during conversion")
	}
	if o.existing != nil {
		if !unchanged(o.path, o.existing) {
			return fmt.Errorf("output changed during conversion: %s", o.path)
		}
		if err := os.Rename(o.tmp.Name(), o.path); err != nil {
			return err
		}
		o.tmp = nil
	} else {
		if err := publishNew(o.tmp.Name(), o.path); err != nil {
			return err
		}
		o.tmp = nil
	}
	o.existing = o.written
	syncDir(filepath.Dir(o.path))
	fmt.Fprintf(out, "%s (%d records)\n", o.path, o.count)
	return nil
}

// link is replaced in tests.
var link = os.Link

// publishNew moves tmp to path without replacing an existing file.
func publishNew(tmp, path string) error {
	err := link(tmp, path)
	if err == nil {
		_ = os.Remove(tmp)
		return nil
	}
	if !errors.Is(err, fs.ErrExist) {
		// Without hard links, as on exFAT, claim the name and rename over it.
		var claim *os.File
		if claim, err = os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600); err == nil {
			claim.Close()
			if err = os.Rename(tmp, path); err != nil {
				_ = os.Remove(path)
			}
			return err
		}
	}
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("output was created during conversion: %s", path)
	}
	return err
}

// Some filesystems do not support directory sync.
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
}

type convertStats struct {
	ambiguousJSON bool
	invalid       int64
	skipped       int64
	// mismatched counts the skipped lines that look like PostgreSQL records.
	mismatched int64
	repaired   int
}

type scanReader struct {
	io.Reader
	bytesSinceCheck int64
}

func (r *scanReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	r.bytesSinceCheck += int64(n)
	return n, err
}

func writeParquet(ctx context.Context, input io.Reader, kind, relative string, o options, pg *output) (stats convertStats, err error) {
	src := &scanReader{Reader: input}
	var s pglog.Scanner
	switch kind {
	case "text":
		scanner := pglog.NewTextScanner(src)
		if o.prefix != "" {
			if scanner, err = pglog.NewTextScannerWithPrefix(src, o.prefix); err != nil {
				return convertStats{}, err
			}
		}
		scanner.Location = o.location
		scanner.SkipInvalid = o.skipInvalid
		s = scanner
	case "syslog":
		scanner := pglog.NewSyslogScanner(src)
		if o.prefix != "" {
			if scanner, err = pglog.NewSyslogScannerWithPrefix(src, o.prefix); err != nil {
				return convertStats{}, err
			}
		}
		scanner.Location = o.location
		scanner.SkipInvalid = o.skipInvalid
		s = scanner
	case "cloud":
		scanner := pglog.NewCloudScanner(src)
		if o.prefix != "" {
			if scanner, err = pglog.NewCloudScannerWithPrefix(src, o.prefix); err != nil {
				return convertStats{}, err
			}
		}
		scanner.Location = o.location
		scanner.SkipInvalid = o.skipInvalid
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
		// A generic application log can have a timestamp and message too.
		if o.removeSource && o.format == "auto" && kind == "json" && (entry.Pid <= 0 || entry.ErrorSeverity == "") {
			stats.ambiguousJSON = true
		}
		r, repaired, err := pgparquet.NewRow(entry, relative, s.Line(), pgparquet.Options{KeepMessage: o.keepMessage})
		if repaired {
			stats.repaired++
		}
		if err != nil {
			if o.skipInvalid {
				stats.invalid++
				continue
			}
			return convertStats{}, fmt.Errorf("record %d: %w", n, err)
		}
		if err := pg.add(r); err != nil {
			return convertStats{}, err
		}
		if pg.count%128 == 0 || src.bytesSinceCheck >= 1<<20 {
			src.bytesSinceCheck = 0
			if err := pg.flushIfNeeded(); err != nil {
				return convertStats{}, err
			}
		}
	}
	if err := s.Err(); err != nil {
		return convertStats{}, fmt.Errorf("record %d: %w", n+1, err)
	}
	if ts, ok := s.(interface{ Mismatched() int64 }); ok {
		stats.skipped, stats.mismatched = s.Skipped(), ts.Mismatched()
	} else {
		stats.invalid += s.Skipped()
	}
	if pg.count == 0 {
		if stats.invalid > 0 {
			return stats, fmt.Errorf("no valid records (%d invalid skipped)", stats.invalid)
		}
		if stats.skipped > 0 {
			return convertStats{}, fmt.Errorf("no PostgreSQL records recognized in %d lines; check that log_line_prefix is supported%s", stats.skipped, zoneHint(o))
		}
		return convertStats{}, errEmpty
	}
	// A prefix with %q can match background processes and miss every session.
	if stats.mismatched > int64(pg.count) && !o.skipInvalid {
		return convertStats{}, fmt.Errorf("%d lines look like PostgreSQL records but do not match the log_line_prefix, and only %d do; set --prefix, or pass --skip-invalid to convert those", stats.mismatched, pg.count)
	}
	return stats, ctx.Err()
}

// With --skip-invalid, unresolved time zones look like unrecognized lines.
func zoneHint(o options) string {
	if o.skipInvalid && o.location == nil {
		return " and whether --timezone is needed"
	}
	return ""
}
