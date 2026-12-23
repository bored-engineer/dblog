package pgconvert

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/bored-engineer/dblog/internal/buildinfo"
	"github.com/bored-engineer/dblog/internal/cloudlog"
	"github.com/bored-engineer/dblog/internal/logfile"
	"github.com/bored-engineer/dblog/internal/sourceflag"
	"github.com/bored-engineer/dblog/postgres"
	pgparquet "github.com/bored-engineer/dblog/postgres/parquet"
	"github.com/parquet-go/parquet-go"
)

// Rotation can leave empty files, so errEmpty is normally nonfatal.
var errEmpty = errors.New("empty PostgreSQL log")

const outputSuffix = ".postgres.parquet"

func convert(ctx context.Context, path, display, relative, kind string, o options, out io.Writer) error {
	remove := o.removeSource
	active := remove && !o.removeActive && activeName(path)
	const activeReason = "may still be in use (pass --remove-active to remove)"
	base, err := logfile.OutputBase(path, relative, o.dir)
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
	pg := output{path: base + outputSuffix}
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
	if v := o.source.Metadata(); v != "" {
		meta[sourceflag.MetadataKey] = v
	}
	meta["source.skip_invalid"] = strconv.FormatBool(o.skipInvalid)
	meta["source.keep_message"] = strconv.FormatBool(o.keepMessage)
	if o.location != nil {
		meta["source.timezone"] = o.location.String()
	} else {
		meta["source.timezone"] = "strict"
	}
	if o.prefix != "" && kind != "csv" && kind != "json" && kind != "cloudnativepg" {
		meta["source.prefix"] = o.prefix
	}
	protectCompleteArchive := false
	if pg.existing != nil {
		previous, err := readFooter(pg.path, o.force)
		if err != nil {
			return err
		}
		if !o.force {
			if err := raw.preflight(); err != nil {
				return err
			}
			match, lost := meta.matches(previous, raw.expected)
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
			raw.protected = previous[archiveKey] == "true"
			protectCompleteArchive = raw.protected && lost.reason() == ""
		} else if previous != nil {
			raw.protected = previous[archiveKey] == "true"
		}
		if previous != nil && (raw.protected || o.keepReplaced || remove || o.stdin) {
			raw.previousDigest = previous["source.sha256"]
			raw.prefixSize, _ = strconv.ParseInt(previous[sizeKey], 10, 64)
		}
	}
	input, closeInput, err := logfile.Open(raw, display)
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
		repaired: strconv.FormatInt(stats.repaired, 10),
	}
	meta[droppedKey], meta[repairedKey] = lost.dropped, lost.repaired
	reason := lost.reason()
	if protectCompleteArchive && raw.containsPrevious() && reason != "" {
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
		fmt.Fprintf(out, "%s: replaced malformed Unicode with U+FFFD in %d records\n", display, stats.repaired)
	}
	if err := pg.publish(ctx, path, before, raw, out); err != nil {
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
			logfile.RemoveOwned(o.tmp.Name(), o.identity)
		}
	}
}

func (o *output) add(r pgparquet.Row) error {
	if o.w == nil {
		tmp, err := os.CreateTemp(filepath.Dir(o.path), logfile.TempPrefix+"*")
		if err != nil {
			return err
		}
		o.identity, err = tmp.Stat()
		if err != nil {
			tmp.Close()
			return err
		}
		o.tmp = tmp
		opts := append([]parquet.WriterOption{parquet.CreatedBy(repository, buildinfo.Version, buildinfo.Revision)}, pgparquet.WriterOptions()...)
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

func (o *output) publish(ctx context.Context, srcPath string, before os.FileInfo, raw *sourceReader, out io.Writer) error {
	checkFiles := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if srcPath != "" && before != nil {
			if err := checkInput(srcPath, before); err != nil {
				return err
			}
		}
		if o.existing != nil && !unchanged(o.path, o.existing) {
			return fmt.Errorf("output changed during conversion: %s", o.path)
		}
		if !unchanged(o.tmp.Name(), o.written) {
			return errors.New("temporary output changed during conversion")
		}
		return nil
	}
	if err := checkFiles(); err != nil {
		return err
	}
	if o.existing != nil {
		if raw != nil && raw.previousDigest != "" && !raw.containsPrevious() {
			archive := strings.TrimSuffix(o.path, outputSuffix) + "." + raw.previousDigest[:archiveDigestLen] + outputSuffix
			if err := preserve(o.path, archive); err != nil {
				return err
			}
			// Persist the archive name before replacing its original name.
			if err := syncDir(filepath.Dir(archive)); err != nil {
				return fmt.Errorf("sync archive directory: %w", err)
			}
			// Preservation can take time on large files.
			if err := checkFiles(); err != nil {
				return err
			}
			fmt.Fprintln(out, "preserved previous output as", archive)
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
	if err := syncDir(filepath.Dir(o.path)); err != nil {
		return fmt.Errorf("sync output directory: %w", err)
	}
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

type convertStats struct {
	ambiguousJSON bool
	invalid       int64
	skipped       int64
	// mismatched counts the skipped lines that look like PostgreSQL records.
	mismatched int64
	repaired   int64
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

func newCloudScanner(r io.Reader, kind, prefix string) (*postgres.CloudScanner, error) {
	switch kind {
	case "cloudwatch":
		if prefix != "" {
			return postgres.NewCloudWatchScannerWithPrefix(r, prefix)
		}
		return postgres.NewCloudWatchScanner(r), nil
	case "cloud-logging":
		if prefix != "" {
			return postgres.NewCloudLoggingScannerWithPrefix(r, prefix)
		}
		return postgres.NewCloudLoggingScanner(r), nil
	case "azure-monitor":
		if prefix != "" {
			return postgres.NewAzureMonitorScannerWithPrefix(r, prefix)
		}
		return postgres.NewAzureMonitorScanner(r), nil
	}
	return postgres.NewCloudNativePGScanner(r), nil
}

func writeParquet(ctx context.Context, input io.Reader, kind, relative string, o options, pg *output) (stats convertStats, err error) {
	src := &scanReader{Reader: input}
	var s postgres.Scanner
	switch kind {
	case "text":
		scanner := postgres.NewTextScanner(src)
		if o.prefix != "" {
			if scanner, err = postgres.NewTextScannerWithPrefix(src, o.prefix); err != nil {
				return convertStats{}, err
			}
		}
		scanner.Location = o.location
		scanner.SkipInvalid = o.skipInvalid
		s = scanner
	case "syslog":
		scanner := postgres.NewSyslogScanner(src)
		if o.prefix != "" {
			if scanner, err = postgres.NewSyslogScannerWithPrefix(src, o.prefix); err != nil {
				return convertStats{}, err
			}
		}
		scanner.Location = o.location
		scanner.SkipInvalid = o.skipInvalid
		s = scanner
	case "cloudwatch", "cloud-logging", "azure-monitor", "cloudnativepg":
		scanner, err := newCloudScanner(src, kind, o.prefix)
		if err != nil {
			return convertStats{}, err
		}
		scanner.Location = o.location
		scanner.SkipInvalid = o.skipInvalid
		s = scanner
	case "csv":
		scanner := postgres.NewCSVScanner(src)
		scanner.Location = o.location
		scanner.SkipInvalid = o.skipInvalid
		s = scanner
	case "json":
		scanner := postgres.NewJSONScanner(src)
		scanner.Location = o.location
		scanner.SkipInvalid = o.skipInvalid
		s = scanner
	default:
		return convertStats{}, fmt.Errorf("unknown format %q", kind)
	}
	checkBytes := min(int64(1<<20), flushBytes)
	n := 0
	setSource := o.source.Applier()
	for s.Scan() {
		n++
		if n%1024 == 0 {
			if err := ctx.Err(); err != nil {
				return convertStats{}, err
			}
		}
		entry := s.Entry()
		entry.Source = (*postgres.Source)(setSource((*cloudlog.Source)(entry.Source)))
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
		if pg.count%128 == 0 || src.bytesSinceCheck >= checkBytes {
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
