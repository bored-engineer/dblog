package myconvert

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/bored-engineer/dblog/internal/buildinfo"
	"github.com/bored-engineer/dblog/internal/cloudlog"
	"github.com/bored-engineer/dblog/internal/logfile"
	"github.com/bored-engineer/dblog/internal/sourceflag"
	"github.com/bored-engineer/dblog/mariadb"
	mysqlparquet "github.com/bored-engineer/dblog/mariadb/parquet"
	"github.com/parquet-go/parquet-go"
)

// Rotation can leave empty files, so errEmpty is normally nonfatal.
var errEmpty = errors.New("empty MySQL log")

// beforePublish lets tests change the input before the final check.
var beforePublish func(tmp, dst string)

var (
	errCurrent   = errors.New("output already current")
	errOtherLogs = errors.New("only records of other logs")
	errSymlink   = errors.New("symbolic link")
)

type conversionResult struct {
	repaired      int64
	unrelated     int64
	archived      string
	keptSymlink   bool
	ambiguousJSON bool
	otherLogs     int64
}

func convert(path, display, dst, kind, relative string, o options, result *conversionResult) (n int, skipped int64, err error) {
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
	if o.cloud != "" {
		meta[cloudKey] = o.cloud
	}
	if v := o.source.Metadata(); v != "" {
		meta[sourceflag.MetadataKey] = v
	}
	zone := o.location
	if zone == nil {
		zone = time.UTC
	}
	meta["source.timezone"] = zone.String()
	meta["source.skip_invalid"] = strconv.FormatBool(o.skipInvalid)
	meta["source.keep_raw"] = strconv.FormatBool(o.keepRaw)
	// An output must record that its source may be gone before that happens,
	// so one built without the flag is rebuilt.
	if o.removeSource || o.stdin {
		meta[removeSourceKey] = "true"
		if kind == "json" && o.format == "auto" {
			meta["source.auto_json"] = "true"
		}
	}
	var protectComplete bool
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
		previous, err := readFooter(dst, o.force)
		if err != nil {
			return 0, 0, err
		}
		if !o.force {
			if err := raw.preflight(); err != nil {
				return 0, 0, err
			}
			current, skipped, repaired := meta.matches(previous, raw.expected, before.ModTime())
			// A matching footer cannot prove that the data pages are intact.
			// Rebuild before deleting a source, even on a digest match, unless
			// skipped or repaired records already keep the source on disk.
			if current && (!o.removeSource || skipped > 0 || repaired > 0) {
				if err := checkInput(path, before); err != nil {
					return 0, 0, err
				}
				if !unchanged(dst, existing) {
					return 0, 0, errors.New("output changed during conversion")
				}
				result.repaired = repaired
				return 0, skipped, errCurrent
			}
		}
		raw.protected = previous[removeSourceKey] == "true"
		// Older writers only recorded skipped records. Err on the side
		// of keeping their output when the repair count is unknown.
		protectComplete = !o.force && raw.protected && previous[skippedKey] == "0" &&
			(previous[repairedKey] == "" || previous[repairedKey] == "0")
		if raw.protected || o.keepReplaced || o.removeSource {
			raw.previousDigest = previous["source.sha256"]
			raw.prefixSize, _ = strconv.ParseInt(previous[sizeKey], 10, 64)
		}
	}
	input, closeInput, err := logfile.Open(raw, display)
	if err != nil {
		return 0, 0, err
	}
	defer closeInput()
	tmp, err := os.CreateTemp(filepath.Dir(dst), logfile.TempPrefix+"*")
	if err != nil {
		return 0, 0, err
	}
	identity, err := tmp.Stat()
	if err != nil {
		tmp.Close()
		return 0, 0, err
	}
	defer logfile.RemoveOwned(tmp.Name(), identity)
	scanSrc := &scanReader{Reader: input}
	setSource := sourceSetter(o.source)
	if o.cloud != "" && kind == "audit" {
		s := newCloudAuditScanner(scanSrc, o.cloud)
		s.KeepRaw = o.keepRaw
		s.SkipInvalid = o.skipInvalid
		s.Location = o.location
		n, err = write(tmp, raw, scanSrc, meta, s, result, mysqlparquet.AuditWriterOptions(), func() mysqlparquet.AuditRow {
			e := s.Entry()
			e.Source = setSource(e.Source)
			r, rep := mysqlparquet.NewAuditRow(e, relative, s.Line())
			if rep {
				result.repaired++
			}
			return r
		})
		skipped, result.otherLogs = s.Skipped(), s.OtherLogs()
	} else if kind == "audit" {
		s := mariadb.NewAuditScanner(scanSrc)
		s.Reference = before.ModTime()
		s.KeepRaw = o.keepRaw
		s.SkipInvalid = o.skipInvalid
		s.Location = o.location
		n, err = write(tmp, raw, scanSrc, meta, s, result, mysqlparquet.AuditWriterOptions(), func() mysqlparquet.AuditRow {
			if s.UsedReference() && meta[referenceKey] == "" {
				meta[referenceKey] = s.Reference.UTC().Format(time.RFC3339Nano)
			}
			e := s.Entry()
			e.Source = setSource(e.Source)
			if o.removeSource && o.format == "auto" && e.AmbiguousJSON {
				result.ambiguousJSON = true
			}
			r, rep := mysqlparquet.NewAuditRow(e, relative, s.Line())
			if rep {
				result.repaired++
			}
			return r
		})
		skipped = s.Skipped()
		result.unrelated = s.Unrelated()
	} else {
		var s entryScanner
		if o.cloud != "" {
			scanner := newCloudScanner(scanSrc, o.cloud, "mysql-"+kind)
			scanner.SkipInvalid = o.skipInvalid
			scanner.Location = o.location
			s = scanner
		} else {
			scanner := mariadb.NewScanner(scanSrc, "mysql-"+kind)
			scanner.SkipInvalid = o.skipInvalid
			scanner.Location = o.location
			s = scanner
		}
		opts := mysqlparquet.Options{KeepRaw: o.keepRaw}
		switch kind {
		case "general":
			n, err = writeEntries(tmp, raw, scanSrc, meta, s, setSource, relative, opts, result, mysqlparquet.GeneralWriterOptions(), mysqlparquet.NewGeneralRow)
		case "slow":
			n, err = writeEntries(tmp, raw, scanSrc, meta, s, setSource, relative, opts, result, mysqlparquet.SlowWriterOptions(), mysqlparquet.NewSlowRow)
		default:
			n, err = writeEntries(tmp, raw, scanSrc, meta, s, setSource, relative, opts, result, mysqlparquet.ErrorWriterOptions(), mysqlparquet.NewErrorRow)
		}
		skipped = s.Skipped()
		if c, ok := s.(interface{ OtherLogs() int64 }); ok {
			result.otherLogs = c.OtherLogs()
		}
	}
	if err == nil && raw.size != before.Size() {
		err = errors.New("input changed or was not fully read during conversion")
	}
	if err == nil && protectComplete && raw.containsPrevious() && (skipped > 0 || result.repaired > 0) {
		err = errors.New("refusing to replace a complete archive with skipped or repaired records; choose another --out or use --force to replace")
	}
	if err == nil {
		err = tmp.Sync()
	}
	var written os.FileInfo
	if err == nil {
		written, err = tmp.Stat()
	}
	closeErr := tmp.Close()
	// Firehose and other mixed exports hold objects with nothing for this log.
	if errors.Is(err, errEmpty) && skipped > 0 && skipped == result.otherLogs && existing == nil {
		return 0, skipped, errOtherLogs
	}
	if errors.Is(err, errEmpty) && skipped > 0 {
		if o.cloud == "" && (kind == "audit" || kind == "json") {
			return 0, skipped, fmt.Errorf("no valid records (%d invalid skipped)", skipped)
		}
		return 0, skipped, fmt.Errorf("no %s log records recognized in %d lines; check --format, --cloud and compression", kind, skipped)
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
	// Windows can defer the final modification time until the last handle closes.
	if runtime.GOOS == "windows" {
		closed, err := os.Lstat(tmp.Name())
		if err != nil {
			return n, skipped, err
		}
		if !os.SameFile(written, closed) || written.Size() != closed.Size() {
			return n, skipped, errors.New("temporary output changed during conversion")
		}
		written = closed
	}
	if beforePublish != nil {
		beforePublish(tmp.Name(), dst)
	}
	checkFiles := func() error {
		if err := o.ctx.Err(); err != nil {
			return err
		}
		if err := checkInput(path, before); err != nil {
			return err
		}
		if existing != nil && !unchanged(dst, existing) {
			return errors.New("output changed during conversion")
		}
		if !unchanged(tmp.Name(), written) {
			return errors.New("temporary output changed during conversion")
		}
		return nil
	}
	if err := checkFiles(); err != nil {
		return n, skipped, err
	}
	if existing != nil {
		if raw.previousDigest != "" && !raw.containsPrevious() {
			suffix := outputSuffix(kind)
			archive := strings.TrimSuffix(dst, suffix) + "." + raw.previousDigest[:archiveDigestLen] + suffix
			if err := preserve(dst, archive); err != nil {
				return n, skipped, err
			}
			result.archived = archive
			// Persist the archive name before replacing its original name.
			if err := syncDir(filepath.Dir(archive)); err != nil {
				return n, skipped, fmt.Errorf("sync archive directory: %w", err)
			}
			// Preservation can take time on large files.
			if err := checkFiles(); err != nil {
				return n, skipped, err
			}
		}
		err = os.Rename(tmp.Name(), dst)
	} else {
		err = publish(tmp.Name(), dst)
	}
	if err != nil {
		return n, skipped, err
	}
	if err := syncDir(filepath.Dir(dst)); err != nil {
		return n, skipped, fmt.Errorf("sync output directory: %w", err)
	}
	if o.removeSource && skipped == 0 && result.repaired == 0 && !result.ambiguousJSON {
		if !unchanged(dst, written) {
			return n, skipped, errors.New("published output changed; source kept")
		}
		if err := o.ctx.Err(); err != nil {
			return n, skipped, err
		}
		if err := removeSource(src, before); errors.Is(err, errSymlink) {
			result.keptSymlink = true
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

type scanner interface {
	Scan() bool
	Err() error
	Skipped() int64
}

// sourceSetter applies the source flags. It must not be used concurrently.
func sourceSetter(v sourceflag.Values) func(*mariadb.Source) *mariadb.Source {
	apply := v.Applier()
	return func(s *mariadb.Source) *mariadb.Source {
		return (*mariadb.Source)(apply((*cloudlog.Source)(s)))
	}
}

type entryScanner interface {
	scanner
	Entry() mariadb.Entry
	Line() int64
}

func newCloudScanner(r io.Reader, cloud, stream string) *mariadb.CloudScanner {
	switch cloud {
	case "cloudwatch":
		return mariadb.NewCloudWatchScanner(r, stream)
	case "cloud-logging":
		return mariadb.NewCloudLoggingScanner(r, stream)
	}
	return mariadb.NewAzureMonitorScanner(r)
}

func newCloudAuditScanner(r io.Reader, cloud string) *mariadb.CloudAuditScanner {
	switch cloud {
	case "cloudwatch":
		return mariadb.NewCloudWatchAuditScanner(r)
	case "cloud-logging":
		return mariadb.NewCloudLoggingAuditScanner(r)
	}
	return mariadb.NewAzureMonitorAuditScanner(r)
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

func writeEntries[T any](dst io.Writer, raw *sourceReader, scanSrc *scanReader, meta metadata, s entryScanner, setSource func(*mariadb.Source) *mariadb.Source, relative string, opts mysqlparquet.Options, result *conversionResult, writerOpts []parquet.WriterOption, makeRow func(mariadb.Entry, string, int64, mysqlparquet.Options) (T, bool)) (int, error) {
	checkJSON := meta["source.auto_json"] == "true"
	return write(dst, raw, scanSrc, meta, s, result, writerOpts, func() T {
		e := s.Entry()
		e.Source = setSource(e.Source)
		// Many applications use a generic msg field. It suffices for
		// conversion, but automatic deletion needs stronger evidence.
		if checkJSON && e.Code == "" && (e.Priority == nil || e.Timestamp.IsZero()) {
			result.ambiguousJSON = true
		}
		r, rep := makeRow(e, relative, s.Line(), opts)
		if rep || e.Repaired || (meta["source.format"] != "json" && !utf8.ValidString(e.Raw)) {
			result.repaired++
		}
		return r
	})
}

var flushBytes int64 = 64 << 20

func write[T any](dst io.Writer, raw *sourceReader, scanSrc *scanReader, meta metadata, s scanner, result *conversionResult, writerOpts []parquet.WriterOption, current func() T) (int, error) {
	opts := append([]parquet.WriterOption{parquet.CreatedBy(repository, buildinfo.Version, buildinfo.Revision)}, writerOpts...)
	w := parquet.NewGenericWriter[T](dst, opts...)
	var buf [1]T
	var start int64
	n := 0
	checkBytes := min(int64(1<<20), flushBytes)
	for s.Scan() {
		buf[0] = current()
		_, err := w.Write(buf[:])
		var zero T
		buf[0] = zero
		if err != nil {
			return n, err
		}
		n++
		// Size walks every column. Check periodically for small rows and after
		// large reads so large statements cannot accumulate between checks.
		if n%128 == 0 || (scanSrc != nil && scanSrc.bytesSinceCheck >= checkBytes) {
			if scanSrc != nil {
				scanSrc.bytesSinceCheck = 0
			}
			if w.Size()-start >= flushBytes {
				if err := w.Flush(); err != nil {
					return n, err
				}
				start = w.Size()
			}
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
	w.SetKeyValueMetadata(repairedKey, strconv.FormatInt(result.repaired, 10))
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
