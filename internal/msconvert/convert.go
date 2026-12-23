package msconvert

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
	"github.com/bored-engineer/dblog/sqlserver"
	msparquet "github.com/bored-engineer/dblog/sqlserver/parquet"
	"github.com/parquet-go/parquet-go"
)

var errEmpty = errors.New("empty SQL Server log")

// beforePublish lets tests change the input before the final check.
var beforePublish func(tmp, dst string)

var (
	errCurrent   = errors.New("output already current")
	errOtherLogs = errors.New("only records of other logs")
	errSymlink   = errors.New("symbolic link")
)

type conversionResult struct {
	otherLogs     int64
	repaired      int64
	archived      string
	keptSymlink   bool
	ambiguousJSON bool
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
	if o.removeSource || o.stdin {
		meta[removeSourceKey] = "true"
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
		_ = os.SameFile(existing, existing)
		previous, err := readFooter(dst, o.force)
		if err != nil {
			return 0, 0, err
		}
		if !o.force {
			if err := raw.preflight(); err != nil {
				return 0, 0, err
			}
			current, skipped, repaired := meta.matches(previous, raw.expected)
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
		s := sqlserver.NewAzureMonitorAuditScanner(scanSrc)
		if o.cloud == "cloudwatch" {
			s = sqlserver.NewCloudWatchAuditScanner(scanSrc)
		}
		s.KeepRaw = o.keepRaw
		s.SkipInvalid = o.skipInvalid
		s.Location = o.location
		n, err = write(tmp, raw, scanSrc, meta, s, result, msparquet.AuditWriterOptions(), func() msparquet.AuditRow {
			e := s.Entry()
			e.Source = setSource(e.Source)
			r, rep := msparquet.NewAuditRow(e, relative, s.Line())
			if rep {
				result.repaired++
			}
			return r
		})
		skipped, result.otherLogs = s.Skipped(), s.OtherLogs()
	} else if kind == "audit" {
		s := sqlserver.NewAuditScanner(scanSrc)
		s.KeepRaw = o.keepRaw
		s.SkipInvalid = o.skipInvalid
		s.Location = o.location
		n, err = write(tmp, raw, scanSrc, meta, s, result, msparquet.AuditWriterOptions(), func() msparquet.AuditRow {
			e := s.Entry()
			e.Source = setSource(e.Source)
			if o.removeSource && o.format == "auto" && e.AmbiguousJSON {
				result.ambiguousJSON = true
			}
			r, rep := msparquet.NewAuditRow(e, relative, s.Line())
			if rep {
				result.repaired++
			}
			return r
		})
		skipped = s.Skipped()
	} else {
		var s entryScanner
		stream := "sqlserver-" + kind
		if o.cloud != "" {
			scanner := newCloudScanner(scanSrc, o.cloud, stream)
			scanner.SkipInvalid = o.skipInvalid
			scanner.Location = o.location
			s = scanner
		} else {
			scanner := sqlserver.NewScanner(scanSrc, stream)
			scanner.Location = o.location
			s = scanner
		}
		opts := msparquet.Options{KeepRaw: o.keepRaw}
		switch kind {
		case "agent":
			n, err = writeEntries(tmp, raw, scanSrc, meta, s, setSource, relative, opts, result, msparquet.AgentWriterOptions(), msparquet.NewAgentRow)
		default:
			n, err = writeEntries(tmp, raw, scanSrc, meta, s, setSource, relative, opts, result, msparquet.ErrorWriterOptions(), msparquet.NewErrorRow)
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
		if o.cloud == "" && kind == "audit" {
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
		if o.ctx != nil {
			if err := o.ctx.Err(); err != nil {
				return err
			}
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
			if err := syncDir(filepath.Dir(archive)); err != nil {
				return n, skipped, fmt.Errorf("sync archive directory: %w", err)
			}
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
		if o.ctx != nil {
			if err := o.ctx.Err(); err != nil {
				return n, skipped, err
			}
		}
		if err := removeSource(src, before); errors.Is(err, errSymlink) {
			result.keptSymlink = true
		} else if err != nil {
			return n, skipped, err
		}
	}
	return n, skipped, nil
}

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

func publish(tmp, dst string) error {
	err := link(tmp, dst)
	if err == nil {
		_ = os.Remove(tmp)
		return nil
	}
	if errors.Is(err, fs.ErrExist) {
		return err
	}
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

func sourceSetter(v sourceflag.Values) func(*sqlserver.Source) *sqlserver.Source {
	apply := v.Applier()
	return func(s *sqlserver.Source) *sqlserver.Source {
		return (*sqlserver.Source)(apply((*cloudlog.Source)(s)))
	}
}

type entryScanner interface {
	scanner
	Entry() sqlserver.Entry
	Line() int64
}

func newCloudScanner(r io.Reader, cloud, stream string) *sqlserver.CloudScanner {
	switch cloud {
	case "cloudwatch":
		return sqlserver.NewCloudWatchScanner(r, stream)
	case "cloud-logging":
		return sqlserver.NewCloudLoggingScanner(r, stream)
	}
	return sqlserver.NewAzureMonitorScanner(r)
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

func writeEntries[T any](dst io.Writer, raw *sourceReader, scanSrc *scanReader, meta metadata, s entryScanner, setSource func(*sqlserver.Source) *sqlserver.Source, relative string, opts msparquet.Options, result *conversionResult, writerOpts []parquet.WriterOption, makeRow func(sqlserver.Entry, string, int64, msparquet.Options) (T, bool)) (int, error) {
	return write(dst, raw, scanSrc, meta, s, result, writerOpts, func() T {
		e := s.Entry()
		e.Source = setSource(e.Source)
		rawValid := utf8.ValidString(e.Raw)
		r, rep := makeRow(e, relative, s.Line(), opts)
		if rep || e.Repaired || !rawValid {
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
