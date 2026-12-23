package main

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
	"time"

	"github.com/bored-engineer/mysqllog"
	mysqlparquet "github.com/bored-engineer/mysqllog/parquet"
	"github.com/parquet-go/parquet-go"
)

const tmpPrefix = ".mysqllog2parquet.tmp-"

// Rotation can leave empty files, so errEmpty is normally nonfatal.
var errEmpty = errors.New("empty MySQL log")

// beforePublish lets tests change the input before the final check.
var beforePublish func(tmp, dst string)

var (
	errCurrent = errors.New("output already current")
	errSymlink = errors.New("symbolic link")
)

type conversionResult struct {
	repaired      int
	unrelated     int64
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
	zone := o.location
	if zone == nil {
		zone = time.UTC
	}
	meta["source.timezone"] = zone.String()
	meta["source.skip_invalid"] = strconv.FormatBool(o.skipInvalid)
	meta["source.keep_raw"] = strconv.FormatBool(o.keepRaw)
	// An output must record that its source may be gone before that happens,
	// so one built without the flag is rebuilt.
	if o.removeSource {
		meta[removeSourceKey] = "true"
		if kind == "json" && o.format == "auto" {
			meta["source.auto_json"] = "true"
		}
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
			current, skipped, err := meta.matches(dst, raw.expected, before.ModTime())
			if err != nil {
				return 0, 0, err
			}
			// A matching footer cannot prove that the data pages are intact.
			// Rebuild before deleting a source, even on a digest match.
			if current && (!o.removeSource || skipped > 0) {
				if err := checkInput(path, before); err != nil {
					return 0, 0, err
				}
				if !unchanged(dst, existing) {
					return 0, 0, errors.New("output changed during conversion")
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
			if s.UsedReference() && meta[referenceKey] == "" {
				meta[referenceKey] = s.Reference.UTC().Format(time.RFC3339Nano)
			}
			r, rep := mysqlparquet.NewAuditRow(s.Entry(), relative, s.Line())
			if rep {
				result.repaired++
			}
			return r
		})
		skipped = s.Skipped()
		result.unrelated = s.Unrelated()
	} else {
		s := mysqllog.NewScanner(input, "mysql-"+kind)
		s.SkipInvalid = o.skipInvalid
		s.Location = o.location
		opts := mysqlparquet.Options{KeepRaw: o.keepRaw}
		switch kind {
		case "general":
			n, err = writeEntries(tmp, raw, meta, s, relative, opts, result, mysqlparquet.GeneralWriterOptions(), mysqlparquet.NewGeneralRow)
		case "slow":
			n, err = writeEntries(tmp, raw, meta, s, relative, opts, result, mysqlparquet.SlowWriterOptions(), mysqlparquet.NewSlowRow)
		default:
			n, err = writeEntries(tmp, raw, meta, s, relative, opts, result, mysqlparquet.ErrorWriterOptions(), mysqlparquet.NewErrorRow)
		}
		skipped = s.Skipped()
	}
	if err == nil && raw.size != before.Size() {
		err = errors.New("input changed or was not fully read during conversion")
	}
	if err == nil {
		err = tmp.Sync()
	}
	var written os.FileInfo
	if err == nil {
		written, err = tmp.Stat()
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
		keep := o.keepReplaced || o.removeSource
		var archive string
		archive, err = replacedOutput(dst, outputSuffix(kind), path, keep)
		if err != nil {
			return n, skipped, err
		}
		if archive != "" {
			if err := preserve(dst, archive); err != nil {
				return n, skipped, err
			}
			result.archived = archive
		}
		// Prefix checks and preservation can take time on large files.
		if err := checkFiles(); err != nil {
			return n, skipped, err
		}
		err = os.Rename(tmp.Name(), dst)
	} else {
		err = publish(tmp.Name(), dst)
	}
	if err != nil {
		return n, skipped, err
	}
	syncDir(filepath.Dir(dst))
	if o.removeSource && skipped == 0 && !result.ambiguousJSON {
		if !unchanged(dst, written) {
			return n, skipped, errors.New("published output changed; source kept")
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

func writeEntries[T any](dst io.Writer, raw *sourceReader, meta metadata, s *mysqllog.Scanner, relative string, opts mysqlparquet.Options, result *conversionResult, writerOpts []parquet.WriterOption, makeRow func(mysqllog.Entry, string, int64, mysqlparquet.Options) (T, bool)) (int, error) {
	checkJSON := meta["source.auto_json"] == "true"
	return write(dst, raw, meta, s, writerOpts, func() T {
		e := s.Entry()
		// Many applications use a generic msg field. It suffices for
		// conversion, but automatic deletion needs stronger evidence.
		if checkJSON && e.Code == "" && (e.Priority == nil || e.Timestamp.IsZero()) {
			result.ambiguousJSON = true
		}
		r, rep := makeRow(e, relative, s.Line(), opts)
		if rep {
			result.repaired++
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
