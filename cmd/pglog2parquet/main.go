// Command pglog2parquet converts local PostgreSQL logs into adjacent Parquet files.
package main

import (
	"compress/gzip"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/bored-engineer/pglog"
	"github.com/bored-engineer/pglog/pgaudit"
	"github.com/parquet-go/parquet-go"
	"github.com/parquet-go/parquet-go/compress/zstd"
)

func main() {
	format := flag.String("format", "auto", "input format (auto, text, csv, json)")
	force := flag.Bool("force", false, "refresh both outputs after conversion, removing stale outputs with no matching records")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "Usage: pglog2parquet [options] FILE|DIRECTORY ...")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() == 0 || !validFormat(*format) {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(flag.Args(), *format, *force, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func validFormat(s string) bool { return s == "auto" || s == "text" || s == "csv" || s == "json" }

func detect(path string) string {
	name := strings.TrimSuffix(strings.ToLower(filepath.Base(path)), ".gz")
	switch filepath.Ext(name) {
	case ".csv", ".csvlog":
		return "csv"
	case ".json", ".jsonlog", ".jsonl":
		return "json"
	case ".log", ".txt":
		return "text"
	case ".zip", ".bz2", ".xz", ".zst", ".parquet":
		return ""
	}
	if strings.HasPrefix(name, "postgresql.log.") {
		return "text"
	}
	return ""
}

func run(paths []string, format string, force bool, out io.Writer) error {
	var errs []error
	matched := 0
	for _, root := range paths {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.Type().IsRegular() || strings.HasSuffix(strings.ToLower(path), ".parquet") {
				return nil
			}
			kind := detect(path)
			if kind == "" && root != path {
				return nil
			}
			if format != "auto" {
				kind = format
			}
			if kind == "" {
				return fmt.Errorf("%s: unknown extension, specify -format", path)
			}
			matched++
			if err := convert(path, kind, force, out); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", path, err))
			}
			return nil
		})
		if err != nil {
			errs = append(errs, err)
		}
	}
	if matched == 0 && len(errs) == 0 {
		return errors.New("no matching log files")
	}
	return errors.Join(errs...)
}

func convert(path, kind string, force bool, out io.Writer) error {
	src, err := os.Open(path)
	if err != nil {
		return err
	}
	defer src.Close()
	var input io.Reader = src
	if strings.HasSuffix(strings.ToLower(path), ".gz") {
		gz, err := gzip.NewReader(src)
		if err != nil {
			return err
		}
		defer gz.Close()
		input = gz
	}
	before, err := src.Stat()
	if err != nil {
		return err
	}
	pg := output[row]{path: path + ".postgres.parquet"}
	audit := output[auditRow]{path: path + ".pgaudit.parquet"}
	defer pg.cleanup()
	defer audit.cleanup()
	if err := pg.prepare(force); err != nil {
		return err
	}
	if err := audit.prepare(force); err != nil {
		return err
	}
	if pg.skip && audit.skip {
		fmt.Fprintln(out, "skipped", path)
		return nil
	}
	if err := writeParquet(input, kind, &pg, &audit); err != nil {
		return err
	}
	if err := pg.finish(); err != nil {
		return err
	}
	if err := audit.finish(); err != nil {
		return err
	}
	after, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !os.SameFile(before, after) || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		return errors.New("input changed during conversion")
	}
	if err := audit.publish(force, out); err != nil {
		return err
	}
	return pg.publish(force, out)
}

type output[T any] struct {
	path     string
	skip     bool
	existing fs.FileInfo
	tmp      *os.File
	w        *parquet.GenericWriter[T]
	count    int
	start    int64
	buf      [1]T
}

func (o *output[T]) prepare(force bool) error {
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
	o.skip = !force
	return nil
}

func (o *output[T]) cleanup() {
	if o.tmp != nil {
		o.tmp.Close()
		os.Remove(o.tmp.Name())
	}
}

func (o *output[T]) add(r T) error {
	if o.skip {
		return nil
	}
	if o.w == nil {
		tmp, err := os.CreateTemp(filepath.Dir(o.path), ".pglog2parquet.tmp-*")
		if err != nil {
			return err
		}
		o.tmp = tmp
		o.w = parquet.NewGenericWriter[T](tmp, parquet.Compression(&zstd.Codec{}), parquet.MaxRowsPerRowGroup(128*1024))
	}
	o.buf[0] = r
	if _, err := o.w.Write(o.buf[:]); err != nil {
		return err
	}
	o.count++
	if o.count%128 == 0 && o.w.Size()-o.start >= 64<<20 {
		if err := o.w.Flush(); err != nil {
			return err
		}
		o.start = o.w.Size()
	}
	return nil
}

func (o *output[T]) finish() error {
	if o.w == nil {
		return nil
	}
	if err := o.w.Close(); err != nil {
		return err
	}
	return o.tmp.Close()
}

func (o *output[T]) publish(force bool, out io.Writer) error {
	if o.skip {
		fmt.Fprintln(out, "skipped", o.path)
		return nil
	}
	if o.tmp == nil {
		if force && o.existing != nil {
			current, err := os.Lstat(o.path)
			if err != nil {
				return err
			}
			if !os.SameFile(o.existing, current) {
				return fmt.Errorf("output changed: %s", o.path)
			}
			return os.Remove(o.path)
		}
		return nil
	}
	publish := os.Link
	if force {
		publish = os.Rename
	}
	if err := publish(o.tmp.Name(), o.path); err != nil {
		return err
	}
	fmt.Fprintf(out, "%s (%d records)\n", o.path, o.count)
	return nil
}

func writeParquet(src io.Reader, kind string, pg *output[row], audit *output[auditRow]) error {
	var s pglog.Scanner
	switch kind {
	case "text":
		s = pglog.NewTextScanner(src)
	case "csv":
		s = pglog.NewCSVScanner(src)
	case "json":
		s = pglog.NewJSONScanner(src)
	default:
		return fmt.Errorf("unknown format %q", kind)
	}
	n := 0
	for s.Scan() {
		n++
		entry := s.Entry()
		r, err := makeRow(entry)
		if err != nil {
			return fmt.Errorf("record %d: %w", n, err)
		}
		if a, ok := pgaudit.Parse(entry, kind == "text"); ok {
			err = audit.add(makeAuditRow(r, a))
		} else {
			err = pg.add(r)
		}
		if err != nil {
			return err
		}
	}
	if err := s.Error(); err != nil {
		return fmt.Errorf("record %d: %w", n+1, err)
	}
	if n == 0 {
		return errors.New("no PostgreSQL records recognized")
	}
	return nil
}
