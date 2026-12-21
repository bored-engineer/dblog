// Command mysqllog2parquet converts local MySQL logs to adjacent Parquet files.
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

	"github.com/bored-engineer/mysqllog"
	"github.com/parquet-go/parquet-go"
	"github.com/parquet-go/parquet-go/compress/zstd"
)

func main() {
	kind := flag.String("format", "auto", "input format (auto, error, json, general, slow, audit)")
	force := flag.Bool("force", false, "replace existing output after successful conversion")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "Usage: mysqllog2parquet [options] FILE|DIRECTORY ...")
		flag.PrintDefaults()
	}
	flag.Parse()
	switch *kind {
	case "auto", "error", "json", "general", "slow", "audit":
	default:
		flag.Usage()
		os.Exit(2)
	}
	if flag.NArg() == 0 {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(flag.Args(), *kind, *force, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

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
			if format != "auto" {
				if path != root && kind != format {
					return nil
				}
				kind = format
			}
			if kind == "" {
				if path == root {
					return fmt.Errorf("%s: unrecognized filename, specify -format", path)
				}
				return nil
			}
			matched++
			suffix := ".mysql.parquet"
			if kind == "audit" {
				suffix = ".mysql_audit.parquet"
			}
			dst := path + suffix
			if !force {
				if _, err := os.Lstat(dst); err == nil {
					fmt.Fprintln(out, "skipped", dst)
					return nil
				} else if !errors.Is(err, fs.ErrNotExist) {
					return err
				}
			}
			relative := filepath.Base(path)
			if path != root {
				relative, err = filepath.Rel(root, path)
				if err != nil {
					return err
				}
			}
			n, err := convert(path, dst, kind, filepath.ToSlash(relative), force)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", path, err))
			} else {
				fmt.Fprintf(out, "%s (%d records)\n", dst, n)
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

func convert(path, dst, kind, relative string, force bool) (int, error) {
	src, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer src.Close()
	before, err := src.Stat()
	if err != nil {
		return 0, err
	}
	var input io.Reader = src
	if strings.HasSuffix(strings.ToLower(path), ".gz") {
		gz, err := gzip.NewReader(src)
		if err != nil {
			return 0, err
		}
		defer gz.Close()
		input = gz
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".mysqllog2parquet.tmp-*")
	if err != nil {
		return 0, err
	}
	defer os.Remove(tmp.Name())
	var n int
	if kind == "audit" {
		s := mysqllog.NewAuditScanner(input)
		n, err = write(tmp, s, func() auditRecord { return auditRecord{s.Entry(), location{relative, s.Line()}} })
	} else {
		s := mysqllog.NewScanner(input, "mysql-"+kind)
		n, err = write(tmp, s, func() record { return record{s.Entry(), location{relative, s.Line()}} })
	}
	closeErr := tmp.Close()
	if err != nil {
		return n, err
	}
	if closeErr != nil {
		return n, closeErr
	}
	after, err := os.Stat(path)
	if err != nil {
		return n, err
	}
	if !os.SameFile(before, after) || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		return n, errors.New("input changed during conversion")
	}
	if force {
		return n, os.Rename(tmp.Name(), dst)
	}
	return n, os.Link(tmp.Name(), dst)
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

	Error() error
}

func write[T any](dst io.Writer, s scanner, current func() T) (int, error) {
	w := parquet.NewGenericWriter[T](dst, parquet.Compression(&zstd.Codec{}), parquet.MaxRowsPerRowGroup(128*1024))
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
	if err := s.Error(); err != nil {
		return n, err
	}
	if n == 0 {
		return 0, errors.New("empty MySQL log")
	}
	return n, w.Close()
}
