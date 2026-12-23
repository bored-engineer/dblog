package myconvert

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/bored-engineer/dblog/internal/logfile"
)

func run(paths []string, o options, out io.Writer) error {
	if o.ctx == nil {
		o.ctx = context.Background()
	}
	if err := logfile.ValidateInputs(paths, o.dir); err != nil {
		return err
	}
	if len(paths) == 1 && paths[0] == "-" {
		if o.dir == "" {
			o.dir = "."
		}
		if o.dryRun {
			return errors.New("--dry-run does not support stdin")
		}
		o.stdin, o.removeSource, o.keepReplaced = true, false, true
		return logfile.FromStdin(o.ctx, o.format, o.dir, o.input, func(path string) error { return process(path, "stdin", "stdin", o.format, o, out) })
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
			fmt.Fprintf(out, "%s -> %s\n", path, logfile.OutputPath(path, relative, o.dir)+outputSuffix(kind))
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
			if d.Type()&fs.ModeSymlink != 0 && o.detect(path) != "" {
				mu.Lock()
				fmt.Fprintln(out, "skipped", path, "(symbolic link; name it as an argument to convert it)")
				mu.Unlock()
				return nil
			}
			if !d.Type().IsRegular() || strings.HasSuffix(strings.ToLower(name), ".parquet") || strings.HasPrefix(name, logfile.TempPrefix) || seen[sourceKey(path)] {
				return nil
			}
			kind := o.detect(path)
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
	base, err := logfile.OutputBase(path, relative, o.dir)
	if err != nil {
		return err
	}
	dst := base + outputSuffix(kind)
	var result conversionResult
	// Removing a log that the server holds open would discard its later writes.
	keptActive := o.removeSource && !o.removeActive && activeName(path)
	if keptActive {
		o.removeSource, o.keepReplaced = false, true
	}
	n, skipped, err := convert(path, display, dst, kind, filepath.ToSlash(relative), o, &result)
	if result.archived != "" {
		fmt.Fprintln(out, "preserved previous output as", result.archived)
	}
	if keptActive && skipped == 0 && (err == nil || errors.Is(err, errCurrent)) {
		defer fmt.Fprintf(out, "kept %s (may still be in use; pass --remove-active to remove it)\n", display)
	}
	if o.removeSource && result.repaired > 0 && (err == nil || errors.Is(err, errCurrent)) && skipped == 0 {
		defer fmt.Fprintf(out, "kept %s (invalid UTF-8, unpaired JSON surrogates or invalid XML characters)\n", display)
	} else if result.ambiguousJSON && err == nil && skipped == 0 {
		defer fmt.Fprintf(out, "kept %s (ambiguous JSON records; specify --format %s to remove)\n", display, kind)
	} else if result.keptSymlink {
		defer fmt.Fprintf(out, "kept %s (symbolic link)\n", display)
	} else if (o.removeSource || keptActive) && skipped > 0 && (err == nil || errors.Is(err, errCurrent)) {
		defer fmt.Fprintf(out, "kept %s (%d skipped lines or records are not in the output)\n", display, skipped)
	}
	if result.repaired > 0 && err == nil {
		fmt.Fprintf(out, "%s: found invalid UTF-8, unpaired JSON surrogates or invalid XML characters in %d records\n", display, result.repaired)
	}
	switch {
	case errors.Is(err, errCurrent):
		fmt.Fprintln(out, "skipped", dst)
		return nil
	case errors.Is(err, errOtherLogs):
		fmt.Fprintln(out, "skipped", display, "(only records of other logs)")
		return nil
	case errors.Is(err, errEmpty):
		fmt.Fprintln(out, "skipped", display, "(empty)")
		return nil
	case err != nil:
		return fmt.Errorf("%s: %w", display, err)
	case result.unrelated > 0:
		fmt.Fprintf(out, "%s (%d records, %d unrelated syslog lines, %d invalid skipped)\n", dst, n, result.unrelated, skipped-result.unrelated)
	case skipped > 0 && o.cloud != "":
		fmt.Fprintf(out, "%s: skipped %d unrecognized lines or records\n", display, skipped)
		fmt.Fprintf(out, "%s (%d records)\n", dst, n)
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
