package pgconvert

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/bored-engineer/dblog/internal/logfile"
)

func run(ctx context.Context, paths []string, o options, out io.Writer) error {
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
		return logfile.FromStdin(ctx, o.format, o.dir, o.input, func(path string) error { return convert(ctx, path, "stdin", "stdin", o.format, o, out) })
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
		if strings.HasSuffix(strings.ToLower(base), ".parquet") || strings.HasPrefix(base, logfile.TempPrefix) {
			return
		}
		kind := detectFor(path, format)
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
			fmt.Fprintf(out, "%s -> %s.postgres.parquet\n", path, logfile.OutputPath(path, relative, o.dir))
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
			if d.Type()&fs.ModeSymlink != 0 && detectFor(display, format) != "" {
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
