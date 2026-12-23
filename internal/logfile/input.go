package logfile

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const TempPrefix = ".dblog.tmp-"

func ValidateInputs(paths []string, dir string) error {
	if len(paths) < 2 {
		return nil
	}
	seen := make(map[string]bool)
	for _, path := range paths {
		if path == "-" {
			return fmt.Errorf("stdin must be the only input")
		}
		if dir == "" {
			continue
		}
		name := strings.ToLower(filepath.Base(path))
		if !filepath.IsLocal(name) || name == "." || seen[name] {
			return fmt.Errorf("--out requires distinct input names: %q", path)
		}
		seen[name] = true
	}
	return nil
}

func OutputPath(path, relative, dir string) string {
	if dir == "" {
		return path
	}
	return filepath.Join(dir, relative)
}

func OutputBase(path, relative, dir string) (string, error) {
	if dir == "" {
		return path, nil
	}
	dst := OutputPath(path, relative, dir)
	if err := os.MkdirAll(filepath.Dir(dst), 0700); err != nil {
		return "", err
	}
	return dst, nil
}

// Spool stdin so digest checks and publication use the same path as regular files.
func FromStdin(ctx context.Context, format, dir string, stdin io.Reader, convert func(string) error) error {
	if format == "auto" {
		return fmt.Errorf("stdin requires --format")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, TempPrefix+"stdin-*")
	if err != nil {
		return err
	}
	identity, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	defer RemoveOwned(f.Name(), identity)
	if stdin == nil {
		stdin = os.Stdin
	}
	// A blocked read from an inherited pipe can outlive Close.
	done := make(chan error, 1)
	go func() {
		_, err := io.Copy(struct{ io.Writer }{f}, struct{ io.Reader }{stdin})
		done <- err
	}()
	select {
	case <-ctx.Done():
		f.Close()
		return ctx.Err()
	case err = <-done:
	}
	closeErr := f.Close()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	info, err := os.Lstat(f.Name())
	if err != nil {
		return err
	}
	if !os.SameFile(identity, info) {
		return fmt.Errorf("temporary stdin file replaced")
	}
	return convert(f.Name())
}

// A temporary name can be reused after a rename. Only unlink our own file.
func RemoveOwned(path string, identity os.FileInfo) {
	if info, err := os.Lstat(path); err == nil && os.SameFile(identity, info) {
		_ = os.Remove(path)
	}
}
