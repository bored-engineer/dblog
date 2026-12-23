package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strconv"
	"strings"

	"github.com/parquet-go/parquet-go"
)

// Footer keys describing the source, used to decide whether replacing an
// output would discard records that the new source no longer holds.
const (
	sizeKey          = "source.size"
	removeSourceKey  = "source.remove_requested"
	archiveDigestLen = 12
)

// replacedOutput returns the path under which the existing output at dst must be
// preserved before it is replaced, or "" if replacing it is safe. An output is
// safe to replace when the new source still starts with the bytes it was built
// from, as a log that has only grown does.
func replacedOutput(dst, suffix, source string, keep bool) (string, error) {
	f, err := os.Open(dst)
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	pf, err := parquet.OpenFile(f, info.Size(), parquet.SkipPageIndex(true), parquet.SkipBloomFilters(true))
	if err != nil {
		return "", nil // Not ours: only --force reaches this.
	}
	name, _ := pf.Lookup("writer.name")
	digest, _ := pf.Lookup("source.sha256")
	if _, err := hex.DecodeString(digest); name != repository || len(digest) != sha256.Size*2 || err != nil {
		return "", nil
	}
	if requested, _ := pf.Lookup(removeSourceKey); !keep && requested != "true" {
		return "", nil
	}
	stored, _ := pf.Lookup(sizeKey)
	if size, err := strconv.ParseInt(stored, 10, 64); err == nil {
		ok, err := hasPrefixDigest(source, size, digest)
		if err != nil || ok {
			return "", err
		}
	} else if ok, err := hasPrefixDigest(source, -1, digest); err != nil || ok {
		// Outputs without a recorded size are only safe for identical sources.
		return "", err
	}
	return strings.TrimSuffix(dst, suffix) + "." + digest[:archiveDigestLen] + suffix, nil
}

// hasPrefixDigest reports whether the first size bytes of path, or the whole
// file if size is negative, have the given SHA-256 digest.
func hasPrefixDigest(path string, size int64, digest string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	h := sha256.New()
	if size < 0 {
		_, err = io.Copy(h, f)
	} else {
		_, err = io.CopyN(h, f, size)
	}
	if err == io.EOF {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return hex.EncodeToString(h.Sum(nil)) == digest, nil
}

// preserve gives the output at dst a second name, so that the rename which
// follows cannot lose it.
func preserve(dst, archive string) error {
	err := link(dst, archive)
	if err == nil {
		return nil
	}
	if !errors.Is(err, fs.ErrExist) {
		// Filesystems without links must still leave dst intact until publication.
		err = copyArchive(dst, archive)
		if !errors.Is(err, fs.ErrExist) {
			return err
		}
	}
	// The name only contains a digest prefix. Never trust an unrelated file,
	// symlink, or even a previous conversion with different options.
	info, err := os.Lstat(archive)
	if err != nil {
		return err
	}
	if info.Mode().IsRegular() {
		src, err := os.Open(dst)
		if err != nil {
			return err
		}
		defer src.Close()
		h := sha256.New()
		if _, err := io.Copy(h, src); err != nil {
			return err
		}
		same, err := hasPrefixDigest(archive, -1, hex.EncodeToString(h.Sum(nil)))
		if err != nil {
			return err
		}
		if same && unchanged(archive, info) {
			return nil
		}
	}
	return fmt.Errorf("cannot preserve previous output at %s: %w", archive, fs.ErrExist)
}

func copyArchive(dst, archive string) error {
	src, err := os.Open(dst)
	if err != nil {
		return err
	}
	defer src.Close()
	f, err := os.OpenFile(archive, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, src)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(archive)
	}
	return err
}
