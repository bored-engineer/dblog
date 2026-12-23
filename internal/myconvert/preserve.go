package myconvert

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
)

// Footer keys describing the source, used to decide whether replacing an
// output would discard records that the new source no longer holds.
const (
	sizeKey          = "source.size"
	removeSourceKey  = "source.remove_requested"
	archiveDigestLen = 12
)

// A source with no recorded size must match in full. Otherwise a file
// that only grew still contains all of the previous source.
func (r *sourceReader) containsPrevious() bool {
	return r.previousDigest != "" && (r.previousDigest == r.prefixDigest || r.previousDigest == r.digest())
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
		copyFile, err := os.Open(archive)
		if err != nil {
			return err
		}
		defer copyFile.Close()
		expected := h.Sum(nil)
		h.Reset()
		_, err = io.Copy(h, copyFile)
		if err != nil {
			return err
		}
		if bytes.Equal(h.Sum(nil), expected) && unchanged(archive, info) {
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
