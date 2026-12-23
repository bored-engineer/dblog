package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"os"
	"runtime/debug"
	"strconv"
	"time"

	"github.com/parquet-go/parquet-go"
)

const repository = "mysqllog"

var (
	version  string
	revision string
)

func init() {
	v, rev := buildVersion()
	if version == "" {
		version = v
	}
	if revision == "" {
		revision = rev
	}
}

func buildVersion() (string, string) {
	v, rev := "devel", "unknown"
	if info, ok := debug.ReadBuildInfo(); ok {
		if info.Main.Version != "" && info.Main.Version != "(devel)" {
			v = info.Main.Version
		}
		dirty := false
		for _, s := range info.Settings {
			switch s.Key {
			case "vcs.revision":
				rev = s.Value
			case "vcs.modified":
				dirty = s.Value == "true"
			}
		}
		if dirty {
			rev += "-dirty"
		}
	}
	return v, rev
}

// Hash the bytes on disk, upstream of any decompressor. Only reruns need
// a preliminary pass. A changed file is hashed again as it is converted.
type sourceReader struct {
	ctx      context.Context
	file     *os.File
	sum      hash.Hash
	expected string
	size     int64 // bytes hashed
}

func (r *sourceReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := r.file.Read(p)
	r.sum.Write(p[:n])
	r.size += int64(n)
	return n, err
}

func (r *sourceReader) digest() string { return hex.EncodeToString(r.sum.Sum(nil)) }

func (r *sourceReader) preflight() error {
	if _, err := io.Copy(io.Discard, r); err != nil {
		return err
	}
	r.expected = r.digest()
	r.sum.Reset()
	r.size = 0
	_, err := r.file.Seek(0, io.SeekStart)
	return err
}

type metadata map[string]string

func provenance(kind string) metadata {
	return metadata{
		"writer.name":     repository,
		"writer.version":  version,
		"writer.revision": revision,
		"source.format":   kind,
	}
}

func (m metadata) stamp(w interface{ SetKeyValueMetadata(string, string) }, src *sourceReader) error {
	digest := src.digest()
	if src.expected != "" && src.expected != digest {
		return fmt.Errorf("input changed during conversion")
	}
	w.SetKeyValueMetadata("source.sha256", digest)
	w.SetKeyValueMetadata(sizeKey, strconv.FormatInt(src.size, 10))
	for k, v := range m {
		w.SetKeyValueMetadata(k, v)
	}
	return nil
}

// Only yearless syslog timestamps depend on the source modification time.
const referenceKey = "source.syslog_reference"

// skippedKey records how many lines or records the conversion dropped.
const skippedKey = "source.skipped"

// Only replace files identified as our own. Legacy files need explicit --force.
// For current files, skipped is the count recorded by the conversion.
func (m metadata) matches(path, digest string, reference time.Time) (current bool, skipped int64, err error) {
	f, err := os.Open(path)
	if err != nil {
		return false, 0, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return false, 0, err
	}
	pf, err := parquet.OpenFile(f, info.Size(), parquet.SkipPageIndex(true), parquet.SkipBloomFilters(true))
	if err != nil {
		return false, 0, fmt.Errorf("%s: cannot read Parquet footer (use --force to replace): %w", path, err)
	}
	name, _ := pf.Lookup("writer.name")
	stored, _ := pf.Lookup("source.sha256")
	if _, err := hex.DecodeString(stored); name != repository || len(stored) != sha256.Size*2 || err != nil {
		return false, 0, fmt.Errorf("%s: unrecognized output or missing SHA-256 (use --force to replace)", path)
	}
	for k, v := range m {
		if got, ok := pf.Lookup(k); !ok || got != v {
			return false, 0, nil
		}
	}
	if ref, ok := pf.Lookup(referenceKey); ok && ref != reference.UTC().Format(time.RFC3339Nano) {
		return false, 0, nil
	}
	value, _ := pf.Lookup(skippedKey)
	skipped, err = strconv.ParseInt(value, 10, 64)
	return stored == digest && err == nil, skipped, nil
}

func unchanged(path string, before os.FileInfo) bool {
	after, err := os.Lstat(path)
	return err == nil && os.SameFile(before, after) && before.Size() == after.Size() && before.ModTime().Equal(after.ModTime())
}
