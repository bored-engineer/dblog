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
	// Snapshot the digest at the previous source length during conversion.
	protected      bool
	previousDigest string
	prefixSize     int64
	prefixDigest   string
}

func (r *sourceReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := r.file.Read(p)
	if remaining := r.prefixSize - r.size; remaining > 0 && remaining <= int64(n) {
		r.sum.Write(p[:remaining])
		r.prefixDigest = r.digest()
		r.sum.Write(p[remaining:n])
	} else {
		r.sum.Write(p[:n])
	}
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
	if src.protected && src.containsPrevious() {
		m[removeSourceKey] = "true"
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

const repairedKey = "source.repaired"

// readFooter reads provenance once for both cache and preservation decisions.
// Only --force may replace an unrecognized output.
func readFooter(path string, force bool) (metadata, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	pf, err := parquet.OpenFile(f, info.Size(), parquet.SkipPageIndex(true), parquet.SkipBloomFilters(true))
	if err != nil {
		if force {
			return nil, nil
		}
		return nil, fmt.Errorf("%s: cannot read Parquet footer (use --force to replace): %w", path, err)
	}
	previous := make(metadata)
	for _, kv := range pf.Metadata().KeyValueMetadata {
		previous[kv.Key] = kv.Value
	}
	name, stored := previous["writer.name"], previous["source.sha256"]
	if _, err := hex.DecodeString(stored); name != repository || len(stored) != sha256.Size*2 || err != nil {
		if force {
			return nil, nil
		}
		return nil, fmt.Errorf("%s: unrecognized output or missing SHA-256 (use --force to replace)", path)
	}

	return previous, nil
}

func (m metadata) matches(previous metadata, digest string, reference time.Time) (current bool, skipped, repaired int64) {
	for k, v := range m {
		if got, ok := previous[k]; !ok || got != v {
			return false, 0, 0
		}
	}
	if ref, ok := previous[referenceKey]; ok && ref != reference.UTC().Format(time.RFC3339Nano) {
		return false, 0, 0
	}
	skipped, err := strconv.ParseInt(previous[skippedKey], 10, 64)
	if err != nil {
		return false, 0, 0
	}
	if v := previous[repairedKey]; v != "" {
		repaired, err = strconv.ParseInt(v, 10, 64)
		if err != nil {
			return false, 0, 0
		}
	}
	return previous["source.sha256"] == digest, skipped, repaired
}

func unchanged(path string, before os.FileInfo) bool {
	after, err := os.Lstat(path)
	return err == nil && os.SameFile(before, after) && before.Size() == after.Size() && before.ModTime().Equal(after.ModTime())
}
