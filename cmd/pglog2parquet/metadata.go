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

	"github.com/parquet-go/parquet-go"
)

const repository = "pglog"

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
	size     int64
	expected string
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
	r.prefixDigest = ""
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
		m[archiveKey] = "true"
	}
	w.SetKeyValueMetadata("source.sha256", digest)
	w.SetKeyValueMetadata(sizeKey, strconv.FormatInt(src.size, 10))
	for k, v := range m {
		w.SetKeyValueMetadata(k, v)
	}
	return nil
}

// archiveKey marks outputs that may be the only remaining copy of a log.
const archiveKey = "source.removal_requested"

// droppedKey records how many lines or records are missing from the output.
const droppedKey = "source.dropped"

// repairedKey records how many records had malformed Unicode replaced.
const repairedKey = "source.repaired"

// loss holds what an output's footer says is missing from it.
type loss struct{ dropped, repaired string }

// reason explains why the source must be kept, or is empty if the output
// holds all of it.
func (l loss) reason() string {
	switch {
	case l.dropped != "0":
		return "some lines were not converted"
	case l.repaired != "0":
		return "malformed Unicode was replaced in the output"
	}
	return ""
}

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

// matches reports whether previous was produced from the same digest and flags.
// lost describes the existing output even when conversion flags differ.
func (m metadata) matches(previous metadata, digest string) (match bool, lost loss) {
	lost = loss{
		dropped:  previous[droppedKey],
		repaired: previous[repairedKey],
	}
	for k, v := range m {
		if got, ok := previous[k]; !ok || got != v {
			return false, lost
		}
	}
	if previous["source.prefix"] != m["source.prefix"] {
		return false, lost
	}
	return previous["source.sha256"] == digest, lost
}

func unchanged(path string, before os.FileInfo) bool {
	after, err := os.Lstat(path)
	return err == nil && os.SameFile(before, after) && before.Size() == after.Size() && before.ModTime().Equal(after.ModTime())
}
