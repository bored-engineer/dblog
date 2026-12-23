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

// Only replace files identified as our own. Legacy files need explicit --force.
// Carry archive protection forward in m when rebuilding the same source.
// lost describes the existing output even when conversion flags differ.
func (m metadata) matches(path, digest string) (match bool, lost loss, err error) {
	f, err := os.Open(path)
	if err != nil {
		return false, loss{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return false, loss{}, err
	}
	pf, err := parquet.OpenFile(f, info.Size(), parquet.SkipPageIndex(true), parquet.SkipBloomFilters(true))
	if err != nil {
		return false, loss{}, fmt.Errorf("%s: cannot read Parquet footer (use --force to replace): %w", path, err)
	}
	name, _ := pf.Lookup("writer.name")
	stored, _ := pf.Lookup("source.sha256")
	if _, err := hex.DecodeString(stored); name != repository || len(stored) != sha256.Size*2 || err != nil {
		return false, loss{}, fmt.Errorf("%s: unrecognized output or missing SHA-256 (use --force to replace)", path)
	}
	if archive, _ := pf.Lookup(archiveKey); archive == "true" {
		if stored != digest {
			return false, loss{}, fmt.Errorf("%s: previous source may have been removed; choose another --out or use --force to replace", path)
		}
		// Preserve protection when a flag or writer version changes and
		// we rebuild the same archive without --remove-source.
		m[archiveKey] = archive
	}
	lost.dropped, _ = pf.Lookup(droppedKey)
	lost.repaired, _ = pf.Lookup(repairedKey)
	for k, v := range m {
		if got, ok := pf.Lookup(k); !ok || got != v {
			return false, lost, nil
		}
	}
	if got, _ := pf.Lookup("source.prefix"); got != m["source.prefix"] {
		return false, lost, nil
	}
	return stored == digest, lost, nil
}

func unchanged(path string, before os.FileInfo) bool {
	after, err := os.Lstat(path)
	return err == nil && os.SameFile(before, after) && before.Size() == after.Size() && before.ModTime().Equal(after.ModTime())
}
