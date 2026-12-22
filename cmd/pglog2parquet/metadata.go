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
	expected string
}

func (r *sourceReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := r.file.Read(p)
	r.sum.Write(p[:n])
	return n, err
}

func (r *sourceReader) digest() string { return hex.EncodeToString(r.sum.Sum(nil)) }

func (r *sourceReader) preflight() error {
	if _, err := io.Copy(io.Discard, r); err != nil {
		return err
	}
	r.expected = r.digest()
	r.sum.Reset()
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

// droppedKey records how many lines or records are missing from the output.
const droppedKey = "source.dropped"

// Only replace files identified as our own. Legacy files need explicit --force.
// complete reports whether the existing output holds the whole source.
func (m metadata) matches(path, digest string) (match, complete bool, err error) {
	f, err := os.Open(path)
	if err != nil {
		return false, false, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return false, false, err
	}
	pf, err := parquet.OpenFile(f, info.Size(), parquet.SkipPageIndex(true), parquet.SkipBloomFilters(true))
	if err != nil {
		return false, false, fmt.Errorf("%s: cannot read Parquet footer (use --force to replace): %w", path, err)
	}
	name, _ := pf.Lookup("writer.name")
	stored, _ := pf.Lookup("source.sha256")
	if _, err := hex.DecodeString(stored); name != repository || len(stored) != sha256.Size*2 || err != nil {
		return false, false, fmt.Errorf("%s: unrecognized output or missing SHA-256 (use --force to replace)", path)
	}
	for k, v := range m {
		if got, ok := pf.Lookup(k); !ok || got != v {
			return false, false, nil
		}
	}
	if got, _ := pf.Lookup("source.prefix"); got != m["source.prefix"] {
		return false, false, nil
	}
	dropped, _ := pf.Lookup(droppedKey)
	return stored == digest, dropped == "0", nil
}

func unchanged(path string, before os.FileInfo) bool {
	after, err := os.Lstat(path)
	return err == nil && os.SameFile(before, after) && before.Size() == after.Size() && before.ModTime().Equal(after.ModTime())
}
