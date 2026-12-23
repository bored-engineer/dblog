package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/pierrec/lz4/v4"
	"github.com/ulikunitz/xz"
)

func runMain(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := realMain(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestRemoveSourceKeepsUnconvertedLines(t *testing.T) {
	const row = "2026-07-18 03:10:56.123 UTC,,,1,,s,1,,,,0,LOG,00000,ok\n"
	for name, data := range map[string]string{
		"db.log": textLine + strings.Repeat("Jul 18 03:10:56 host postgres[1]: ERROR:  lost\n", 5),
		"db.csv": row + "garbage,row\n",
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), name)
			put(t, path, data)
			// The second run finds the output current and must also keep it.
			for range 2 {
				code, out, errOut := runMain("--skip-invalid", "--remove-source", path)
				if code != 0 || !strings.Contains(out, "source kept, some lines were not converted") {
					t.Fatalf("exit=%d out=%q err=%q", code, out, errOut)
				}
				if b, _ := os.ReadFile(path); string(b) != data {
					t.Fatal("source was removed or changed")
				}
			}
			if rows := read(t, path); len(rows) != 1 {
				t.Fatalf("got %d rows", len(rows))
			}
		})
	}
}

func TestRemoveSourceKeepsChangedInput(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db.log.1")
	put(t, path, textLine)
	testHookPublished = func(string) { put(t, path, textLine+textLine) }
	t.Cleanup(func() { testHookPublished = nil })
	code, _, errOut := runMain("--remove-source", path)
	if code != 1 || !strings.Contains(errOut, "source kept: input changed") || !exists(path) {
		t.Fatalf("exit=%d err=%q", code, errOut)
	}
}

func TestRemoveSourceKeepsSymlink(t *testing.T) {
	dir := t.TempDir()
	put(t, filepath.Join(dir, "real.log"), textLine)
	path := filepath.Join(dir, "link.log")
	if err := os.Symlink("real.log", path); err != nil {
		t.Skip(err)
	}
	code, out, errOut := runMain("--remove-source", path)
	if code != 0 || !strings.Contains(out, "symbolic link") || !exists(path) || !exists(filepath.Join(dir, "real.log")) {
		t.Fatalf("exit=%d out=%q err=%q", code, out, errOut)
	}
}

func TestPublishWithoutHardLinks(t *testing.T) {
	link = func(string, string) error { return errors.ErrUnsupported }
	t.Cleanup(func() { link = os.Link })
	path := filepath.Join(t.TempDir(), "db.log")
	put(t, path, textLine)
	if code, _, errOut := runMain(path); code != 0 {
		t.Fatalf("exit=%d err=%q", code, errOut)
	}
	if rows := read(t, path); len(rows) != 1 {
		t.Fatalf("got %d rows", len(rows))
	}
	assertNoTemps(t, filepath.Dir(path))

	// An output that appears meanwhile is never replaced.
	other := filepath.Join(t.TempDir(), "db.log")
	put(t, other, textLine)
	testHookConverted = func(string) { put(t, other+".postgres.parquet", "someone else") }
	t.Cleanup(func() { testHookConverted = nil })
	for range 2 {
		if code, _, errOut := runMain(other); code != 1 || !strings.Contains(errOut, "output was created during conversion") {
			t.Fatalf("exit=%d err=%q", code, errOut)
		}
		if b, _ := os.ReadFile(other + ".postgres.parquet"); string(b) != "someone else" {
			t.Fatalf("replaced: %q", b)
		}
		os.Remove(other + ".postgres.parquet")
		link = os.Link
	}
}

func TestSameInputTwice(t *testing.T) {
	for _, args := range [][]string{{"--jobs=1"}, {"--jobs=4"}, {"--remove-source"}, {"--jobs=1", "--remove-source"}} {
		dir := t.TempDir()
		path := filepath.Join(dir, "db.log.1")
		put(t, path, textLine)
		full := append(append([]string(nil), args...), dir, path, path)
		if code, out, errOut := runMain(full...); code != 0 || strings.Count(out, "records)") != 1 {
			t.Errorf("%v: exit=%d out=%q err=%q", args, code, out, errOut)
		}
	}
}

func TestIgnoredFilesReported(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"db.log", "postgresql.log-20260718", "db.log.old", "notes.bak", ".hidden"} {
		put(t, filepath.Join(dir, name), textLine)
	}
	code, out, errOut := runMain(dir)
	if code != 0 || !strings.Contains(out, "ignored 1 files") || !strings.Contains(out, "notes.bak") || strings.Count(out, "records)") != 3 {
		t.Fatalf("exit=%d out=%q err=%q", code, out, errOut)
	}
}

func TestDryRun(t *testing.T) {
	dir, dst := t.TempDir(), filepath.Join(t.TempDir(), "out")
	path := filepath.Join(dir, "db.log")
	put(t, path, textLine)
	put(t, filepath.Join(dir, "notes.bak"), "x")
	code, out, errOut := runMain("--dry-run", "--remove-source", "-o", dst, dir)
	if code != 0 {
		t.Fatalf("exit=%d err=%q", code, errOut)
	}
	for _, want := range []string{
		path + " -> " + filepath.Join(dst, "db.log.postgres.parquet"),
		"ignored " + filepath.Join(dir, "notes.bak"),
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in %q", want, out)
		}
	}
	if exists(dst) || !exists(path) {
		t.Fatalf("dry-run modified filesystem")
	}
	if code, _, errOut := runMain("--dry-run", "--format", "text", "-"); code != 1 || !strings.Contains(errOut, "stdin") {
		t.Fatalf("dry-run stdin: exit=%d err=%q", code, errOut)
	}
}

func TestPrefixNeedsTimestamp(t *testing.T) {
	for prefix, want := range map[string]bool{
		"%m [%p] ": true, "[%p] %-20t ": true, "%n ": true, "%t%q%u ": true,
		"[%p] ": false, "%%m [%p] ": false, "%p %q%m ": false,
	} {
		if got := prefixHasTime(prefix); got != want {
			t.Errorf("%q: got %v, want %v", prefix, got, want)
		}
	}
	if code, _, errOut := runMain("--prefix", "[%p] ", "db.log"); code != 2 || !strings.Contains(errOut, "must include") {
		t.Fatalf("exit=%d err=%q", code, errOut)
	}
}

func TestVersionFlag(t *testing.T) {
	if code, out, _ := runMain("--version"); code != 0 || !strings.HasPrefix(out, "pglog2parquet ") {
		t.Fatalf("exit=%d out=%q", code, out)
	}
}

func TestSkipInvalidText(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db.log")
	bad := "2026-07-18 03:10:56.123 PDT [1] LOG:  b\n"
	put(t, path, textLine+bad)
	if code, out, errOut := runMain("--skip-invalid", path); code != 0 || !strings.Contains(out, "skipped 1 ") {
		t.Fatalf("exit=%d out=%q err=%q", code, out, errOut)
	}
	put(t, path, bad)
	if code, _, errOut := runMain("--skip-invalid", "--force", path); code != 1 || !strings.Contains(errOut, "--timezone") {
		t.Fatalf("exit=%d err=%q", code, errOut)
	}
}

func TestXZAndLZ4(t *testing.T) {
	dir := t.TempDir()
	var x, l bytes.Buffer
	// Two concatenated streams each, as appending compressors write.
	for i := range 2 {
		line := strings.Replace(textLine, "hello", fmt.Sprint("part", i), 1)
		xw, err := xz.NewWriter(&x)
		if err != nil {
			t.Fatal(err)
		}
		lw := lz4.NewWriter(&l)
		for _, w := range []interface {
			Write([]byte) (int, error)
			Close() error
		}{xw, lw} {
			if _, err := w.Write([]byte(line)); err != nil {
				t.Fatal(err)
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
		}
	}
	for name, data := range map[string]string{"db.log.xz": x.String(), "db.log.1.lz4": l.String()} {
		path := filepath.Join(dir, name)
		put(t, path, data)
		if code, _, errOut := runMain(path); code != 0 {
			t.Fatalf("%s: exit=%d err=%q", name, code, errOut)
		}
		if rows := read(t, path); len(rows) != 2 || rows[0].Message != "part0" || rows[1].Message != "part1" {
			t.Errorf("%s: %+v", name, rows)
		}
		cut := filepath.Join(dir, "cut-"+name)
		put(t, cut, data[:len(data)-5])
		if code, _, _ := runMain(cut); code != 1 || exists(cut+".postgres.parquet") {
			t.Errorf("%s: truncated input accepted", name)
		}
	}
}

func TestRemoveSourceChecksPublishedOutput(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db.log.1")
	put(t, path, textLine)
	testHookPublished = func(string) { put(t, path+".postgres.parquet", "replaced") }
	t.Cleanup(func() { testHookPublished = nil })
	code, _, errOut := runMain("--remove-source", path)
	if code != 1 || !strings.Contains(errOut, "source kept: output changed") || !exists(path) {
		t.Fatalf("exit=%d err=%q", code, errOut)
	}
}

func TestForcePreservesConcurrentOutput(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db.log")
	put(t, path, textLine)
	testHookConverted = func(string) { put(t, path+".postgres.parquet", "other") }
	t.Cleanup(func() { testHookConverted = nil })
	code, _, errOut := runMain("--force", "--remove-source", path)
	got, err := os.ReadFile(path + ".postgres.parquet")
	if code != 1 || err != nil || string(got) != "other" || !exists(path) {
		t.Fatalf("exit=%d err=%q output=%q", code, errOut, got)
	}
}

func TestRemovalRebuildsAndProtectsArchive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db.log.1")
	dst := path + ".postgres.parquet"
	put(t, path, textLine)
	if code, _, errOut := runMain(path); code != 0 {
		t.Fatal(errOut)
	}
	// Damage a data page while keeping both magic numbers and the footer.
	f, err := os.OpenFile(dst, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.WriteAt(make([]byte, 32), 4); err != nil {
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runMain("--remove-source", path); code != 0 || exists(path) {
		t.Fatalf("exit=%d err=%q", code, errOut)
	}
	if rows := read(t, path); len(rows) != 1 || rows[0].Message != "hello" {
		t.Fatalf("%+v", rows)
	}
	put(t, path, textLine+textLine)
	for _, args := range [][]string{{path}, {"--remove-source", path}} {
		if code, _, errOut := runMain(args...); code != 1 || !strings.Contains(errOut, "--force") || !exists(path) || len(read(t, path)) != 1 {
			t.Fatalf("exit=%d err=%q", code, errOut)
		}
	}
	if code, _, errOut := runMain("--force", path); code != 0 || len(read(t, path)) != 2 {
		t.Fatalf("exit=%d err=%q", code, errOut)
	}
}

func TestArchiveProtectionSurvivesRebuild(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db.log.1")
	put(t, path, textLine)
	if code, _, msg := runMain("--remove-source", path); code != 0 {
		t.Fatal(msg)
	}
	put(t, path, textLine)
	if code, _, msg := runMain("--keep-message", path); code != 0 {
		t.Fatal(msg)
	}
	put(t, path, textLine+textLine)
	if code, _, msg := runMain(path); code != 1 || !strings.Contains(msg, "--force") || len(read(t, path)) != 1 {
		t.Fatalf("exit=%d err=%s", code, msg)
	}
}

func TestArchiveRejectsPartialRebuild(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db.log.1")
	const input = textLine + "2026-07-18 03:10:56 UTC [2] LOG:  second\n"
	put(t, path, input)
	if code, _, msg := runMain("--remove-source", path); code != 0 {
		t.Fatal(msg)
	}
	put(t, path, input)
	// A different prefix recognizes only the second line of the same file.
	code, _, msg := runMain("--prefix", "%t [%p] ", "--skip-invalid", path)
	if code != 1 || !strings.Contains(msg, "complete archive") || len(read(t, path)) != 2 || !exists(path) {
		t.Fatalf("exit=%d err=%s", code, msg)
	}
	assertNoTemps(t, filepath.Dir(path))
}

// The decoder reads a file cut between two blocks or just after a stream
// header as complete, which would let --remove-source delete it.
func TestXZTruncatedAtBoundary(t *testing.T) {
	var x bytes.Buffer
	cfg := xz.WriterConfig{BlockSize: int64(len(textLine))}
	w, err := cfg.NewWriter(&x)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(strings.Repeat(textLine, 3))); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	full := x.Bytes()
	decode := func(data []byte) (string, error) {
		r, done, err := decompress("db.log.xz", iotest.OneByteReader(bytes.NewReader(data)))
		if err != nil {
			return "", err
		}
		defer done()
		out, err := io.ReadAll(r)
		return string(out), err
	}
	for cut := 6; cut < len(full); cut++ {
		if _, err := decode(full[:cut]); err == nil {
			t.Errorf("accepted %d of %d bytes", cut, len(full))
		}
		if _, err := decode(append(bytes.Clone(full), full[:cut]...)); err == nil {
			t.Errorf("accepted %d of %d bytes in a second stream", cut, len(full))
		}
	}
	padded := append(append(bytes.Clone(full), make([]byte, 8)...), full...)
	if out, err := decode(append(padded, make([]byte, 4)...)); err != nil || out != strings.Repeat(textLine, 6) {
		t.Errorf("padded streams: %d bytes, err=%v", len(out), err)
	}
}
