package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
	// Appending to the same prefix updates in place without creating an archive.
	appended := textLine + textLine
	put(t, path, appended)
	if code, out, errOut := runMain(path); code != 0 || strings.Contains(out, "preserved") || len(read(t, path)) != 2 {
		t.Fatalf("append: exit=%d out=%q err=%q", code, out, errOut)
	}
	// Replacing with different content preserves the previous archive under its digest.
	const replaced = "2026-07-18 03:10:57 UTC::@:[2]:LOG:  rotated\n"
	put(t, path, replaced)
	archive := fmt.Sprintf("%s.%.6x%s", path, sha256.Sum256([]byte(appended)), outputSuffix)
	if code, out, errOut := runMain(path); code != 0 || !strings.Contains(out, "preserved previous output as "+archive) || len(read(t, path)) != 1 {
		t.Fatalf("replace: exit=%d out=%q err=%q", code, out, errOut)
	}
	verifyFooter(t, archive, []byte(appended))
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
	const other = "2026-07-18 03:10:57 UTC::@:[2]:LOG:  different\n"
	put(t, path, other)
	archive := fmt.Sprintf("%s.%.6x%s", path, sha256.Sum256([]byte(textLine)), outputSuffix)
	if code, out, msg := runMain(path); code != 0 || !strings.Contains(out, "preserved previous output as "+archive) || len(read(t, path)) != 1 {
		t.Fatalf("exit=%d out=%q err=%s", code, out, msg)
	}
	verifyFooter(t, archive, []byte(textLine))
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

func TestDirectorySyncFailureKeepsSource(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db.log.1")
	if err := os.WriteFile(path, []byte(textLine), 0600); err != nil {
		t.Fatal(err)
	}
	defer func() { syncDir = syncDirectory }()
	syncDir = func(string) error { return errors.New("delayed write failure") }
	var stdout, stderr strings.Builder
	if code := realMain([]string{"--remove-source", path}, &stdout, &stderr); code == 0 || !strings.Contains(stderr.String(), "delayed write failure") {
		t.Fatalf("exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != textLine {
		t.Fatal(string(got), err)
	}
}

func TestKeepReplacedAndArchiveCollisions(t *testing.T) {
	const first = "2026-07-18 03:10:56 UTC::@:[1]:LOG:  first\n"
	const second = "2026-07-18 03:10:57 UTC::@:[2]:LOG:  second\n"

	// --keep-replaced preserves replaced outputs even without --remove-source.
	path := filepath.Join(t.TempDir(), "db.log")
	put(t, path, first)
	if code, _, errOut := runMain("--keep-replaced", path); code != 0 {
		t.Fatal(errOut)
	}
	put(t, path, second)
	archive := fmt.Sprintf("%s.%.6x%s", path, sha256.Sum256([]byte(first)), outputSuffix)
	if code, out, errOut := runMain("--keep-replaced", path); code != 0 || !strings.Contains(out, "preserved previous output as "+archive) {
		t.Fatalf("exit=%d out=%q err=%q", code, out, errOut)
	}
	verifyFooter(t, archive, []byte(first))
	verifyFooter(t, path+outputSuffix, []byte(second))

	// Archive path collision must fail cleanly for both hard links and copy fallback.
	defer func() { link = os.Link }()
	for _, fallback := range []bool{false, true} {
		if fallback {
			link = func(string, string) error { return errors.ErrUnsupported }
		}
		p := filepath.Join(t.TempDir(), "db.log.1")
		put(t, p, first)
		if code, _, errOut := runMain("--remove-source", p); code != 0 {
			t.Fatal(errOut)
		}
		arch := fmt.Sprintf("%s.%.6x%s", p, sha256.Sum256([]byte(first)), outputSuffix)
		put(t, arch, "unrelated")
		put(t, p, second)
		if code, _, errOut := runMain("--remove-source", p); code != 1 || !strings.Contains(errOut, fs.ErrExist.Error()) {
			t.Fatalf("fallback=%v exit=%d err=%q", fallback, code, errOut)
		}
		if got, err := os.ReadFile(arch); err != nil || string(got) != "unrelated" {
			t.Fatalf("overwrote colliding archive: %q %v", got, err)
		}
		if !exists(p) {
			t.Fatal("removed source after archive collision")
		}
		verifyFooter(t, p+outputSuffix, []byte(first))
		if err := os.Remove(arch); err != nil {
			t.Fatal(err)
		}
		if code, _, errOut := runMain("--remove-source", p); code != 0 || exists(p) {
			t.Fatalf("fallback=%v retry exit=%d err=%q", fallback, code, errOut)
		}
		verifyFooter(t, arch, []byte(first))
		verifyFooter(t, p+outputSuffix, []byte(second))
	}

	// Sync failure after archive creation must keep original output and source.
	p := filepath.Join(t.TempDir(), "db.log.1")
	put(t, p, first)
	if code, _, errOut := runMain("--remove-source", p); code != 0 {
		t.Fatal(errOut)
	}
	put(t, p, second)
	defer func() { syncDir = syncDirectory }()
	syncDir = func(string) error { return errors.New("archive sync failed") }
	var stdout, stderr bytes.Buffer
	if code := realMain([]string{"--remove-source", p}, &stdout, &stderr); code != 1 || !strings.Contains(stderr.String(), "archive sync failed") {
		t.Fatalf("exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	verifyFooter(t, p+outputSuffix, []byte(first))
	if !exists(p) {
		t.Fatal("removed source after archive sync failure")
	}
}
