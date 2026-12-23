package pgconvert

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/bored-engineer/dblog/internal/logfile"
	"github.com/bored-engineer/dblog/postgres"
	pgparquet "github.com/bored-engineer/dblog/postgres/parquet"
	kzstd "github.com/klauspost/compress/zstd"
	"github.com/parquet-go/parquet-go"
)

const textLine = "2026-07-18 03:10:56 UTC::@:[1]:LOG:  hello\n"

func runOutput(t *testing.T, paths []string, format string, force bool) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := run(context.Background(), paths, options{format: format, force: force}, &out)
	return out.String(), err
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func TestDetect(t *testing.T) {
	for name, want := range map[string]string{
		"db.csv":              "csv",
		"DB.CSVLOG":           "csv",
		"db.csv.gz":           "csv",
		"postgresql.csv.1.gz": "csv", "db.jsonlog.2026-07-01.zst": "json",
		"db.csv.zst":                       "csv",
		"db.json":                          "json",
		"db.jsonlog.bz2":                   "json",
		"db.jsonl":                         "json",
		"db.log":                           "text",
		"db.txt.gz":                        "text",
		"postgresql.log.2026-07-18-03":     "text",
		"postgresql.log.2026-07-18-03.gz":  "text",
		"postgresql.log.2026-07-18-03.zst": "text",
		"db.csv.postgres.parquet":          "",
		"db.zip":                           "",
		"db.log.xz":                        "text",
		"db.log.1.lz4":                     "text",
		"postgresql.log-20260718":          "text",
		"db.csv-20260718-1784344256.gz":    "csv",
		"postgresql-2026-07-18_031056.log": "text",
		"backup-20260718":                  "",
		"db.gz":                            "",
		"db.log.gz.gz":                     "",
		"readme":                           "",
	} {
		if got := detect(filepath.Join("dir", name)); got != want {
			t.Errorf("detect(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestFormatFlags(t *testing.T) {
	for _, f := range []string{"auto", "text", "csv", "json"} {
		if !validFormat(f) {
			t.Errorf("rejected %q", f)
		}
	}
	if validFormat("parquet") {
		t.Error("accepted parquet")
	}

	dir := t.TempDir()
	csvAsLog := filepath.Join(dir, "export.log")
	put(t, csvAsLog, "2026-07-18 03:10:56 UTC,alice,db,123,,,,,,,,LOG,00000,hello\n")
	if _, err := runOutput(t, []string{dir}, "auto", false); err == nil {
		t.Fatal("parsed CSV as text")
	}
	if _, err := runOutput(t, []string{csvAsLog}, "csv", true); err != nil {
		t.Fatal(err)
	}
	if r := read(t, csvAsLog); len(r) != 1 || r[0].User != "alice" {
		t.Fatal(r)
	}

	unknown := filepath.Join(dir, "capture")
	put(t, unknown, textLine)
	if _, err := runOutput(t, []string{unknown}, "auto", false); err == nil || !strings.Contains(err.Error(), "specify --format") {
		t.Fatalf("got %v", err)
	}
	if _, err := runOutput(t, []string{unknown}, "text", false); err != nil {
		t.Fatal(err)
	}

	if _, err := runOutput(t, []string{filepath.Join(dir, "missing.log")}, "auto", false); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("got %v", err)
	}
	empty := t.TempDir()
	if _, err := runOutput(t, []string{empty}, "auto", false); err == nil || err.Error() != "no matching log files" {
		t.Fatalf("got %v", err)
	}
}

func TestSymlinks(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	if err := os.Mkdir(real, 0700); err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(real, "a.log"), textLine)
	link := filepath.Join(dir, "link.log")
	if err := os.Symlink(filepath.Join(real, "a.log"), link); err != nil {
		t.Skip("symlinks unsupported:", err)
	}
	out, err := runOutput(t, []string{link}, "auto", false)
	if err != nil {
		t.Fatal(err)
	}
	if !exists(link+".postgres.parquet") || exists(filepath.Join(real, "a.log.postgres.parquet")) {
		t.Fatalf("outputs not written beside the link: %s", out)
	}

	dirLink := filepath.Join(dir, "logs")
	if err := os.Symlink(real, dirLink); err != nil {
		t.Fatal(err)
	}
	out, err = runOutput(t, []string{dirLink}, "auto", false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, filepath.Join(dirLink, "a.log.postgres.parquet")) || !exists(filepath.Join(real, "a.log.postgres.parquet")) {
		t.Fatalf("symlinked directory not walked: %s", out)
	}

	// Symlinks found inside a directory are still skipped.
	if err := os.Symlink(filepath.Join(real, "a.log"), filepath.Join(real, "b.log")); err != nil {
		t.Fatal(err)
	}
	if out, err := runOutput(t, []string{real}, "auto", true); err != nil || !strings.Contains(out, "symbolic link") {
		t.Fatal(out, err)
	}
	if exists(filepath.Join(real, "b.log.postgres.parquet")) {
		t.Fatal("followed a symlink during a directory walk")
	}
}

func TestUnreadableDirectoryDoesNotStopWalk(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("permissions are not enforced")
	}
	dir := t.TempDir()
	for _, sub := range []string{"a-locked", "b-ok"} {
		if err := os.Mkdir(filepath.Join(dir, sub), 0700); err != nil {
			t.Fatal(err)
		}
	}
	put(t, filepath.Join(dir, "b-ok", "x.log"), textLine)
	put(t, filepath.Join(dir, "z.log"), textLine)
	locked := filepath.Join(dir, "a-locked")
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(locked, 0700) })

	_, err := runOutput(t, []string{dir}, "auto", false)
	if err == nil || !strings.Contains(err.Error(), "a-locked") {
		t.Fatalf("got %v", err)
	}
	for _, p := range []string{filepath.Join(dir, "b-ok", "x.log"), filepath.Join(dir, "z.log")} {
		if !exists(p + ".postgres.parquet") {
			t.Errorf("%s not converted", p)
		}
	}
}

func TestCompression(t *testing.T) {
	dir := t.TempDir()

	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	io.WriteString(w, textLine)
	w.Close()
	put(t, filepath.Join(dir, "gzip-without-suffix.log"), gz.String())
	put(t, filepath.Join(dir, "truncated.log.gz"), gz.String()[:gz.Len()-6])
	put(t, filepath.Join(dir, "plain.log.gz"), textLine)

	enc, err := kzstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(dir, "z.log.zst"), string(enc.EncodeAll([]byte(textLine), nil)))
	enc.Close()

	bz, err := hex.DecodeString("425a683931415926535985ce25270000075f80001040027bd04884860a162040102000228c91e8d35183486d429a3401a0003c44a710431919029d1d1ea4256ec6c5ab82a82eae281eeda0cdf8bb9229c284842e712938")
	if err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(dir, "b.log.bz2"), string(bz))

	_, err = runOutput(t, []string{dir}, "auto", false)
	if err == nil || !strings.Contains(err.Error(), "truncated.log.gz") || !strings.Contains(err.Error(), "plain.log.gz: file name ends in .gz but the contents are not gz-compressed") {
		t.Fatalf("got %v", err)
	}
	for name, want := range map[string]string{"gzip-without-suffix.log": "hello", "z.log.zst": "hello", "b.log.bz2": "bzipped"} {
		if r := read(t, filepath.Join(dir, name)); len(r) != 1 || r[0].Message != want {
			t.Errorf("%s: got %+v", name, r)
		}
	}
	for _, name := range []string{"truncated.log.gz", "plain.log.gz"} {
		if exists(filepath.Join(dir, name+".postgres.parquet")) {
			t.Errorf("%s produced output", name)
		}
	}
}

func TestInputChangedDuringConversion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db.log")
	put(t, path, textLine)
	testHookConverted = func(string) {
		f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		f.WriteString(textLine)
		f.Close()
	}
	t.Cleanup(func() { testHookConverted = nil })
	if _, err := runOutput(t, []string{path}, "auto", false); err == nil || !strings.Contains(err.Error(), "input changed during conversion") {
		t.Fatalf("got %v", err)
	}
	assertNoTemps(t, filepath.Dir(path))
	if exists(path + ".postgres.parquet") {
		t.Fatal("published output for a changed input")
	}
}

func TestForceDetectsReplacedOutput(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db.log")
	put(t, path, textLine)
	put(t, path+".postgres.parquet", "previous")
	testHookConverted = func(string) {
		os.Remove(path + ".postgres.parquet")
		put(t, path+".postgres.parquet", "someone else")
	}
	t.Cleanup(func() { testHookConverted = nil })
	if _, err := runOutput(t, []string{path}, "auto", true); err == nil || !strings.Contains(err.Error(), "output changed during conversion") {
		t.Fatalf("got %v", err)
	}
	if b, _ := os.ReadFile(path + ".postgres.parquet"); string(b) != "someone else" {
		t.Fatalf("overwrote a replaced output: %q", b)
	}
	assertNoTemps(t, filepath.Dir(path))
}

func TestInterrupted(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "db.log")
	put(t, path, strings.Repeat(textLine, 5000))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := run(ctx, []string{dir}, options{format: "auto", force: false}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "interrupted") {
		t.Fatalf("got %v", err)
	}
	if exists(path + ".postgres.parquet") {
		t.Fatal("published output after interruption")
	}
	assertNoTemps(t, dir)

	// Cancellation during a conversion removes its temporary files.
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	testHookConverted = func(string) { cancel() }
	t.Cleanup(func() { testHookConverted = nil })
	if err := run(ctx, []string{path}, options{format: "auto", force: false}, io.Discard); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
	if exists(path + ".postgres.parquet") {
		t.Fatal("published output after interruption")
	}
	assertNoTemps(t, dir)
}

func assertNoTemps(t *testing.T, dir string) {
	t.Helper()
	matches, _ := filepath.Glob(filepath.Join(dir, logfile.TempPrefix+"*"))
	if len(matches) != 0 {
		t.Fatalf("left temporary files: %v", matches)
	}
}

func TestSkippedLinesReported(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "db.log")
	put(t, path, "noise\n"+textLine+"TRAP: oops\n")
	out, err := runOutput(t, []string{path}, "auto", false)
	if err != nil || !strings.Contains(out, "skipped 2 unrecognized lines") {
		t.Fatalf("got %q, %v", out, err)
	}

	unsupported := filepath.Join(dir, "other.log")
	put(t, unsupported, "2026-07-18 03:10:56.000 UTC [1] app=client LOG:  unsupported prefix\n")
	if _, err := runOutput(t, []string{unsupported}, "auto", false); err == nil || !strings.Contains(err.Error(), "check that log_line_prefix is supported") {
		t.Fatalf("got %v", err)
	}

	zone := filepath.Join(dir, "zone.log")
	put(t, zone, "2026-07-18 03:10:56.000 PST [1] LOG:  hi\n")
	var zerr *postgres.UnsupportedZoneError
	if _, err := runOutput(t, []string{zone}, "auto", false); !errors.As(err, &zerr) {
		t.Fatalf("got %v", err)
	}
}

func TestMakeRowRanges(t *testing.T) {
	ts := postgres.Entry{Timestamp: time.Date(2026, 7, 18, 3, 10, 56, 0, time.UTC)}
	testCases := []struct {
		name  string
		entry func(e *postgres.Entry)
		want  string
	}{
		{"missing timestamp", func(e *postgres.Entry) { *e = postgres.Entry{} }, "missing log timestamp"},
		{"negative pid", func(e *postgres.Entry) { e.Pid = -1 }, "pid -1"},
		{"negative leader pid", func(e *postgres.Entry) { e.LeaderPid = -1 }, "leader_pid -1"},
		{"cursor position", func(e *postgres.Entry) { e.CursorPosition = -2 }, "cursor_position"},
		{"internal position", func(e *postgres.Entry) { e.InternalPosition = -3 }, "internal_position"},
		{"file line", func(e *postgres.Entry) { e.FileLineNum = -4 }, "file_line_num"},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			e := ts
			tc.entry(&e)
			if _, _, err := pgparquet.NewRow(e, "db.log", 1, pgparquet.Options{}); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
	e := ts
	e.Pid, e.RemotePort, e.TXID = math.MaxInt32, math.MaxUint16, math.MaxUint32
	if _, _, err := pgparquet.NewRow(e, "db.log", 1, pgparquet.Options{}); err != nil {
		t.Fatal(err)
	}
}

func TestRowGroupFlush(t *testing.T) {
	old := flushBytes
	flushBytes = 1
	t.Cleanup(func() { flushBytes = old })
	path := filepath.Join(t.TempDir(), "db.log")
	var b strings.Builder
	const n = 1000
	for i := range n {
		fmt.Fprintf(&b, "2026-07-18 03:10:56 UTC::@:[1]:LOG:  message %d\n", i)
	}
	put(t, path, b.String())
	if _, err := runOutput(t, []string{path}, "auto", false); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path + ".postgres.parquet")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	info, _ := f.Stat()
	pf, err := parquet.OpenFile(f, info.Size())
	if err != nil {
		t.Fatal(err)
	}
	if len(pf.RowGroups()) < 2 {
		t.Fatalf("got %d row groups, want several", len(pf.RowGroups()))
	}
	rows := read(t, path)
	if len(rows) != n || rows[n-1].Message != fmt.Sprintf("message %d", n-1) {
		t.Fatalf("got %d rows", len(rows))
	}
}

// TestRealLogs converts the real PostgreSQL 18 captures in
// ../../postgres/testdata/pg18 and checks that each format yields the same rows.
func TestRealLogs(t *testing.T) {
	src := filepath.Join("..", "..", "postgres", "testdata", "pg18")
	dirs, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, d := range dirs {
		if !d.IsDir() {
			continue
		}
		n++
		t.Run(d.Name(), func(t *testing.T) {
			dir := t.TempDir()
			for _, ext := range []string{"log", "csv", "json"} {
				b, err := os.ReadFile(filepath.Join(src, d.Name(), "postgresql."+ext))
				if err != nil {
					t.Fatal(err)
				}
				put(t, filepath.Join(dir, "postgresql."+ext), string(b))
			}
			out, err := runOutput(t, []string{dir}, "auto", false)
			if err != nil || strings.Contains(out, "unrecognized") {
				t.Fatalf("%v\n%s", err, out)
			}
			// The edge capture has a SQL_ASCII database's Latin-1 bytes in
			// every format, and backtraces in the stderr log.
			if repaired := strings.Count(out, "replaced malformed Unicode with U+FFFD"); (d.Name() == "edge") != (repaired == 3) {
				t.Errorf("%d files reported repairs:\n%s", repaired, out)
			}
			if d.Name() == "edge" {
				backtraces := 0
				for _, r := range read(t, filepath.Join(dir, "postgresql.log")) {
					if strings.Contains(r.Backtrace, "int4div") {
						backtraces++
					}
				}
				if backtraces == 0 {
					t.Error("no backtrace column values")
				}
			}
			csvRows := read(t, filepath.Join(dir, "postgresql.csv"))
			if strings.HasPrefix(d.Name(), "pgaudit") {
				auditCount := 0
				for _, r := range csvRows {
					if r.PGAudit != nil {
						auditCount++
					}
				}
				if auditCount < 30 {
					t.Fatalf("got %d pgaudit rows, want >= 30", auditCount)
				}
			}
			for _, ext := range []string{"log", "json"} {
				rows := read(t, filepath.Join(dir, "postgresql."+ext))
				if len(rows) != len(csvRows) {
					t.Fatalf("%s: %d rows, csv has %d", ext, len(rows), len(csvRows))
				}
				for i := range rows {
					// Without %e or verbose errors, stderr has no SQLSTATE.
					stateCodeDiffers := rows[i].StateCode != csvRows[i].StateCode && (ext == "json" || rows[i].StateCode != "")
					if rows[i].Message != csvRows[i].Message || rows[i].Statement != csvRows[i].Statement || rows[i].Detail != csvRows[i].Detail || stateCodeDiffers {
						t.Errorf("%s row %d:\n%+v\ncsv:\n%+v", ext, i, rows[i], csvRows[i])
					}
					if (rows[i].PGAudit == nil) != (csvRows[i].PGAudit == nil) {
						t.Errorf("%s row %d pgaudit presence mismatch", ext, i)
					} else if a, c := rows[i].PGAudit, csvRows[i].PGAudit; a != nil {
						if a.Statement != c.Statement || a.Parameter != c.Parameter || a.Class != c.Class || a.StatementID != c.StatementID || (a.Rows == nil) != (c.Rows == nil) {
							t.Errorf("%s pgaudit row %d:\n%+v\ncsv:\n%+v", ext, i, a, c)
						}
					}
				}
			}
		})
	}
	if n == 0 {
		t.Fatal("no fixtures found")
	}
}

func TestRepairUTF8(t *testing.T) {
	ts := time.Date(2026, 7, 18, 3, 10, 56, 0, time.UTC)
	r, repaired, err := pgparquet.NewRow(postgres.Entry{Timestamp: ts, Message: "caf\xe9 \xff\xfe ok", Statement: "fine é", Backtrace: "\x80"}, "db.log", 1, pgparquet.Options{})
	if err != nil || !repaired {
		t.Fatalf("repaired=%v err=%v", repaired, err)
	}
	if r.Message != "caf\uFFFD \uFFFD ok" || r.Statement != "fine é" || r.Backtrace != "\uFFFD" {
		t.Fatalf("got %+v", r)
	}
	if _, repaired, err := pgparquet.NewRow(postgres.Entry{Timestamp: ts, Message: r.Message, Statement: r.Statement, Backtrace: r.Backtrace}, "db.log", 1, pgparquet.Options{}); err != nil || repaired {
		t.Fatalf("valid UTF-8 reported: repaired=%v err=%v", repaired, err)
	}
}

func TestLargeRowsFlushEarly(t *testing.T) {
	old := flushBytes
	flushBytes = 1
	t.Cleanup(func() { flushBytes = old })
	path := filepath.Join(t.TempDir(), "db.log")
	line := strings.Replace(textLine, "hello", strings.Repeat("x", 1<<20), 1)
	put(t, path, strings.Repeat(line, 4))
	if code, _, msg := runMain(path); code != 0 {
		t.Fatal(msg)
	}
	f, err := os.Open(path + ".postgres.parquet")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	pf, err := parquet.OpenFile(f, info.Size())
	if err != nil {
		t.Fatal(err)
	}
	if pf.NumRows() != 4 || len(pf.RowGroups()) < 2 {
		t.Fatalf("got %d rows in %d groups", pf.NumRows(), len(pf.RowGroups()))
	}
}

func TestRemoveSourceKeepsActiveLogs(t *testing.T) {
	dir := t.TempDir()
	active := filepath.Join(dir, "postgresql-2026-07-18.log")
	put(t, active, textLine)
	for _, suffix := range []string{".old", ".1", "-20260718"} {
		put(t, active+suffix, textLine)
	}
	for range 2 {
		code, out, errOut := runMain("--remove-source", dir)
		if code != 0 || !strings.Contains(out, "--remove-active") || !exists(active) || len(read(t, active)) != 1 {
			t.Fatal(code, out, errOut)
		}
		for _, suffix := range []string{".old", ".1", "-20260718"} {
			if exists(active + suffix) {
				t.Fatal("kept rotated file", suffix)
			}
		}
	}
	if code, out, errOut := runMain("--remove-source", "--remove-active", active); code != 0 || exists(active) {
		t.Fatal(code, out, errOut)
	}
}

func TestCancelAfterPublication(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db.log.1")
	put(t, path, textLine)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	testHookPublished = func(string) { cancel() }
	defer func() { testHookPublished = nil }()
	err := run(ctx, []string{path}, options{format: "auto", removeSource: true}, io.Discard)
	if !errors.Is(err, context.Canceled) || !exists(path) || !exists(path+".postgres.parquet") {
		t.Fatal(err)
	}
}
