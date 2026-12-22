package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	mysqlparquet "github.com/bored-engineer/mysqllog/parquet"
	"github.com/parquet-go/parquet-go"
)

func errorRecord(message string) string {
	return "2026-01-01T00:00:00Z 1 [Note] [MY-000001] [Server] " + message + "\n"
}

// messages returns every message across the Parquet files in dir.
func messages(t *testing.T, dir string) string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(dir, "*.parquet"))
	if err != nil {
		t.Fatal(err)
	}
	var all []string
	for _, path := range paths {
		rows, err := parquet.ReadFile[mysqlparquet.ErrorRow](path)
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range rows {
			all = append(all, row.Message)
		}
	}
	return strings.Join(all, " ")
}

func convertOK(t *testing.T, path string, o options) string {
	t.Helper()
	var out bytes.Buffer
	if err := run([]string{path}, o, &out); err != nil {
		t.Fatal(err, out.String())
	}
	return out.String()
}

func TestReplacedOutputsArePreserved(t *testing.T) {
	for name, o := range map[string]options{
		"remove-source": {format: "auto", removeSource: true},
		"keep-replaced": {format: "auto", keepReplaced: true},
		"forced":        {format: "auto", removeSource: true, force: true},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			log := filepath.Join(dir, "error.log.1")
			for _, generation := range []string{"first", "second", "third"} {
				writeFile(t, log, errorRecord(generation))
				convertOK(t, dir, o)
			}
			got := messages(t, dir)
			for _, want := range []string{"first", "second", "third"} {
				if strings.Count(got, want) != 1 {
					t.Fatalf("messages %q", got)
				}
			}
		})
	}
}

// A source that only grew, or a changed flag, replaces the output in place.
func TestGrownSourceReplacesOutput(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "error.log")
	o := options{format: "auto", keepReplaced: true}
	writeFile(t, log, errorRecord("first"))
	convertOK(t, dir, o)
	writeFile(t, log, errorRecord("first")+errorRecord("second"))
	convertOK(t, dir, o)
	o.keepRaw = true
	convertOK(t, dir, o)
	if got := names(t, dir); len(got) != 2 {
		t.Fatal(got)
	}
	// By default, outputs mirror rotated files.
	writeFile(t, log, errorRecord("other"))
	convertOK(t, dir, options{format: "auto"})
	if got := messages(t, dir); got != "other" {
		t.Fatal(got)
	}
}

// An output whose conversion asked for removal is the only copy, whatever the
// flags of the next run.
func TestRemovalIsRemembered(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "error.log.1")
	writeFile(t, log, errorRecord("first"))
	// Converted before removal was asked for.
	convertOK(t, dir, options{format: "auto"})
	convertOK(t, dir, options{format: "auto", removeSource: true})
	writeFile(t, log, errorRecord("second"))
	out := convertOK(t, dir, options{format: "auto"})
	if got := messages(t, dir); !strings.Contains(got, "first") || !strings.Contains(out, "preserved previous output") {
		t.Fatal(got, out)
	}
}

func TestRemoveSourceKeepsActiveLog(t *testing.T) {
	dir := t.TempDir()
	active := filepath.Join(dir, "error.log")
	writeFile(t, active, errorRecord("x"))
	for range 2 { // Converting, then already current.
		out := convertOK(t, dir, options{format: "auto", removeSource: true})
		if _, err := os.Stat(active); err != nil || !strings.Contains(out, "may still be in use") {
			t.Fatal(err, out)
		}
	}
	convertOK(t, dir, options{format: "auto", removeSource: true, removeActive: true})
	if _, err := os.Stat(active); !os.IsNotExist(err) {
		t.Fatal("active log not removed with --remove-active", err)
	}
	for path, want := range map[string]bool{
		"error.log": true, "audit.json": true, "host-slow.log": true,
		"error.log.1": false, "error.log-20260101": false, "error.log.old": false,
		"error.log.gz": false, "audit.20260101T000000.log": false,
	} {
		if activeName(path) != want {
			t.Errorf("activeName(%q) = %v", path, !want)
		}
	}
}

func TestDirectorySkipsAreReported(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "mysql.log"), "2026-01-01T00:00:00Z\t1 Query\tSELECT 1\n")
	writeFile(t, filepath.Join(dir, "package.json"), `{"name":"x"}`)
	writeFile(t, filepath.Join(dir, "events.json"), `{"msg":"x"}`)
	if err := os.Symlink(filepath.Join(dir, "mysql.log"), filepath.Join(dir, "general.log")); err != nil {
		t.Skip(err)
	}
	out := convertOK(t, dir, options{format: "auto"})
	for _, want := range []string{"mysql.log.mysql_general.parquet", "general.log (symbolic link", "package.json (not a MySQL JSON log)"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %s", want, out)
		}
	}
	var buf bytes.Buffer
	_ = run([]string{dir}, options{format: "audit"}, &buf)
	if !strings.Contains(buf.String(), "package.json (not a MySQL JSON log)") {
		t.Error(buf.String())
	}
}

func TestDamagedAuditStarts(t *testing.T) {
	event := `{"timestamp":"2026-01-01 00:00:00","class":"general","event":"status","id":1}` + "\n"
	for name, data := range map[string]string{
		"cut":  `ss":"general","event":"status"}` + "\n" + event,
		"nuls": strings.Repeat("\x00", 100000) + event,
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, filepath.Join(dir, "audit.json"), data)
			out := convertOK(t, dir, options{format: "auto", skipInvalid: true})
			if !strings.Contains(out, "(1 records") {
				t.Fatal(out)
			}
		})
	}
	// The hole may lead a compressed file too.
	dir := t.TempDir()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = io.WriteString(w, strings.Repeat("\x00", 100000)+errorRecord("x"))
	_ = w.Close()
	writeFile(t, filepath.Join(dir, "error.log.1.gz"), b.String())
	if out := convertOK(t, dir, options{format: "auto"}); strings.Contains(out, "skipped") {
		t.Fatal(out)
	}
}

func TestInterruptKeepsEarlierErrors(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.err"), "not a log\n")
	writeFile(t, filepath.Join(dir, "b.err"), errorRecord("x"))
	beforePublish = func(string, string) { cancel() }
	defer func() { beforePublish = nil }()
	err := run([]string{dir}, options{ctx: ctx, format: "auto", jobs: 1}, io.Discard)
	if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "a.err") {
		t.Fatal(err)
	}
}

type failWriter struct{ after int }

func (w *failWriter) Write(p []byte) (int, error) {
	if w.after -= len(p); w.after < 0 {
		return 0, errors.New("disk full")
	}
	return len(p), nil
}

func TestWriteFailures(t *testing.T) {
	path := filepath.Join(t.TempDir(), "error.log")
	writeFile(t, path, strings.Repeat(errorRecord("x"), 1000))
	for _, after := range []int{0, 100, 1000} {
		src, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		raw := &sourceReader{ctx: context.Background(), file: src, sum: sha256.New()}
		rows := 0
		s := &countingScanner{n: 1000}
		_, err = write(&failWriter{after}, raw, provenance("error"), s, mysqlparquet.ErrorWriterOptions(), func() mysqlparquet.ErrorRow {
			rows++
			return mysqlparquet.ErrorRow{Message: "x"}
		})
		if err == nil || !strings.Contains(err.Error(), "disk full") {
			t.Fatalf("after %d bytes: %v", after, err)
		}
		src.Close()
	}
}

type countingScanner struct{ n int }

func (s *countingScanner) Scan() bool     { s.n--; return s.n >= 0 }
func (s *countingScanner) Err() error     { return nil }
func (s *countingScanner) Skipped() int64 { return 0 }

// Damaged or hostile input must produce an error, never a panic.
func FuzzInput(f *testing.F) {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = io.WriteString(w, errorRecord("x"))
	_ = w.Close()
	f.Add(b.Bytes())
	for _, seed := range []string{
		`{"msg":"x"}`, "[\n{\"audit_record\":{}}\n]", "\x28\xb5\x2f\xfd\x00", "BZh9", "\xfd7zXZ\x00\x00", "\x04\x22\x4d\x18\x00",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		path := filepath.Join(t.TempDir(), "x.json")
		writeFile(t, path, string(data))
		_, _ = sniffJSON(path, options{ctx: context.Background()})
		r, closeInput, err := openInput(bytes.NewReader(data), path)
		if err != nil {
			return
		}
		defer closeInput()
		_, _ = io.Copy(io.Discard, io.LimitReader(r, 1<<20))
	})
}
