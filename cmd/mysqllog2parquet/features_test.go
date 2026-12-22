package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/parquet-go/parquet-go"
)

func TestJSONDiscovery(t *testing.T) {
	dir, dst := t.TempDir(), t.TempDir()
	writeFile(t, filepath.Join(dir, "big.json"), `{"msg":"`+strings.Repeat("x", 1100000)+`"}`)
	writeFile(t, filepath.Join(dir, "partial.json.1"), "broken\n"+`{"msg":"ok"}`)
	var out bytes.Buffer
	o := options{format: "auto", dir: dst, skipInvalid: true}
	if err := run([]string{dir}, o, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "1 invalid skipped") {
		t.Fatal(out.String())
	}
	for _, name := range []string{"big.json", "partial.json.1"} {
		rows, err := parquet.ReadFile[record](filepath.Join(dst, name+".mysql.parquet"))
		if err != nil || len(rows) != 1 {
			t.Fatalf("%s: %v (%d rows)", name, err, len(rows))
		}
	}
	for _, name := range []string{"broken.json", "audit.log"} {
		path := filepath.Join(dir, name)
		writeFile(t, path, "broken\n")
		if err := run([]string{path}, o, io.Discard); err == nil || !strings.Contains(err.Error(), "1 invalid skipped") {
			t.Fatalf("got %v", err)
		}
	}
}

func TestCompressionAndRepair(t *testing.T) {
	dir := t.TempDir()
	z, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	b, err := base64.StdEncoding.DecodeString("QlpoOTFBWSZTWVDBMFgAAAlfgAAQQAJxEAABBBoiAIQAIAAxQ00wADU9IDT1NGkLEO3EHCVEQjUiNNfpn0/F3JFOFCQUMEwWAA==")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "error.log.2.bz2"), string(b))
	writeFile(t, filepath.Join(dir, "host.err.zst"), string(z.EncodeAll([]byte(errorLine), nil)))
	writeFile(t, filepath.Join(dir, "mysqld.log"), strings.TrimSpace(errorLine)+"\xff")
	var out bytes.Buffer
	if err := run([]string{dir}, options{format: "auto"}, &out); err != nil {
		t.Fatal(err)
	}
	if strings.Count(out.String(), "(1 records)") != 3 || !strings.Contains(out.String(), "invalid UTF-8") {
		t.Fatal(out.String())
	}
	rows, err := parquet.ReadFile[record](filepath.Join(dir, "mysqld.log.mysql.parquet"))
	if err != nil || len(rows) != 1 || !strings.Contains(rows[0].Message, "�") {
		t.Fatalf("%v %v", rows, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := run([]string{dir}, options{ctx: ctx, format: "auto"}, io.Discard); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestStdin(t *testing.T) {
	dir := t.TempDir()
	file, err := os.CreateTemp(t.TempDir(), "in")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if _, err = file.WriteString(errorLine); err != nil {
		t.Fatal(err)
	}
	if _, err = file.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	old := os.Stdin
	os.Stdin = file
	defer func() { os.Stdin = old }()
	if err := run([]string{"-"}, options{format: "error", dir: dir}, io.Discard); err != nil {
		t.Fatal(err)
	}
	rows, err := parquet.ReadFile[record](filepath.Join(dir, "stdin.mysql.parquet"))
	if err != nil || len(rows) != 1 || rows[0].File != "stdin" {
		t.Fatalf("%v %v", rows, err)
	}
}

func TestOutputRoots(t *testing.T) {
	dir := t.TempDir()
	for _, paths := range [][]string{{"a/db", "b/db"}, {"-", "db"}, {"..", "db"}} {
		if err := validateInputs(paths, dir); err == nil {
			t.Fatalf("accepted %v", paths)
		}
	}
	for _, name := range []string{"one", "two"} {
		sub := filepath.Join(dir, name)
		if err := os.Mkdir(sub, 0700); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(sub, "error.log"), errorLine)
	}
	dst := t.TempDir()
	paths := []string{filepath.Join(dir, "one"), filepath.Join(dir, "two")}
	if err := run(paths, options{format: "auto", dir: dst}, io.Discard); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"one", "two"} {
		if _, err := os.Stat(filepath.Join(dst, name, "error.log.mysql.parquet")); err != nil {
			t.Fatal(err)
		}
	}
}

func TestInterruptedStdin(t *testing.T) {
	readEnd, writeEnd, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer readEnd.Close()
	defer writeEnd.Close()
	old := os.Stdin
	os.Stdin = readEnd
	defer func() { os.Stdin = old }()
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	err = fromStdin(ctx, "json", dir, func(string) error { return io.ErrUnexpectedEOF })
	if err != context.DeadlineExceeded {
		t.Fatal(err)
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) > 0 {
		t.Fatal(files, err)
	}
}
