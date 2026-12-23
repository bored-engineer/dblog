package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bored-engineer/dblog/internal/buildinfo"
	"github.com/bored-engineer/dblog/internal/cli"
)

func TestEngineCommands(t *testing.T) {
	for _, tc := range []struct {
		command, format, log, suffix string
	}{
		{"postgres", "text", "2026-07-18 03:10:56.123 UTC [1] LOG:  test\n", ".postgres.parquet"},
		{"postgresql", "text", "2026-07-18 03:10:56.123 UTC [1] LOG:  test\n", ".postgres.parquet"},
		{"pg", "text", "2026-07-18 03:10:56.123 UTC [1] LOG:  test\n", ".postgres.parquet"},
		{"aurora-postgres", "text", "2026-07-18 03:10:56.123 UTC [1] LOG:  test\n", ".postgres.parquet"},
		{"mariadb", "error", "2026-07-18T03:10:56.123Z 0 [Note] test\n", ".mysql_error.parquet"},
		{"mysql", "error", "2026-07-18T03:10:56.123Z 0 [Note] test\n", ".mysql_error.parquet"},
		{"percona", "error", "2026-07-18T03:10:56.123Z 0 [Note] test\n", ".mysql_error.parquet"},
		{"aurora-mysql", "error", "2026-07-18T03:10:56.123Z 0 [Note] test\n", ".mysql_error.parquet"},
	} {
		t.Run(tc.command, func(t *testing.T) {
			dir := t.TempDir()
			var stdout, stderr bytes.Buffer
			args := []string{tc.command, "--format", tc.format, "-", "-o", dir}
			if code := cli.Execute(t.Context(), newCommand(), args, strings.NewReader(tc.log), &stdout, &stderr); code != 0 {
				t.Fatalf("exit %d: %s", code, &stderr)
			}
			data, err := os.ReadFile(filepath.Join(dir, "stdin"+tc.suffix))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.HasPrefix(data, []byte("PAR1")) {
				t.Fatal("output is missing Parquet magic")
			}
		})
	}
}

func TestVersionFlag(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := cli.Execute(context.Background(), newCommand(), []string{"--version"}, nil, &stdout, &stderr)
	if want := "dblog " + buildinfo.Version + " (" + buildinfo.Revision + ")\n"; code != 0 || stdout.String() != want {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, &stdout, &stderr)
	}
}
