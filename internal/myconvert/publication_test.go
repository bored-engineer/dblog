package myconvert

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bored-engineer/dblog/internal/logfile"
	mysqlparquet "github.com/bored-engineer/dblog/mariadb/parquet"
	"github.com/parquet-go/parquet-go"
)

func TestSharedSyslog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log.1")
	writeFile(t, path, "<14>Jan  1 00:00:01 db mysql-server_auditing: db,u,h,1,2,QUERY,d,'q',0\nJan  1 00:00:02 db sshd: unrelated\n")
	for _, year := range []int{2025, 2025, 2026} {
		ref := time.Date(year, 1, 2, 0, 0, 0, 0, time.UTC)
		if err := os.Chtimes(path, ref, ref); err != nil {
			t.Fatal(err)
		}
		out := convertOK(t, path, options{format: "auto", removeSource: true})
		if !strings.Contains(out, "kept ") {
			t.Fatal(out)
		}
		if _, err := os.Stat(path); err != nil {
			t.Fatal(err)
		}
		rows, err := parquet.ReadFile[mysqlparquet.AuditRow](path + outputSuffix("audit"))
		if err != nil || len(rows) != 1 || rows[0].Timestamp.UTC().Year() != year {
			t.Fatal(rows, err)
		}
	}
}

func TestArchiveCollision(t *testing.T) {
	defer func() { link = os.Link }()
	for _, fallback := range []bool{false, true} {
		if fallback {
			link = func(string, string) error { return errors.ErrUnsupported }
		}
		path := filepath.Join(t.TempDir(), "error.log.1")
		first := errorRecord("first")
		writeFile(t, path, first)
		o := options{format: "auto", removeSource: true}
		convertOK(t, path, o)
		archive := fmt.Sprintf("%s.%.6x%s", path, sha256.Sum256([]byte(first)), outputSuffix("error"))
		writeFile(t, archive, "unrelated")
		writeFile(t, path, errorRecord("second"))
		if err := run([]string{path}, o, io.Discard); !errors.Is(err, fs.ErrExist) {
			t.Fatal(err)
		}
		if got, err := os.ReadFile(archive); err != nil || string(got) != "unrelated" {
			t.Fatal(string(got), err)
		}
		if _, err := os.Stat(path); err != nil {
			t.Fatal(err)
		}
		verifyFooter(t, path+outputSuffix("error"), []byte(first))
		if err := os.Remove(archive); err != nil {
			t.Fatal(err)
		}
		convertOK(t, path, o)
		verifyFooter(t, archive, []byte(first))
	}
}

func TestPublicationChanges(t *testing.T) {
	defer func() { beforePublish = nil }()
	for _, changeTmp := range []bool{true, false} {
		path := filepath.Join(t.TempDir(), "error.log.1")
		writeFile(t, path, errorLine)
		beforePublish = func(tmp, dst string) {
			if changeTmp {
				writeFile(t, tmp, "bad")
			} else {
				writeFile(t, dst, "other")
			}
		}
		if err := run([]string{path}, options{format: "auto", force: true, removeSource: true}, io.Discard); err == nil {
			t.Fatal("unexpected success")
		}
		if _, err := os.Stat(path); err != nil {
			t.Fatal(err)
		}
		dst := path + outputSuffix("error")
		if got, err := os.ReadFile(dst); changeTmp && !os.IsNotExist(err) || !changeTmp && string(got) != "other" {
			t.Fatal(string(got), err)
		}
	}
}

func TestAmbiguousJSONRemoval(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.json.1")
	writeFile(t, path, `{"msg":"ok","service":"unrelated"}`)
	out := convertOK(t, path, options{format: "auto", removeSource: true})
	if !strings.Contains(out, "kept ") {
		t.Fatal(out)
	}
	convertOK(t, path, options{format: "json", removeSource: true})
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal(err)
	}
}

func TestRemovalRebuildsDamagedPages(t *testing.T) {
	path := filepath.Join(t.TempDir(), "error.log.1")
	o := options{format: "auto", removeSource: true}
	writeFile(t, path, errorLine)
	convertOK(t, path, o)
	dst := path + outputSuffix("error")
	// Damage a page but leave the provenance footer readable.
	f, err := os.OpenFile(dst, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.WriteAt(make([]byte, 24), 4)
	if closeErr := f.Close(); err != nil || closeErr != nil {
		t.Fatal(err, closeErr)
	}
	verifyFooter(t, dst, []byte(errorLine))
	writeFile(t, path, errorLine)
	convertOK(t, path, o)
	if got := messages(t, filepath.Dir(path)); got != "a" {
		t.Fatal(got)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal(err)
	}
}

func TestArchiveRejectsPartialRebuild(t *testing.T) {
	for name, tail := range map[string]string{"skipped": "broken\n", "repaired": "{\"msg\":\"bad\xff\",\"err_code\":1}\n"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "error.json.1")
			const first = "{\"msg\":\"first\",\"err_code\":1}\n"
			writeFile(t, path, first)
			convertOK(t, path, options{format: "auto", removeSource: true})
			writeFile(t, path, first+tail)
			o := options{format: "auto", skipInvalid: true, removeSource: true}
			if err := run([]string{path}, o, io.Discard); err == nil || !strings.Contains(err.Error(), "complete archive") {
				t.Fatalf("got %v", err)
			}
			verifyFooter(t, path+outputSuffix("json"), []byte(first))
			o.force = true
			convertOK(t, path, o)
			verifyFooter(t, path+outputSuffix("json"), []byte(first+tail))
			if _, err := os.Stat(path); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestTemporaryReplacementSurvivesCleanup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "error.log.1")
	writeFile(t, path, errorLine)
	var replaced string
	beforePublish = func(tmp, dst string) {
		replaced = tmp
		if err := os.Rename(tmp, tmp+".moved"); err != nil {
			t.Fatal(err)
		}
		writeFile(t, tmp, "someone else")
	}
	defer func() { beforePublish = nil }()
	if err := run([]string{path}, options{format: "auto", removeSource: true}, io.Discard); err == nil {
		t.Fatal("accepted replacement")
	}
	if b, err := os.ReadFile(replaced); err != nil || string(b) != "someone else" {
		t.Fatal("removed replacement", err)
	}
}

func TestCancelAfterPublication(t *testing.T) {
	path := filepath.Join(t.TempDir(), "error.log.1")
	writeFile(t, path, errorLine)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	link = func(src, dst string) error {
		err := os.Link(src, dst)
		cancel()
		return err
	}
	defer func() { link = os.Link }()
	err := run([]string{path}, options{ctx: ctx, format: "auto", removeSource: true}, io.Discard)
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	verifyFooter(t, path+outputSuffix("error"), []byte(errorLine))
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
}

func TestDirectorySyncFailureKeepsSource(t *testing.T) {
	path := filepath.Join(t.TempDir(), "error.log.1")
	if err := os.WriteFile(path, []byte(errorLine), 0600); err != nil {
		t.Fatal(err)
	}
	defer func() { syncDir = logfile.SyncDir }()
	syncDir = func(string) error { return errors.New("delayed write failure") }
	var stdout, stderr strings.Builder
	if code := realMain([]string{"--remove-source", path}, &stdout, &stderr); code == 0 || !strings.Contains(stderr.String(), "delayed write failure") {
		t.Fatalf("exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != errorLine {
		t.Fatal(string(got), err)
	}
}

func TestArchiveSyncFailureKeepsOriginal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "error.log.1")
	first := errorRecord("first")
	writeFile(t, path, first)
	o := options{format: "auto", removeSource: true}
	convertOK(t, path, o)
	writeFile(t, path, errorRecord("second"))
	defer func() { syncDir = logfile.SyncDir }()
	failure := errors.New("archive sync failed")
	syncDir = func(string) error { return failure }
	if err := run([]string{path}, o, io.Discard); !errors.Is(err, failure) {
		t.Fatal(err)
	}
	verifyFooter(t, path+outputSuffix("error"), []byte(first))
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
}

func TestRemoveSourceRerunSkipsRepaired(t *testing.T) {
	path := filepath.Join(t.TempDir(), "error.log.1")
	writeFile(t, path, "2026-01-01T00:00:00Z 1 [Note] caf\xe9\n")
	o := options{format: "auto", removeSource: true}
	out1 := convertOK(t, path, o)
	if !strings.Contains(out1, "kept ") {
		t.Fatalf("first run: %s", out1)
	}
	dst := path + outputSuffix("error")
	before, err := os.Stat(dst)
	if err != nil {
		t.Fatal(err)
	}
	out2 := convertOK(t, path, o)
	if !strings.Contains(out2, "skipped "+dst) || !strings.Contains(out2, "kept ") {
		t.Fatalf("second run: %s", out2)
	}
	after, err := os.Stat(dst)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, after) {
		t.Fatalf("rebuilt already-current repaired output")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("removed repaired source: %v", err)
	}
}
