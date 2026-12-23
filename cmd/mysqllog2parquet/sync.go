package main

import (
	"errors"
	"os"
	"runtime"
	"syscall"
)

// syncDir is replaced in tests to simulate a delayed write error.
var syncDir = syncDirectory

func syncDirectory(dir string) error {
	// Windows does not support flushing a directory through os.File.Sync.
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	err = d.Sync()
	// Some filesystems lack directory sync. Propagate actual I/O failures
	// so the source survives even if publication already succeeded.
	if errors.Is(err, syscall.EINVAL) || errors.Is(err, errors.ErrUnsupported) || errors.Is(err, syscall.ENOSYS) {
		return nil
	}
	return err
}
