// Package probeutil contains a shared temporary-file page-cache probe helper.
package probeutil

import (
	"bytes"
	"fmt"
	"os"
	"time"
)

// WriteProbe creates a temporary file, writes through write, and verifies the
// modification is visible through the page cache.
func WriteProbe(write func(path string, offset int64, content []byte) error) (time.Duration, error) {
	start := time.Now()
	f, err := os.CreateTemp("", "pcce-probe-*")
	if err != nil {
		f, err = os.CreateTemp(".", "pcce-probe-*")
	}
	if err != nil {
		return 0, fmt.Errorf("create probe file: %w", err)
	}
	path := f.Name()
	defer os.Remove(path)

	if _, err := f.Write(bytes.Repeat([]byte("A"), 4096)); err != nil {
		f.Close()
		return 0, fmt.Errorf("write probe file: %w", err)
	}
	if err := f.Close(); err != nil {
		return 0, fmt.Errorf("close probe file: %w", err)
	}

	want := []byte("PCCE")
	if err := write(path, 0, want); err != nil {
		return 0, fmt.Errorf("probe write failed: %w", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		return 0, fmt.Errorf("read probe file: %w", err)
	}
	if len(got) < len(want) || !bytes.Equal(got[:len(want)], want) {
		return 0, fmt.Errorf("probe write was not visible through page cache")
	}
	return time.Since(start), nil
}
