package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestPrivateLogRetriesPartialArchiveRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "service.log")
	log, err := openPrivateLog(path, 1024, 3)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { log.Close() })
	oldest, middle, newest := strings.Repeat("a", 800), strings.Repeat("b", 800), strings.Repeat("c", 800)
	for _, entry := range []string{oldest, middle, newest} {
		if _, err := io.WriteString(log, entry); err != nil {
			t.Fatal(err)
		}
	}

	// Make macOS reject the final rename after the older archives have moved.
	if err := unix.Chflags(path, unix.UF_IMMUTABLE); err != nil {
		if errors.Is(err, unix.ENOTSUP) {
			t.Skip("temporary filesystem does not support immutable files")
		}
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := unix.Chflags(path, 0); err != nil {
			t.Error(err)
		}
	})
	for range 2 {
		if n, err := io.WriteString(log, strings.Repeat("x", 300)); n != 0 || !errors.Is(err, unix.EPERM) {
			t.Fatalf("rotation of immutable file: n=%d err=%v", n, err)
		}
	}
	if err := unix.Chflags(path, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(log, "recovered"); err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"recovered", newest, middle, oldest} {
		data, err := os.ReadFile(log.name(i))
		if err != nil || string(data) != want {
			t.Fatalf("archive %d after retry: size=%d err=%v", i, len(data), err)
		}
	}
}
