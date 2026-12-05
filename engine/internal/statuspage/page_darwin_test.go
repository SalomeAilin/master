package statuspage

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestStatusLogRetriesPartialRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "status.log")
	for file, value := range map[string]string{path: "current", path + ".1": "first", path + ".2": "middle", path + ".3": "oldest"} {
		if err := os.WriteFile(file, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Truncate(path, logLimit); err != nil {
		t.Fatal(err)
	}
	if err := unix.Chflags(path+".1", unix.UF_IMMUTABLE); err != nil {
		if errors.Is(err, unix.ENOTSUP) {
			t.Skip("filesystem does not support immutable files")
		}
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Chflags(path+".1", 0) })
	for range 2 {
		if err := appendLog(path, "new"); !errors.Is(err, unix.EPERM) {
			t.Fatal(err)
		}
	}
	if err := unix.Chflags(path+".1", 0); err != nil {
		t.Fatal(err)
	}
	if err := appendLog(path, "new"); err != nil {
		t.Fatal(err)
	}
	for file, want := range map[string]string{path: "new", path + ".2": "first", path + ".3": "middle"} {
		got, err := os.ReadFile(file)
		if err != nil || string(got) != want {
			t.Fatal(file, string(got), err)
		}
	}
}
