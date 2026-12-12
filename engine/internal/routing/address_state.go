package routing

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"network-owned-engine/internal/healthcheck"
	"network-owned-engine/internal/runtimecheck"
)

type refreshState struct {
	Next             time.Time
	ETag, PolicyHash string
}

// The previous list remains authoritative until the probes succeed. The
// journal records only entries absent before an add or present before a
// retirement. It is never an instruction to flush or rebuild the table.
type routeJournal struct {
	Boot, OldHash, NewHash, ExtraHash string
	Wired                             Route
	Delta                             routeDelta
}

func digest(data []byte) string      { return fmt.Sprintf("%x", sha256.Sum256(data)) }
func (g *Guard) refreshFile() string { return g.ChinaLock + ".refresh.json" }
func (g Config) journalFile() string { return g.ChinaLock + ".pending.json" }

func readTrusted(path string, mode os.FileMode) ([]byte, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	st := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || info.Mode().Perm() != mode || st.Nlink != 1 || st.Uid != uint32(os.Geteuid()) || st.Gid != uint32(os.Getegid()) || info.Size() > maxAddressBytes {
		return nil, fmt.Errorf("unsafe address file %s", filepath.Base(path))
	}
	data, err := io.ReadAll(io.LimitReader(f, maxAddressBytes+1))
	if err != nil || len(data) > maxAddressBytes {
		return nil, errors.New("could not read bounded address file")
	}
	return data, nil
}

func readState(path string, dst any) error {
	data, err := readTrusted(path, 0600)
	if err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(dst) != nil || d.Decode(new(any)) != io.EOF {
		return errors.New("invalid address synchronization state")
	}
	return nil
}

func writeState(path string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return publish(path, data, 0600)
}

func publish(path string, data []byte, mode os.FileMode) error {
	parent := filepath.Dir(path)
	dir, err := runtimecheck.OpenRoot(parent)
	if err != nil {
		return err
	}
	defer dir.Close()
	f, err := os.CreateTemp(parent, ".china-route-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return dir.Rename(filepath.Base(f.Name()), filepath.Base(path))
}

func (g Config) pendingUpdate() bool {
	_, err := os.Lstat(g.journalFile())
	return !os.IsNotExist(err)
}

func (g *Guard) updateDue() bool {
	if g.Updates == nil {
		return false
	}
	if g.pendingUpdate() {
		return true
	}
	var s refreshState
	err := readState(g.refreshFile(), &s)
	if err != nil && !os.IsNotExist(err) {
		g.Log("cannot read address refresh schedule: %v", err)
		return false
	}
	now := g.Now()
	return !s.Next.After(now) || s.Next.After(now.Add(2*time.Hour))
}

// The guard and DNS observer may bind concurrently. Only the update needs
// exclusive access. A journal left by a stopped worker blocks stale binds.
func (c Config) LockBindings() (func(), error) {
	return c.bindingLock(syscall.LOCK_SH)
}

func (c Config) bindingLock(kind int) (func(), error) {
	path := c.ChinaLock + ".bindings"
	fd, err := syscall.Open(path, syscall.O_CREAT|syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	release := func() { f.Close() }
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Sys().(*syscall.Stat_t).Nlink != 1 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		release()
		return nil, errors.New("unsafe DNS route lock")
	}
	if err := syscall.Flock(fd, kind|syscall.LOCK_NB); err != nil {
		release()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, healthcheck.ErrBusy
		}
		return nil, err
	}
	if c.pendingUpdate() {
		release()
		return nil, healthcheck.ErrBusy
	}
	return release, nil
}
