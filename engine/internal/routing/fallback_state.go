package routing

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"

	"network-owned-engine/internal/netbind"
)

var bootUUID = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

type fallbackClaim uint8

const (
	fallbackAdded fallbackClaim = iota + 1
	fallbackConfirmed
)

// The guard runs in successive processes. Only a successful add followed by a
// kernel readback can grant ownership of a prefix moved away from loopback.
type fallbackReceipt struct {
	Boot     string   `json:"boot"`
	Wired    string   `json:"wired"`
	WiFi     string   `json:"wifi"`
	Prefixes []string `json:"prefixes"`
}

func (g *Guard) bootSession() (string, error) {
	raw, err := g.BootID()
	if err != nil {
		return "", err
	}
	id := strings.TrimSpace(raw)
	if !bootUUID.MatchString(id) {
		return "", errors.New("invalid boot session identifier")
	}
	return id, nil
}

func (g *Guard) fallbackFile() string { return g.GuardLock + ".fallback" }

func (g *Guard) loadOwnership(routes netbind.FallbackRoutes, wifi Route) ([2]bool, error) {
	original, err := g.readOwnership()
	owned := original
	for i, r := range routes {
		matches := r == fallbackReject || (r.Reject && r.Interface == g.WiFiInterface && (wifi.Gateway == "" || r.Gateway == wifi.Gateway))
		if !matches || (g.pendingFallback[i] == fallbackAdded && r != fallbackReject) {
			g.pendingFallback[i] = 0
		} else if g.pendingFallback[i] == fallbackAdded {
			g.pendingFallback[i] = fallbackConfirmed
		}
		owned[i] = matches && (original[i] || g.pendingFallback[i] == fallbackConfirmed)
	}
	if err != nil {
		return [2]bool{}, err
	}
	if owned != original {
		if err := g.saveOwnership(owned); err != nil {
			return [2]bool{}, err
		}
	}
	g.pendingFallback = [2]fallbackClaim{}
	return owned, nil
}

func (g *Guard) readOwnership() ([2]bool, error) {
	var none [2]bool
	fd, err := syscall.Open(g.fallbackFile(), syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if os.IsNotExist(err) {
		return none, nil
	}
	if err != nil {
		return none, err
	}
	f := os.NewFile(uintptr(fd), g.fallbackFile())
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return none, err
	}
	st := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || info.Size() > 1024 {
		return none, errors.New("invalid fallback route receipt")
	}
	var record fallbackReceipt
	data, err := io.ReadAll(io.LimitReader(f, 1025))
	if err != nil {
		return none, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if len(data) > 1024 || dec.Decode(&record) != nil || dec.Decode(new(any)) != io.EOF || len(record.Prefixes) == 0 || record.Boot == "" || record.WiFi == "" || record.Wired == "" {
		return none, errors.New("invalid fallback route receipt contents")
	}
	var original [2]bool
	for _, prefix := range record.Prefixes {
		i := slices.Index(blockNetworks, prefix)
		if i < 0 || original[i] {
			return none, errors.New("unexpected prefix in fallback route receipt")
		}
		original[i] = true
	}
	boot, err := g.bootSession()
	if err != nil {
		return none, err
	}
	if record.Boot != boot || record.Wired != g.WiredInterface || record.WiFi != g.WiFiInterface {
		return none, g.saveOwnership(none)
	}
	return original, nil
}

func (g *Guard) forgetFallback(owned *[2]bool, i int) error {
	if !owned[i] {
		return nil
	}
	owned[i] = false
	return g.saveOwnership(*owned)
}

func (g *Guard) saveOwnership(owned [2]bool) error {
	path := g.fallbackFile()
	if owned == [2]bool{} {
		err := os.Remove(path)
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	boot, err := g.bootSession()
	if err != nil {
		return err
	}
	record := fallbackReceipt{Boot: boot, Wired: g.WiredInterface, WiFi: g.WiFiInterface}
	for i, present := range owned {
		if present {
			record.Prefixes = append(record.Prefixes, blockNetworks[i])
		}
	}
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".fallback-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	// The receipt survives a worker restart in this boot. A new boot invalidates it.
	_, err = f.Write(append(data, '\n'))
	if err == nil {
		err = f.Sync()
	}
	err = errors.Join(err, f.Close())
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		return fmt.Errorf("save fallback route receipt: %w", err)
	}
	return nil
}
