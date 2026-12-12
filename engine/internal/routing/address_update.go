package routing

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"

	"network-owned-engine/internal/healthcheck"
	"network-owned-engine/internal/netbind"
	"network-owned-engine/internal/policy"
	"network-owned-engine/internal/runtimecheck"
)

type AddressUpdater struct {
	Fetch          func(context.Context, string) ([]byte, string, error)
	DeploymentLock func() (func(), error)
	Snapshot       func(Route) (map[netip.Prefix]bool, error)
	Probe          func(context.Context, string) healthcheck.Result
	Change         func(context.Context, ...string) error
}

func NewAddressUpdater(fetch func(context.Context, string) ([]byte, string, error), lock func() (func(), error)) *AddressUpdater {
	return &AddressUpdater{Fetch: fetch, DeploymentLock: lock, Snapshot: netbind.StaticPrefixes, Probe: healthcheck.ProbeHead,
		Change: func(ctx context.Context, args ...string) error {
			_, err := runtimecheck.RunContext(ctx, 5*time.Second, args...)
			return err
		}}
}

func (g *Guard) wiredRoute() Route {
	return Route{Gateway: g.WiredGateway, Interface: g.WiredInterface}
}

func (g *Guard) verifyExits(ctx context.Context) error {
	def, err := g.readRoute("default")
	if err != nil || def.Reject || def.Interface != g.WiFiInterface || def.Gateway == "" {
		return errors.New("Wi-Fi default is unavailable")
	}
	blocks, err := g.ReadBlocks()
	if err != nil || blocks != (netbind.FallbackRoutes{}) {
		return errors.New("Wi-Fi fallback protection is active or unreadable")
	}
	for _, sample := range []struct {
		url  string
		want Route
	}{
		{"https://www.baidu.com/", g.wiredRoute()},
		{"https://1.1.1.1/", def},
	} {
		r := g.Updates.Probe(ctx, sample.url)
		addr, ok := policy.ParseIPv4(r.RemoteIP)
		if r.Err != nil || r.Status < 200 || r.Status >= 400 || !ok || !policy.Global(addr) || !addr.IsGlobalUnicast() ||
			r.LocalInterface != sample.want.Interface || (sample.want == g.wiredRoute() && r.LocalIP != g.WiredIP) ||
			!g.matches(r.RemoteIP, sample.want.Gateway, sample.want.Interface) {
			return fmt.Errorf("egress check failed for %s, status=%d interface=%q: %v", sample.url, r.Status, r.LocalInterface, r.Err)
		}
	}
	return ctx.Err()
}

// Refuse to adopt an existing entry, or to remove an entry whose gateway,
// interface, flags or exact prefix differ from the managed route.
func (d routeDelta) check(table map[netip.Prefix]bool) error {
	for _, p := range d.Add {
		if _, ok := table[p]; ok {
			return fmt.Errorf("unexpected pre-existing route %s", p)
		}
	}
	for _, p := range d.Retire {
		if !table[p] {
			return fmt.Errorf("managed route absent or conflicting: %s", p)
		}
	}
	return nil
}

func (d routeDelta) reverse() routeDelta { return routeDelta{Add: d.Retire, Retire: d.Add} }

func (g *Guard) changeRoutes(ctx context.Context, d routeDelta, before map[netip.Prefix]bool, attempted *routeDelta) error {
	// Add the new coverage first. Rollback can resume after any individual
	// write, including a kernel change whose acknowledgement was lost.
	for _, op := range []struct {
		verb string
		list []netip.Prefix
	}{{"add", d.Add}, {"delete", d.Retire}} {
		for _, p := range op.list {
			if err := ctx.Err(); err != nil {
				return err
			}
			matches, exists := before[p]
			if exists && !matches {
				return fmt.Errorf("conflicting route %s", p)
			}
			if exists == (op.verb == "add") {
				continue
			}
			kind, target := "-net", p.String()
			if p.Bits() == 32 {
				kind, target = "-host", p.Addr().String()
			}
			args := []string{"/sbin/route", "-n", op.verb, kind, target, g.WiredGateway}
			if op.verb == "add" {
				args = append(args, "-ifp", g.WiredInterface)
			}
			err := g.Updates.Change(ctx, args...)
			if attempted != nil {
				// EEXIST proves that someone else added this prefix. A
				// timeout can follow a successful kernel write.
				var exit *runtimecheck.CommandError
				exists := errors.As(err, &exit) && exit.Code == 1 && strings.HasSuffix(strings.TrimSpace(exit.Output), ": File exists")
				if op.verb == "delete" {
					attempted.Retire = append(attempted.Retire, p)
				} else if !exists {
					attempted.Add = append(attempted.Add, p)
				}
			}
			if err != nil {
				return err
			}
		}
	}
	after, err := g.Updates.Snapshot(g.wiredRoute())
	if err != nil {
		return err
	}
	return d.reverse().check(after)
}

func (g *Guard) recoverUpdate() error {
	var j routeJournal
	if err := readState(g.journalFile(), &j); err != nil {
		return err
	}
	boot, err := g.bootSession()
	if err != nil {
		return err
	}
	base, err := readTrusted(g.ChinaList, 0644)
	if err != nil {
		return err
	}
	extra, err := readTrusted(g.ExtraList, 0644)
	if err != nil {
		return err
	}
	if j.Wired != g.wiredRoute() || !bootUUID.MatchString(j.Boot) || j.ExtraHash != digest(extra) || len(j.NewHash) != 64 || len(j.OldHash) != 64 ||
		(digest(base) != j.OldHash && digest(base) != j.NewHash) || len(j.Delta.Add)+len(j.Delta.Retire) > maxChanges {
		return errors.New("pending address update no longer matches local policy")
	}
	seen := map[netip.Prefix]bool{}
	for _, ps := range [][]netip.Prefix{j.Delta.Add, j.Delta.Retire} {
		for _, p := range ps {
			if !policy.PublicPrefix(p) || p.Bits() < 8 || seen[p] {
				return errors.New("invalid prefix in pending address update")
			}
			seen[p] = true
		}
	}
	switch {
	case boot != j.Boot:
		// An earlier boot cannot own routes in this kernel.
		if err := markRebuild(g.ForceRebuild); err != nil {
			return err
		}
	case digest(base) == j.OldHash:
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		table, err := g.Updates.Snapshot(g.wiredRoute())
		if err != nil {
			return err
		}
		if err := g.changeRoutes(ctx, j.Delta.reverse(), table, nil); err != nil {
			return fmt.Errorf("address rollback pending: %w", err)
		}
		g.Log("domestic route update rolled back")
	}
	return os.Remove(g.journalFile())
}

func (g *Guard) applyUpdate(ctx context.Context, base, extra, next []byte, d routeDelta) error {
	if err := g.verifyExits(ctx); err != nil {
		return err
	}
	release, err := g.bindingLock(syscall.LOCK_EX)
	if err != nil {
		return err
	}
	defer release()
	boot, err := g.bootSession()
	if err != nil {
		return err
	}
	j := routeJournal{Boot: boot, OldHash: digest(base), NewHash: digest(next), ExtraHash: digest(extra), Wired: g.wiredRoute(), Delta: d}
	unchanged := func() error {
		for path, want := range map[string]string{g.ChinaList: j.OldHash, g.ExtraList: j.ExtraHash} {
			data, err := readTrusted(path, 0644)
			if err != nil || digest(data) != want {
				return errors.New("address policy changed during synchronization")
			}
		}
		return nil
	}
	if err := unchanged(); err != nil {
		return err
	}
	table, err := g.Updates.Snapshot(j.Wired)
	if err != nil {
		return err
	}
	if err := d.check(table); err != nil {
		return err
	}
	if err := checkOverrides(table, base, next, extra, d); err != nil {
		return err
	}
	if err := writeState(g.journalFile(), j); err != nil {
		return err
	}
	var attempted routeDelta
	if err = g.changeRoutes(ctx, d, table, &attempted); err == nil {
		err = g.verifyExits(ctx)
	} else if len(attempted.Add) != len(d.Add) || len(attempted.Retire) != len(d.Retire) {
		// On an interrupted pass the remaining operations were never ours.
		j.Delta = attempted
		if saveErr := writeState(g.journalFile(), j); saveErr != nil {
			return errors.Join(err, saveErr)
		}
	}
	if err == nil {
		// A third party may change a route during the two network probes.
		table, err = g.Updates.Snapshot(j.Wired)
		if err == nil {
			err = d.reverse().check(table)
		}
		if err == nil {
			err = checkOverrides(table, base, next, extra, d)
		}
	}
	if err == nil {
		err = unchanged()
	}
	if err == nil {
		err = ctx.Err()
	}
	if err == nil {
		err = publish(g.ChinaList, next, 0644)
	}
	if err != nil {
		return errors.Join(err, g.recoverUpdate())
	}
	g.Log("domestic address update verified added=%d retired=%d", len(d.Add), len(d.Retire))
	return os.Remove(g.journalFile())
}

// DNS may have installed a more specific wired route. A static entry that
// is absent from the file cannot safely be attributed to this updater.
func checkOverrides(table map[netip.Prefix]bool, base, next, extra []byte, d routeDelta) error {
	old, err := listPrefixes(base)
	if err != nil {
		return err
	}
	fresh, err := listPrefixes(next)
	if err != nil {
		return err
	}
	overrides, err := listPrefixes(extra)
	if err != nil {
		return err
	}
	previous, current := ranges(append(old, overrides...)), ranges(append(fresh, overrides...))
	union := append(slices.Clone(previous), current...).Merge()
	retiring := map[netip.Prefix]bool{}
	for _, p := range d.Retire {
		retiring[p] = true
	}
	for p, wired := range table {
		if retiring[p] {
			continue
		}
		// Compare the whole prefix. A /24 can keep its first address and
		// still lose its second half when the feed changes.
		if wired && coverage(union, p) > coverage(current, p) || !wired && coverage(union, p) > coverage(previous, p) {
			return fmt.Errorf("unmanaged route overlaps an address change at %s", p)
		}
	}
	return nil
}

func coverage(rs policy.IPv4Ranges, p netip.Prefix) uint64 {
	var bounds policy.IPv4Ranges
	bounds.AddPrefix(p)
	start, end := bounds[0][0], bounds[0][1]
	var size uint64
	for i := sort.Search(len(rs), func(i int) bool { return rs[i][1] >= start }); i < len(rs) && rs[i][0] <= end; i++ {
		size += uint64(min(end, rs[i][1])-max(start, rs[i][0])) + 1
	}
	return size
}

// Rebuild already holds ChinaLock. Do not overlap a deployment or let
// a failed refresh delay ordinary routing repairs until the next hour.
func (g *Guard) syncAddresses(ctx context.Context) error {
	unlock, err := g.Updates.DeploymentLock()
	if err != nil {
		return err
	}
	defer unlock()
	if g.pendingUpdate() {
		return g.recoverUpdate()
	}
	var s refreshState
	if err := readState(g.refreshFile(), &s); err != nil && !os.IsNotExist(err) {
		return err
	}
	if !g.updateDue() {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	s.Next = g.Now().Add(15 * time.Minute)
	if err := writeState(g.refreshFile(), s); err != nil {
		return err
	}
	base, err := readTrusted(g.ChinaList, 0644)
	if err != nil {
		return err
	}
	extra, err := readTrusted(g.ExtraList, 0644)
	if err != nil {
		return err
	}
	if s.PolicyHash != digest(base)+digest(extra) {
		s.ETag = ""
	}
	body, etag, err := g.Updates.Fetch(ctx, s.ETag)
	if err != nil {
		return err
	}
	if body == nil {
		if s.ETag == "" {
			return errors.New("address source has no active validator")
		}
	} else {
		next, d, err := addressPlan(base, extra, body)
		if err != nil {
			return err
		}
		if !bytes.Equal(base, next) {
			if err := g.applyUpdate(ctx, base, extra, next, d); err != nil {
				return err
			}
		}
		s.ETag, s.PolicyHash = etag, digest(next)+digest(extra)
	}
	s.Next = g.Now().Add(time.Hour)
	return writeState(g.refreshFile(), s)
}
