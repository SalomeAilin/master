package routing

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"network-owned-engine/internal/healthcheck"
	"network-owned-engine/internal/runtimecheck"
)

type addressFixture struct {
	*Guard
	kernel             *kernel
	old, extra, source []byte
	table              map[netip.Prefix]bool
	events, validators []string
	probes             int
	now                time.Time
}

var prior = netip.MustParsePrefix("102.0.0.0/24")
var added = netip.MustParsePrefix("103.0.0.0/24")

func setupSync(t *testing.T) *addressFixture {
	t.Helper()
	g, k := fixture(t)
	// macOS inherits the group from the temporary parent, which can be
	// wheel. Give only this fixture the worker's effective test group.
	if err := os.Chown(filepath.Dir(g.ChinaLock), -1, os.Getegid()); err != nil {
		t.Fatal(err)
	}
	old, extra, source := testLists()
	f := &addressFixture{Guard: g, kernel: k, old: old, extra: extra, source: source, now: time.Now(), table: map[netip.Prefix]bool{prior: true}}
	for path, data := range map[string][]byte{g.ChinaList: old, g.ExtraList: extra} {
		if err := os.Chown(path, -1, os.Getegid()); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0644); err != nil {
			t.Fatal(err)
		}
	}
	k.wifi = true
	k.defaultRoute = Route{Gateway: g.WiFiGateway, Interface: g.WiFiInterface}
	for _, ip := range append(slices.Clone(HealthTargets), "102.0.0.5", guardTarget) {
		k.hosts[ip] = g.wiredRoute()
	}
	g.Now = func() time.Time { return f.now }
	g.Updates = &AddressUpdater{
		Fetch: func(ctx context.Context, etag string) ([]byte, string, error) {
			f.validators = append(f.validators, etag)
			if etag == "v1" {
				return nil, "v1", nil
			}
			return f.source, "v1", nil
		},
		DeploymentLock: func() (func(), error) { return func() {}, nil },
		Snapshot:       func(Route) (map[netip.Prefix]bool, error) { return maps.Clone(f.table), nil },
		Probe: func(ctx context.Context, url string) healthcheck.Result {
			f.probes++
			if strings.Contains(url, "baidu") {
				return healthcheck.Result{Status: 200, RemoteIP: HealthTargets[0], LocalIP: g.WiredIP, LocalInterface: g.WiredInterface}
			}
			return healthcheck.Result{Status: 301, RemoteIP: "1.1.1.1", LocalIP: "198.51.100.2", LocalInterface: g.WiFiInterface}
		},
		Change: func(ctx context.Context, args ...string) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if !g.pendingUpdate() {
				t.Fatal("write before journal")
			}
			if args[0] != "/sbin/route" || args[1] != "-n" || args[3] != "-net" || args[5] != g.WiredGateway {
				t.Fatal(args)
			}
			p := netip.MustParsePrefix(args[4])
			if p != prior && p != added {
				t.Fatalf("touched unrelated prefix %s", p)
			}
			f.events = append(f.events, args[2]+" "+args[4])
			switch args[2] {
			case "add":
				if len(args) != 8 || args[6] != "-ifp" || args[7] != g.WiredInterface {
					t.Fatal(args)
				}
				f.table[p] = true
			case "delete":
				if !f.table[p] || len(args) != 6 {
					t.Fatal("unowned deletion")
				}
				delete(f.table, p)
			default:
				t.Fatal(args)
			}
			return nil
		},
	}
	return f
}

func (f *addressFixture) assertRestored(t *testing.T) {
	t.Helper()
	data, err := os.ReadFile(f.ChinaList)
	if err != nil || !bytes.Equal(data, f.old) || !f.table[prior] || f.table[added] || f.pendingUpdate() {
		t.Fatalf("rollback failed events=%v pending=%v err=%v", f.events, f.pendingUpdate(), err)
	}
	if f.updateDue() {
		t.Fatal("failure should back off")
	}
}

func TestAddressUpdateRefreshesPolicyOnce(t *testing.T) {
	f := setupSync(t)
	if !f.Policy.Allowed("102.0.0.10") || f.Policy.Allowed("103.0.0.10") {
		t.Fatal("invalid baseline")
	}
	if err := f.Rebuild(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.events, []string{"add 103.0.0.0/24", "delete 102.0.0.0/24"}) || f.probes != 4 || f.pendingUpdate() {
		t.Fatal(f.events, f.probes)
	}
	if f.Policy.Allowed("102.0.0.10") || !f.Policy.Allowed("103.0.0.10") || !f.Policy.Allowed("102.0.0.5") {
		t.Fatal("wrong active policy")
	}
	if f.updateDue() {
		t.Fatal("early retry")
	}
	f.now = f.now.Add(time.Hour)
	if !f.updateDue() {
		t.Fatal("next hourly refresh missing")
	}
	if err := f.syncAddresses(t.Context()); err != nil || !slices.Equal(f.validators, []string{"", "v1"}) || len(f.events) != 2 || f.probes != 4 {
		t.Fatal(err, f.validators, f.events)
	}
	if err := os.WriteFile(f.ExtraList, append(f.extra, []byte("104.0.0.1/32\n")...), 0644); err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(time.Hour)
	if err := f.syncAddresses(t.Context()); err != nil || f.validators[2] != "" {
		t.Fatal("local change must invalidate validator", err)
	}
}

func TestUpdateFailuresRollBack(t *testing.T) {
	for _, test := range []string{"lost-add-ack", "lost-delete-ack", "missing-route", "wired-drift", "wifi-drift", "bad-http", "cancel", "gateway-drift", "wifi-blocked"} {
		t.Run(test, func(t *testing.T) {
			f := setupSync(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			change, probe := f.Updates.Change, f.Updates.Probe
			f.Updates.Change = func(ctx context.Context, args ...string) error {
				err := change(ctx, args...)
				if len(f.events) == 1 && test == "lost-add-ack" || len(f.events) == 2 && test == "lost-delete-ack" {
					return errors.New("lost ack")
				}
				if len(f.events) == 2 {
					switch test {
					case "missing-route":
						delete(f.table, added)
					case "cancel":
						cancel()
					case "gateway-drift":
						f.kernel.hosts["1.1.1.1"] = f.wiredRoute()
					case "wifi-blocked":
						f.kernel.blocks[0] = true
					}
				}
				return err
			}
			f.Updates.Probe = func(ctx context.Context, url string) healthcheck.Result {
				r := probe(ctx, url)
				if f.probes == 3 && test == "wired-drift" {
					r.LocalInterface = f.WiFiInterface
				}
				if f.probes == 4 && test == "wifi-drift" {
					r.LocalInterface = f.WiredInterface
				}
				if f.probes == 4 && test == "bad-http" {
					r.Status = 503
				}
				return r
			}
			if err := f.syncAddresses(ctx); err == nil || len(f.events) == 0 {
				t.Fatal("fault ignored or failed before transaction", err)
			}
			f.assertRestored(t)
			f.now = f.now.Add(15 * time.Minute)
			if !f.updateDue() {
				t.Fatal("retry lost")
			}
		})
	}
}

func TestRollbackCanResumeWithoutDownloading(t *testing.T) {
	f := setupSync(t)
	change := f.Updates.Change
	f.Updates.Change = func(ctx context.Context, args ...string) error {
		if len(f.events) == 1 {
			return errors.New("interrupted")
		}
		return change(ctx, args...)
	}
	if err := f.syncAddresses(t.Context()); err == nil || !f.pendingUpdate() || !f.updateDue() {
		t.Fatal("missing recovery record", err)
	}
	if unlock, err := f.LockBindings(); err == nil {
		unlock()
		t.Fatal("stale DNS route allowed while pending")
	}
	f.Updates.Change = change
	if err := f.Rebuild(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(f.validators) != 1 {
		t.Fatal("downloaded instead of recovering")
	}
	f.assertRestored(t)
}

func TestUpdateRefusesForeignOrAmbiguousEntries(t *testing.T) {
	for _, test := range []string{"conflict", "already-present", "unknown-host", "bad-list", "deploy", "down"} {
		t.Run(test, func(t *testing.T) {
			f := setupSync(t)
			switch test {
			case "conflict":
				f.table[prior] = false
			case "already-present":
				f.table[added] = true
			case "unknown-host":
				f.table[netip.MustParsePrefix("102.0.0.6/32")] = true
			case "bad-list":
				f.source = []byte("{}")
			case "deploy":
				f.Updates.DeploymentLock = func() (func(), error) { return nil, errors.New("busy") }
			case "down":
				f.kernel.blocks[1] = true
			}
			if err := f.syncAddresses(t.Context()); err == nil || len(f.events) > 0 || f.pendingUpdate() {
				t.Fatal("unsafe update", err)
			}
		})
	}
}

func TestPendingRebootAndCommit(t *testing.T) {
	for _, test := range []string{"reboot", "committed", "different-bundle", "wrong-gateway", "corrupt-prefix"} {
		t.Run(test, func(t *testing.T) {
			f := setupSync(t)
			next, d, err := addressPlan(f.old, f.extra, f.source)
			if err != nil {
				t.Fatal(err)
			}
			j := routeJournal{Boot: f.kernel.boot, Wired: f.wiredRoute(), OldHash: digest(f.old), NewHash: digest(next), ExtraHash: digest(f.extra), Delta: d}
			switch test {
			case "reboot":
				j.Boot = "22222222-2222-2222-2222-222222222222"
			case "committed":
				if err := publish(f.ChinaList, next, 0644); err != nil {
					t.Fatal(err)
				}
			case "different-bundle":
				j.ExtraHash = "unexpected"
			case "wrong-gateway":
				j.Wired.Gateway = "192.0.2.11"
			case "corrupt-prefix":
				j.Delta.Add = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
			}
			if err := writeState(f.journalFile(), j); err != nil {
				t.Fatal(err)
			}
			err = f.syncAddresses(t.Context())
			shouldFail := test != "reboot" && test != "committed"
			if (err != nil) != shouldFail || f.pendingUpdate() != shouldFail || len(f.events) != 0 {
				t.Fatal(f.events, err)
			}
			pending, err := f.rebuildPending()
			if err != nil || pending != (test == "reboot") {
				t.Fatal("incorrect rebuild flag", err)
			}
		})
	}
}

func TestUpdateExcludesBindingsOnlyDuringCommit(t *testing.T) {
	f := setupSync(t)
	a, err := f.LockBindings()
	if err != nil {
		t.Fatal(err)
	}
	b, err := f.LockBindings()
	if err != nil {
		a()
		t.Fatal(err)
	}
	if unlock, err := f.bindingLock(syscall.LOCK_EX); !errors.Is(err, healthcheck.ErrBusy) {
		if unlock != nil {
			unlock()
		}
		t.Fatal(err)
	}
	a()
	b()
	writer, err := f.bindingLock(syscall.LOCK_EX)
	if err != nil {
		t.Fatal(err)
	}
	defer writer()
	if release, err := f.LockBindings(); !errors.Is(err, healthcheck.ErrBusy) {
		if release != nil {
			release()
		}
		t.Fatal(err)
	}
}

func TestGuardSchedulesOnlyDueUpdates(t *testing.T) {
	f := setupSync(t)
	kick := 0
	run := f.Run
	f.Run = func(args ...string) (string, error) {
		switch args[0] {
		case "/usr/sbin/networksetup":
			return "", nil
		case "/usr/bin/dig":
			return ";; flags: qr ra; QUERY: 1", nil
		case "/bin/launchctl":
			if slices.Equal(args[1:], []string{"print", ChinaLabel}) {
				return "state = waiting", nil
			}
			if slices.Equal(args[1:], []string{"kickstart", ChinaLabel}) {
				kick++
				return "", nil
			}
			t.Fatal(args)
		}
		return run(args...)
	}
	if err := f.RunOnce(t.Context()); err != nil || kick != 1 {
		t.Fatal(kick, err)
	}
	if err := f.Rebuild(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := f.RunOnce(t.Context()); err != nil || kick != 1 {
		t.Fatal("refresh was scheduled early", kick, err)
	}
	f.now = f.now.Add(time.Hour)
	if err := f.RunOnce(t.Context()); err != nil || kick != 2 {
		t.Fatal("refresh wasn't scheduled", kick, err)
	}
}

func TestOverlappingOverrideAndChangeDuringProbe(t *testing.T) {
	table := map[netip.Prefix]bool{prior: true}
	if err := checkOverrides(table, []byte("102.0.0.0/24"), []byte("102.0.0.0/25"), nil, routeDelta{}); err == nil {
		t.Fatal("missed second half of override")
	}
	f := setupSync(t)
	probe := f.Updates.Probe
	f.Updates.Probe = func(ctx context.Context, url string) healthcheck.Result {
		result := probe(ctx, url)
		if f.probes == 4 {
			delete(f.table, added)
		}
		return result
	}
	if err := f.syncAddresses(t.Context()); err == nil {
		t.Fatal("missing route was published")
	}
	f.assertRestored(t)
}

func TestCompetingAddIsNeverRemovedOnRollback(t *testing.T) {
	f := setupSync(t)
	f.Updates.Change = func(_ context.Context, args ...string) error {
		if args[2] != "add" {
			t.Fatal("deleted a route owned by another writer", args)
		}
		f.table[added] = true
		return &runtimecheck.CommandError{Code: 1, Args: args, Output: "route: writing to routing socket: File exists"}
	}
	if err := f.syncAddresses(t.Context()); err == nil || f.pendingUpdate() || !f.table[added] || !f.table[prior] {
		t.Fatal(err, f.table)
	}
}
