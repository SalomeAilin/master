package routing

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"network-owned-engine/internal/netbind"
	"network-owned-engine/internal/runtimecheck"
)

type kernel struct {
	defaultRoute Route
	wifi         bool
	blocks       [2]bool
	blockRoute   netbind.FallbackRoutes
	boot         string
	hosts        map[string]Route
	fault        string
	calls        [][]string
}

func (k *kernel) routes() netbind.FallbackRoutes {
	var result netbind.FallbackRoutes
	for i, present := range k.blocks {
		if present {
			result[i] = k.blockRoute[i]
			if result[i] == (Route{}) {
				result[i] = fallbackReject
			}
		}
	}
	return result
}

func fixture(t *testing.T) (*Guard, *kernel) {
	t.Helper()
	dir := t.TempDir()
	c := Config{DNS: "192.0.2.10", WiredIP: "192.0.2.10", WiredGateway: "192.0.2.1", WiFiGateway: "198.51.100.1", WiredInterface: "en0", WiFiInterface: "en1", WiredService: "Ethernet", WiFiService: "Wi-Fi",
		ChinaList: filepath.Join(dir, "china"), ExtraList: filepath.Join(dir, "extra"), DomainList: filepath.Join(dir, "domains"), DNSConfig: filepath.Join(dir, "dns.conf"), DNSBinary: filepath.Join(dir, "dns"), GuardLock: filepath.Join(dir, "guard.lock"), ChinaLock: filepath.Join(dir, "china.lock"), ForceRebuild: filepath.Join(dir, "force"), GuardLog: filepath.Join(dir, "guard.log")}
	for path, data := range map[string]string{c.ChinaList: "223.5.5.0/24\n119.29.29.0/24\n", c.ExtraList: "223.5.5.5/32\n", c.DomainList: "one.test\ntwo.test\n"} {
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	g := New(c)
	k := &kernel{defaultRoute: Route{Gateway: c.WiredGateway, Interface: c.WiredInterface}, hosts: map[string]Route{}}
	k.boot = "11111111-1111-1111-1111-111111111111"
	g.BootID = func() (string, error) { return k.boot, nil }
	g.ReadBlocks = func() (netbind.FallbackRoutes, error) { return k.routes(), nil }
	g.HasIPv4 = func(iface, expected string) (bool, error) {
		if iface == c.WiFiInterface {
			return k.wifi, nil
		}
		return iface == c.WiredInterface, nil
	}
	g.Log = func(string, ...any) {}
	g.Sleep = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	g.Lookup = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("223.5.5.5")}, nil
	}
	g.Run = func(args ...string) (string, error) {
		k.calls = append(k.calls, append([]string(nil), args...))
		if args[0] == "/usr/sbin/ipconfig" {
			return "router (ip_mult): {198.51.100.1}\n", nil
		}
		if args[0] != "/sbin/route" {
			t.Fatalf("unexpected command %v", args)
		}
		if len(args) < 4 || args[1] != "-n" {
			t.Fatal(args)
		}
		op, target := args[2], args[3]
		if op == "get" {
			r := k.defaultRoute
			switch target {
			case c.WiFiGateway:
				if k.wifi {
					return "interface: " + c.WiFiInterface + "\nflags: <UP,HOST,LLINFO>\n", nil
				} else {
					return "", errors.New("down")
				}
			case c.WiredGateway:
				r = Route{Gateway: c.WiredGateway, Interface: c.WiredInterface}
			default:
				if host, ok := k.hosts[target]; ok {
					r = host
				}
				for i, sample := range blockSamples {
					if target == sample && k.blocks[i] {
						r = k.routes()[i]
					}
				}
			}
			flags := "UP,GATEWAY"
			if r.Reject {
				flags += ",REJECT"
			}
			return fmt.Sprintf("gateway: %s\ninterface: %s\nflags: <%s>\n", r.Gateway, r.Interface, flags), nil
		}
		if target == "default" {
			if op == "delete" {
				return "", nil
			}
			if k.fault == "repair" {
				return "", errors.New("repair failed")
			}
			k.defaultRoute = Route{Gateway: args[4], Interface: args[len(args)-1]}
			return "", nil
		}
		if target == "-net" {
			for i, network := range blockNetworks {
				if args[4] == network {
					if k.fault == "block" && op == "add" || k.fault == "unblock" && op == "delete" {
						return "", errors.New("block transition failed")
					}
					if op == "add" && !slices.Equal(args, []string{"/sbin/route", "-n", "add", "-net", network, "127.0.0.1", "-reject"}) {
						t.Fatal("reject route is not a gateway route", args)
					}
					if op == "delete" && k.routes()[i].Gateway != args[5] {
						return "", errors.New("gateway mismatch")
					}
					if op == "add" && k.blocks[i] {
						return "", errors.New("route exists")
					}
					k.blocks[i] = op == "add" || op == "change"
					k.blockRoute[i] = Route{}
					return "", nil
				}
			}
		}
		if target == "-host" && op == "add" {
			k.hosts[args[4]] = Route{Gateway: args[5], Interface: args[len(args)-1]}
		}
		return "", nil
	}
	return g, k
}

func (g *Guard) blocksActive() bool {
	b, err := g.ReadBlocks()
	return err == nil && b.BothOnLoopback()
}

func actions(k *kernel) []string {
	var out []string
	for _, args := range k.calls {
		if args[0] != "/sbin/route" || args[2] == "get" {
			continue
		}
		switch args[3] {
		case "default":
			out = append(out, "default:"+args[2])
		case "-net":
			out = append(out, "block:"+args[2])
		}
	}
	return out
}

func TestForeignTransitionOrder(t *testing.T) {
	for _, scenario := range []string{"down", "block", "recover", "repair", "unblock", "already-restored"} {
		t.Run(scenario, func(t *testing.T) {
			g, k := fixture(t)
			k.wifi = scenario != "down" && scenario != "block"
			if scenario == "down" {
				k.defaultRoute = Route{Gateway: g.WiFiGateway, Interface: g.WiFiInterface}
			}
			if scenario == "block" || scenario == "repair" || scenario == "unblock" {
				k.fault = scenario
			}
			if scenario == "already-restored" {
				k.defaultRoute = Route{Gateway: g.WiFiGateway, Interface: g.WiFiInterface}
				k.blocks = [2]bool{true, true}
			}
			online, err := g.Foreign()
			trace := actions(k)
			switch scenario {
			case "down":
				if err != nil || online || !slices.Equal(trace, []string{"block:add", "block:add", "default:change"}) || !g.blocksActive() {
					t.Fatal(online, err, trace)
				}
			case "block":
				if err == nil || !slices.Equal(trace, []string{"block:add", "block:add"}) {
					t.Fatal(err, trace)
				}
			case "recover":
				if err != nil || !online || !slices.Equal(trace, []string{"block:add", "block:add", "default:change", "block:delete", "block:delete"}) {
					t.Fatal(online, err, trace)
				}
			case "repair":
				if err == nil || !g.blocksActive() || slices.Contains(trace, "block:delete") {
					t.Fatal(err, trace)
				}
			case "unblock":
				if err == nil || !g.blocksActive() {
					t.Fatal(err, trace)
				}
			case "already-restored":
				if err != nil || !online || !slices.Equal(trace, []string{"block:delete", "block:delete"}) {
					t.Fatal(err, trace)
				}
			}
		})
	}
}

func TestUnreadableDefaultNeverTriggersRepair(t *testing.T) {
	for _, stage := range []string{"initial timeout", "initial partial", "initial missing gateway", "after change", "change timeout"} {
		t.Run(stage, func(t *testing.T) {
			g, k := fixture(t)
			k.wifi = true
			if strings.HasPrefix(stage, "initial") {
				k.defaultRoute = Route{Gateway: g.WiFiGateway, Interface: g.WiFiInterface}
			}
			base := g.Run
			changeCalled := false
			g.Run = func(args ...string) (string, error) {
				if len(args) > 3 && args[2] == "change" && args[3] == "default" {
					changeCalled = true
					if stage == "change timeout" {
						return "", context.DeadlineExceeded
					}
				}
				if slices.Equal(args, []string{"/sbin/route", "-n", "get", "default"}) {
					if stage == "initial missing gateway" {
						return "interface: en1\nflags: <UP,STATIC>\n", nil
					}
					if stage == "initial partial" {
						return "interface: en1\n", nil
					}
					if stage == "initial timeout" || (stage == "after change" && changeCalled) {
						return "", context.DeadlineExceeded
					}
				}
				return base(args...)
			}
			online, err := g.Foreign()
			a := actions(k)
			if online || err == nil || slices.Contains(a, "default:delete") || slices.Contains(a, "default:add") || (strings.HasPrefix(stage, "initial") && len(a) > 0) || (!strings.HasPrefix(stage, "initial") && !changeCalled) {
				t.Fatal(online, err, a)
			}
			g.Run = base
			if online, err := g.Foreign(); !online || err != nil || k.blocks != [2]bool{} {
				t.Fatal("retry", online, err, k.blocks)
			}
		})
	}
}

func TestWiFiObservationAndBarrierOrder(t *testing.T) {
	t.Run("interface inspection failed", func(t *testing.T) {
		g, k := fixture(t)
		g.HasIPv4 = func(string, string) (bool, error) { return false, context.DeadlineExceeded }
		if online, err := g.Foreign(); online || !errors.Is(err, context.DeadlineExceeded) || len(actions(k)) > 0 {
			t.Fatal(online, err, actions(k))
		}
	})
	t.Run("disconnected before default is readable", func(t *testing.T) {
		g, k := fixture(t)
		base := g.Run
		g.Run = func(args ...string) (string, error) {
			if slices.Equal(args, []string{"/sbin/route", "-n", "get", "default"}) {
				if k.blocks != [2]bool{true, true} {
					t.Fatal("default inspected before installing fallback protection")
				}
				return "", context.DeadlineExceeded
			}
			return base(args...)
		}
		if online, err := g.Foreign(); online || !errors.Is(err, context.DeadlineExceeded) || !slices.Equal(actions(k), []string{"block:add", "block:add"}) {
			t.Fatal(online, err, actions(k))
		}
	})
	t.Run("sample bypasses Wi-Fi", func(t *testing.T) {
		g, k := fixture(t)
		k.wifi = true
		k.defaultRoute = Route{Gateway: g.WiFiGateway, Interface: g.WiFiInterface}
		base := g.Run
		g.Run = func(args ...string) (string, error) {
			if slices.Equal(args, []string{"/sbin/route", "-n", "get", blockSamples[0]}) {
				return "gateway: 192.0.2.1\ninterface: en0\nflags: <UP,GATEWAY,HOST>\n", nil
			}
			return base(args...)
		}
		for _, blocks := range [][2]bool{{true, true}, {}} {
			k.blocks = blocks
			if ok, err := g.Foreign(); ok || err == nil || len(actions(k)) > 0 {
				t.Fatal(ok, err, actions(k))
			}
		}
	})
	for _, stage := range []string{"before removal", "after removal"} {
		t.Run(stage, func(t *testing.T) {
			g, k := fixture(t)
			k.wifi = true
			k.defaultRoute = Route{Gateway: g.WiFiGateway, Interface: g.WiFiInterface}
			k.blocks = [2]bool{true, true}
			base := g.Run
			reads := 0
			g.Run = func(args ...string) (string, error) {
				if slices.Equal(args, []string{"/sbin/route", "-n", "get", "default"}) {
					reads++
					if (stage == "before removal" && reads == 2) || (stage == "after removal" && reads == 3) {
						k.defaultRoute = Route{Gateway: g.WiredGateway, Interface: g.WiredInterface}
					}
				}
				return base(args...)
			}
			online, err := g.Foreign()
			if online || err == nil || k.blocks != [2]bool{true, true} || (stage == "before removal" && len(actions(k)) > 0) {
				t.Fatal(online, err, k.blocks, actions(k))
			}
		})
	}
}

func TestConfirmedMissingDefaultIsAdded(t *testing.T) {
	g, k := fixture(t)
	k.wifi = true
	missing := true
	base := g.Run
	g.Run = func(args ...string) (string, error) {
		if slices.Equal(args, []string{"/sbin/route", "-n", "get", "default"}) && missing {
			return "", &runtimecheck.CommandError{Args: args, Code: 1, Output: "route: writing to routing socket: not in table"}
		}
		if len(args) > 3 && args[2] == "add" && args[3] == "default" {
			missing = false
		}
		return base(args...)
	}
	if online, err := g.Foreign(); !online || err != nil || missing || slices.Contains(actions(k), "default:delete") {
		t.Fatal(online, err, actions(k))
	}
}

func TestUnblockUsesExactEntriesWithShadowedSamples(t *testing.T) {
	g, k := fixture(t)
	k.wifi = true
	k.defaultRoute = Route{Gateway: g.WiFiGateway, Interface: g.WiFiInterface}
	k.blocks = [2]bool{true, true}
	base := g.Run
	g.Run = func(args ...string) (string, error) {
		if slices.Equal(args, []string{"/sbin/route", "-n", "get", blockSamples[0]}) {
			return "gateway: 198.51.100.1\ninterface: en1\nflags: <UP,GATEWAY,HOST>\n", nil
		}
		return base(args...)
	}
	k.fault = "unblock"
	if ok, err := g.Foreign(); ok || err == nil || k.blocks != [2]bool{true, true} {
		t.Fatal(ok, err, k.blocks)
	}
	k.fault = ""
	if ok, err := g.Foreign(); !ok || err != nil || k.blocks != [2]bool{} {
		t.Fatal(ok, err, k.blocks)
	}
	g.ReadBlocks = func() (netbind.FallbackRoutes, error) { return netbind.FallbackRoutes{}, errors.New("unavailable") }
	k.calls = nil
	if ok, err := g.Foreign(); ok || err == nil || len(actions(k)) > 0 {
		t.Fatal(ok, err, actions(k))
	}
}

func TestDomainBindingUsesOneSnapshotAndPolicy(t *testing.T) {
	g, k := fixture(t)
	for _, ip := range []string{"8.8.8.8", "127.0.0.1", "999.1.1.1"} {
		if err := g.Bind("untrusted.test", ip); err != nil {
			t.Fatal(err)
		}
	}
	if len(k.calls) != 0 {
		t.Fatal("denied address reached a route command", k.calls)
	}
	if err := g.Bind("domestic.test", "223.5.5.5"); err != nil {
		t.Fatal(err)
	}
	if len(k.calls) != 1 {
		t.Fatal("already correct route was mutated", k.calls)
	}
	k.defaultRoute = Route{Gateway: g.WiFiGateway, Interface: g.WiFiInterface}
	k.calls = nil
	if err := g.Bind("domestic.test", "223.5.5.5"); err != nil {
		t.Fatal(err)
	}
	if !g.matches("223.5.5.5", g.WiredGateway, g.WiredInterface) {
		t.Fatal("route not verified")
	}
	for _, args := range k.calls {
		if slices.Contains(args, "add") && !slices.Contains(args, "-ifp") {
			t.Fatal("binding is scoped instead of ordinary", args)
		}
	}
}

func TestFailedDNSDoesNotStopLaterDomains(t *testing.T) {
	g, k := fixture(t)
	k.defaultRoute = Route{Gateway: g.WiFiGateway, Interface: g.WiFiInterface}
	var names []string
	g.Lookup = func(_ context.Context, name string) ([]netip.Addr, error) {
		names = append(names, name)
		if name == "one.test" {
			return nil, errors.New("DNS unavailable")
		}
		return []netip.Addr{netip.MustParseAddr("223.5.5.5")}, nil
	}
	if err := g.domains(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(names, []string{"one.test", "two.test"}) || !g.matches("223.5.5.5", g.WiredGateway, g.WiredInterface) {
		t.Fatal(names)
	}
}

func TestRebuildRejectsCorruptInputBeforeMutating(t *testing.T) {
	g, k := fixture(t)
	if err := os.WriteFile(g.ExtraList, []byte("223.5.5.5/32\nnot-a-prefix\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := g.Rebuild(context.Background()); err == nil {
		t.Fatal("invalid list accepted")
	}
	if len(k.calls) != 0 {
		t.Fatal("invalid list mutated routes", k.calls)
	}
}

func TestNativeGuardLockBlocksAnOverlappingRun(t *testing.T) {
	g, k := fixture(t)
	// File ownership and the cross-process POSIX behavior are tested by the
	// shared health lock tests; this checks that the routing entry acquires it.
	if err := os.Symlink(g.ChinaList, g.GuardLock); err != nil {
		t.Fatal(err)
	}
	if err := g.RunOnce(context.Background()); err == nil {
		t.Fatal("unsafe lock accepted")
	}
	if len(k.calls) != 0 {
		t.Fatal("network access before locking")
	}
}

func TestDNSRecoveryNeverImportsAnUnsafeBinary(t *testing.T) {
	for _, kind := range []string{"missing", "link", "directory", "writable"} {
		t.Run(kind, func(t *testing.T) {
			g, _ := fixture(t)
			switch kind {
			case "link":
				os.Symlink("/usr/bin/true", g.DNSBinary)
			case "directory":
				os.Mkdir(g.DNSBinary, 0o755)
			case "writable":
				os.WriteFile(g.DNSBinary, []byte("untrusted"), 0o777)
			}
			g.Run = func(...string) (string, error) { t.Fatal("unsafe DNS program executed"); return "", nil }
			if err := g.restartDNS(); err == nil {
				t.Fatal("unsafe DNS binary accepted")
			}
		})
	}
}

func TestExactRouteFieldsAndRejectFlags(t *testing.T) {
	r := ParseRoute("gateway: 192.0.2.100\ninterface: en01\nflags: <UP,GATEWAY,REJECT>\n")
	if r.Gateway == "192.0.2.1" || r.Interface == "en0" || !r.Reject {
		t.Fatal(r)
	}
	if ParseRoute("flags: <UP,GATEWAY>\n").Reject {
		t.Fatal("false reject flag")
	}
	if len(HealthTargets) != 5 || strings.Contains(strings.Join(HealthTargets, ","), " ") {
		t.Fatal(HealthTargets)
	}
}

func TestGuardReconcilesRecoveryAfterDomainScanWithoutFalseRebuild(t *testing.T) {
	g, k := fixture(t)
	for _, ip := range append(append([]string(nil), HealthTargets...), "163.181.253.200") {
		k.hosts[ip] = Route{Gateway: g.WiredGateway, Interface: g.WiredInterface}
	}
	base := g.Run
	g.Run = func(args ...string) (string, error) {
		switch args[0] {
		case "/usr/sbin/networksetup":
			return "", nil
		case "/usr/bin/dig":
			return ";; flags: qr ra; QUERY: 1", nil
		case "/bin/launchctl":
			t.Fatal("DNS lookup failure incorrectly requested a rebuild", args)
		}
		return base(args...)
	}
	g.Lookup = func(context.Context, string) ([]netip.Addr, error) {
		k.wifi = true
		k.defaultRoute = Route{Gateway: g.WiFiGateway, Interface: g.WiFiInterface}
		return nil, errors.New("DNS unavailable")
	}
	if err := g.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if k.blocks != [2]bool{} {
		t.Fatal("recovered Wi-Fi remained blocked")
	}
	if _, err := os.Lstat(g.ForceRebuild); !os.IsNotExist(err) {
		t.Fatal("false rebuild marker", err)
	}
}

func TestGuardRechecksWiFiBetweenSlowLookups(t *testing.T) {
	for _, change := range []string{"recover", "disconnect", "repair-fails"} {
		t.Run(change, func(t *testing.T) {
			g, k := fixture(t)
			for _, ip := range append(append([]string(nil), HealthTargets...), "163.181.253.200") {
				k.hosts[ip] = Route{Gateway: g.WiredGateway, Interface: g.WiredInterface}
			}
			base := g.Run
			g.Run = func(args ...string) (string, error) {
				switch args[0] {
				case "/usr/sbin/networksetup":
					return "", nil
				case "/usr/bin/dig":
					return ";; flags: qr ra; QUERY: 1", nil
				case "/bin/launchctl":
					t.Fatal("transient lookup failure caused a restart or rebuild", args)
				}
				return base(args...)
			}
			if change == "disconnect" {
				k.wifi = true
				k.defaultRoute = Route{Gateway: g.WiFiGateway, Interface: g.WiFiInterface}
			}
			now := time.Unix(100, 0)
			g.Now = func() time.Time { return now }
			calls := 0
			g.Lookup = func(context.Context, string) ([]netip.Addr, error) {
				calls++
				now = now.Add(6 * time.Second)
				if calls == 1 {
					k.wifi = change != "disconnect"
					if change == "repair-fails" {
						k.fault = "repair"
					}
				} else if change == "recover" {
					if k.blocks != [2]bool{} || k.defaultRoute.Interface != g.WiFiInterface {
						t.Fatal("recovery still waits for the whole domain scan", k.blocks, k.defaultRoute)
					}
				} else if k.blocks != [2]bool{true, true} || k.defaultRoute.Interface != g.WiredInterface {
					t.Fatal("fallback became available without verified blocks", k.blocks, k.defaultRoute)
				}
				return nil, errors.New("upstream temporarily unavailable")
			}
			err := g.RunOnce(context.Background())
			if calls != 2 || (err != nil) != (change == "repair-fails") {
				t.Fatal(calls, err)
			}
		})
	}
}

func TestCancelledDomainScanDoesNotRecheckOrBind(t *testing.T) {
	g, k := fixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	g.Lookup = func(context.Context, string) ([]netip.Addr, error) {
		cancel()
		return []netip.Addr{netip.MustParseAddr("223.5.5.5")}, nil
	}
	if err := g.domains(ctx, func() { t.Fatal("recheck after cancellation") }); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if len(k.calls) != 0 {
		t.Fatal("route commands after cancellation", k.calls)
	}
}

func TestRebuildRetainsHealthyStaticRoutes(t *testing.T) {
	g, k := fixture(t)
	if err := g.Rebuild(context.Background()); err != nil {
		t.Fatal(err)
	}
	if trace := actions(k); len(trace) != 0 {
		t.Fatal("healthy routes rebuilt", trace)
	}
}

func TestRebuildRetriesIncompleteRoutes(t *testing.T) {
	for _, cause := range []string{"requested", "unhealthy sample", "cancelled", "interrupted worker"} {
		t.Run(cause, func(t *testing.T) {
			g, k := fixture(t)
			const prefix = "203.0.113.0/24"
			const destination = "203.0.113.7"
			if err := os.WriteFile(g.ChinaList, []byte(prefix+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			wired := Route{Gateway: g.WiredGateway, Interface: g.WiredInterface}
			k.wifi = true
			k.defaultRoute = Route{Gateway: g.WiFiGateway, Interface: g.WiFiInterface}
			for _, sample := range HealthTargets {
				k.hosts[sample] = wired
			}
			switch cause {
			case "unhealthy sample":
				delete(k.hosts, HealthTargets[0])
			case "interrupted worker":
				if err := os.WriteFile(g.rebuildInProgress(), nil, 0600); err != nil {
					t.Fatal(err)
				}
			default:
				if err := os.WriteFile(g.ForceRebuild, nil, 0600); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			attempts := 0
			run := g.Run
			g.Run = func(args ...string) (string, error) {
				if len(args) > 4 && args[2] == "add" && args[4] == prefix {
					attempts++
					if attempts == 1 {
						if cause == "cancelled" {
							cancel()
						}
						return "", errors.New("temporary route error")
					}
					k.hosts[destination] = wired
				}
				return run(args...)
			}
			if err := g.Rebuild(ctx); err == nil || attempts != 1 {
				t.Fatalf("first rebuild: attempts=%d, err=%v", attempts, err)
			} else if cause == "cancelled" && !errors.Is(err, context.Canceled) {
				t.Fatalf("cancelled rebuild returned %v", err)
			}
			k.hosts[HealthTargets[0]] = wired
			for range 2 {
				if err := g.Rebuild(context.Background()); err != nil {
					t.Fatal(err)
				}
				if route := g.route(destination); attempts != 2 || route != wired {
					t.Fatalf("expected one successful retry on wired, got attempts=%d route=%+v", attempts, route)
				}
			}
		})
	}
}

func TestRebuildKeepsRequestMadeDuringPass(t *testing.T) {
	g, _ := fixture(t)
	if err := os.WriteFile(g.ForceRebuild, nil, 0600); err != nil {
		t.Fatal(err)
	}
	run := g.Run
	adds := 0
	g.Run = func(args ...string) (string, error) {
		if len(args) > 4 && args[2] == "add" && args[4] == "119.29.29.0/24" {
			adds++
			if adds == 1 {
				if err := os.WriteFile(g.ForceRebuild, nil, 0600); err != nil {
					t.Fatal(err)
				}
			}
		}
		return run(args...)
	}
	for _, want := range []int{1, 2, 2} {
		if err := g.Rebuild(context.Background()); err != nil {
			t.Fatal(err)
		}
		if adds != want {
			t.Fatalf("expected %d full passes, got %d", want, adds)
		}
	}
}

func TestGuardSchedulesPendingRebuildWithHealthySamples(t *testing.T) {
	g, _ := fixture(t)
	if err := os.WriteFile(g.ForceRebuild, nil, 0600); err != nil {
		t.Fatal(err)
	}
	run := g.Run
	running, kicks := true, 0
	g.Run = func(args ...string) (string, error) {
		switch args[0] {
		case "/usr/sbin/networksetup":
			return "", nil
		case "/usr/bin/dig":
			return ";; flags: qr ra; QUERY: 1", nil
		case "/bin/launchctl":
			if slices.Equal(args[1:], []string{"print", ChinaLabel}) {
				if running {
					return "state = running", nil
				}
				return "state = waiting", nil
			}
			if slices.Equal(args[1:], []string{"kickstart", ChinaLabel}) {
				kicks++
				return "", nil
			}
			t.Fatal(args)
		}
		return run(args...)
	}
	for _, active := range []bool{true, false} {
		running = active
		if err := g.RunOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
		if active && kicks != 0 {
			t.Fatal("guard restarted an active rebuild")
		}
	}
	if kicks != 1 {
		t.Fatalf("guard started the pending rebuild %d times", kicks)
	}
}

func TestUnblockRequiresReadableRoutes(t *testing.T) {
	for _, failure := range []string{"lookup", "verification", "missing interface", "missing flags", "missing gateway"} {
		t.Run(failure, func(t *testing.T) {
			g, k := fixture(t)
			k.wifi = true
			k.defaultRoute = Route{Gateway: g.WiFiGateway, Interface: g.WiFiInterface}
			k.blocks = [2]bool{true, true}
			loggedRecovery := false
			g.Log = func(format string, _ ...any) {
				if strings.Contains(format, "blocks removed") {
					loggedRecovery = true
				}
			}
			run := g.Run
			reads := 0
			g.Run = func(args ...string) (string, error) {
				if slices.Equal(args, []string{"/sbin/route", "-n", "get", blockSamples[1]}) {
					reads++
					switch failure {
					case "missing interface":
						return "flags: <UP,GATEWAY,REJECT>\ngateway: 127.0.0.1\n", nil
					case "missing flags":
						return "interface: lo0\ngateway: 127.0.0.1\n", nil
					case "missing gateway":
						return "interface: lo0\nflags: <UP, GATEWAY, REJECT>\n", nil
					}
					if failure == "lookup" || reads > 1 {
						return "", errors.New("route table unavailable")
					}
				}
				return run(args...)
			}
			if online, err := g.Foreign(); online || err == nil || loggedRecovery {
				t.Fatalf("unverified recovery: online=%t, err=%v, logged=%t", online, err, loggedRecovery)
			}
			if failure != "verification" && k.blocks != [2]bool{true, true} {
				t.Fatalf("changed blocks after an incomplete initial lookup: %v", k.blocks)
			}
			g.Run = run
			if online, err := g.Foreign(); !online || err != nil || k.blocks != [2]bool{} {
				t.Fatalf("retry: online=%t, err=%v, blocks=%v", online, err, k.blocks)
			}
		})
	}
}

func TestMixedDNSAnswersAndUnavailablePolicyStayFailClosed(t *testing.T) {
	g, k := fixture(t)
	g.Lookup = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("223.5.5.5"), netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("119.29.29.29")}, nil
	}
	if err := g.domains(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	for _, args := range k.calls {
		if args[2] != "get" || (args[3] != "223.5.5.5" && args[3] != "119.29.29.29") {
			t.Fatal("denied answer reached routes", args)
		}
	}
	os.Remove(g.ChinaList)
	k.calls = nil
	if err := g.domains(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if len(k.calls) != 0 {
		t.Fatal("missing policy retained old authorization", k.calls)
	}
}

func TestDomesticHostReadFailureKeepsWiredRoute(t *testing.T) {
	g, k := fixture(t)
	const ip = "223.5.5.5"
	want := Route{Gateway: g.WiredGateway, Interface: g.WiredInterface}
	k.hosts[ip] = want
	g.Run = func(args ...string) (string, error) {
		if !slices.Equal(args, []string{"/sbin/route", "-n", "get", ip}) {
			t.Fatalf("route mutation after failed lookup: %v", args)
		}
		return "", context.DeadlineExceeded
	}
	if err := g.Bind("video.example", ip); !errors.Is(err, context.DeadlineExceeded) || k.hosts[ip] != want {
		t.Fatal(err, k.hosts[ip])
	}
}
