package routing

import (
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"network-owned-engine/internal/netbind"
)

// Replay one verified outage, followed by the kernel attaching the same
// reject prefixes to the recovered Wi-Fi gateway. The next guard has no
// in-memory state from the process that added those routes.
func reconnectFixture(t *testing.T) (*Guard, *kernel) {
	t.Helper()
	g, k := fixture(t)
	if up, err := g.Foreign(); up || err != nil || !k.routes().BothOnLoopback() {
		t.Fatal(up, err, k.routes())
	}
	if owned, err := g.loadOwnership(k.routes(), Route{}); err != nil || owned != [2]bool{true, true} {
		t.Fatal("unrecorded install", owned, err)
	}
	k.wifi = true
	k.defaultRoute = Route{Gateway: g.WiFiGateway, Interface: g.WiFiInterface}
	reject := k.defaultRoute
	reject.Reject = true
	k.blockRoute = netbind.FallbackRoutes{reject, reject}
	k.calls = nil
	next := New(g.Config)
	next.BootID, next.Run, next.HasIPv4, next.ReadBlocks, next.Log = g.BootID, g.Run, g.HasIPv4, g.ReadBlocks, g.Log
	return next, k
}

func TestRecoveredWiFiRemovesReboundRoutesFromEarlierWorker(t *testing.T) {
	for _, stage := range []string{"both moved", "mixed gateways", "new DHCP gateway", "host shadows lower half", "wired default", "partial retry"} {
		t.Run(stage, func(t *testing.T) {
			g, k := reconnectFixture(t)
			run := g.Run
			switch stage {
			case "mixed gateways":
				k.blockRoute[0] = fallbackReject
			case "new DHCP gateway":
				const gateway = "198.51.100.254"
				k.defaultRoute.Gateway = gateway
				k.hosts[gateway] = k.defaultRoute
				for i := range k.blockRoute {
					k.blockRoute[i].Gateway = gateway
				}
				g.Run = func(args ...string) (string, error) {
					if slices.Equal(args, []string{"/usr/sbin/ipconfig", "getpacket", g.WiFiInterface}) {
						return "router (ip_mult): {" + gateway + "}\n", nil
					}
					return run(args...)
				}
			case "wired default":
				k.defaultRoute = Route{Gateway: g.WiredGateway, Interface: g.WiredInterface}
			case "host shadows lower half":
				g.Run = func(args ...string) (string, error) {
					if slices.Equal(args, []string{"/sbin/route", "-n", "get", blockSamples[0]}) {
						return "interface: en1\ngateway: 198.51.100.1\nflags: <UP,GATEWAY,HOST>\n", nil
					}
					return run(args...)
				}
			case "partial retry":
				g.Run = func(args ...string) (string, error) {
					if slices.Equal(args, []string{"/sbin/route", "-n", "delete", "-net", blockNetworks[1], g.WiFiGateway}) {
						return "", errors.New("route temporarily busy")
					}
					return run(args...)
				}
				if up, err := g.Foreign(); up || err == nil || k.blocks != [2]bool{false, true} {
					t.Fatal(up, err, k.blocks)
				}
				if owned, err := g.loadOwnership(k.routes(), Route{}); err != nil || owned != [2]bool{false, true} {
					t.Fatal(owned, err)
				}
				g.Run = run
			}
			if up, err := g.Foreign(); !up || err != nil || k.blocks != [2]bool{} {
				t.Fatal(up, err, k.blocks, actions(k))
			}
			if _, err := os.Lstat(g.fallbackFile()); !os.IsNotExist(err) {
				t.Fatal("completed receipt retained", err)
			}
			if stage == "both moved" && !slices.Equal(actions(k), []string{"block:delete", "block:delete"}) {
				t.Fatal(actions(k))
			}
			if stage == "wired default" && !slices.Equal(actions(k), []string{"block:change", "block:change", "default:change", "block:delete", "block:delete"}) {
				t.Fatal(actions(k))
			}
			k.calls = nil
			if up, err := g.Foreign(); !up || err != nil || len(actions(k)) != 0 {
				t.Fatal("repeated recovery", up, err, actions(k))
			}
		})
	}
}

func TestRecoveryPreservesUnownedOrChangedPrefixes(t *testing.T) {
	for _, kind := range []string{"no receipt", "different boot", "different interface pair", "other gateway", "other interface", "observed replacement", "corrupt receipt", "receipt symlink", "prefix changes before delete"} {
		t.Run(kind, func(t *testing.T) {
			g, k := reconnectFixture(t)
			switch kind {
			case "no receipt":
				if err := os.Remove(g.fallbackFile()); err != nil {
					t.Fatal(err)
				}
			case "different boot":
				k.boot = "22222222-2222-2222-2222-222222222222"
			case "different interface pair":
				g.WiredInterface = "en9"
			case "other gateway":
				k.blockRoute[1].Gateway = "198.51.100.77"
			case "other interface":
				k.blockRoute[1].Interface = "utun9"
			case "observed replacement":
				k.blocks[1] = false
				if owned, err := g.loadOwnership(k.routes(), Route{}); err != nil || owned[1] {
					t.Fatal(owned, err)
				}
				k.blocks[1] = true
			case "corrupt receipt":
				if err := os.WriteFile(g.fallbackFile(), []byte("{"), 0600); err != nil {
					t.Fatal(err)
				}
			case "receipt symlink":
				if err := os.Rename(g.fallbackFile(), g.fallbackFile()+".old"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(g.fallbackFile()+".old", g.fallbackFile()); err != nil {
					t.Fatal(err)
				}
			case "prefix changes before delete":
				read := g.ReadBlocks
				reads := 0
				g.ReadBlocks = func() (netbind.FallbackRoutes, error) {
					reads++
					if reads == 2 {
						k.blockRoute[0].Gateway = "198.51.100.77"
					}
					return read()
				}
			}
			if up, err := g.Foreign(); up || err == nil || len(actions(k)) != 0 || k.blocks != [2]bool{true, true} {
				t.Fatal(up, err, k.blocks, actions(k))
			}
			if kind == "other gateway" || kind == "prefix changes before delete" {
				for i := range k.blockRoute {
					k.blockRoute[i].Gateway = g.WiFiGateway
				}
				if up, err := g.Foreign(); up || err == nil || len(actions(k)) != 0 {
					t.Fatal("ownership revived after observed replacement", up, err, actions(k))
				}
			}
		})
	}
}

func TestFallbackReceiptRejectsUnknownOrRepeatedPrefixes(t *testing.T) {
	for _, extra := range []string{`"prefixes":[]`, `"prefixes":["0.0.0.0/1",null]`, `"prefixes":["0.0.0.0/1","0.0.0.0/1"]`, `"prefixes":["128.0.0.0/8"]`, `"prefixes":["0.0.0.0/1"],"extra":true`, `"prefixes":["0.0.0.0/1"]}{}`} {
		g, k := reconnectFixture(t)
		content := `{"boot":"` + k.boot + `","wired":"` + g.WiredInterface + `","wifi":"` + g.WiFiInterface + `",` + extra + `}`
		if err := os.WriteFile(g.fallbackFile(), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := g.loadOwnership(k.routes(), k.defaultRoute); err == nil {
			t.Fatal("accepted malformed receipt", extra)
		}
		if up, err := g.Foreign(); up || err == nil || len(actions(k)) != 0 {
			t.Fatal(up, err, actions(k), extra)
		}
	}
}

func TestFallbackRemembersFirstAddWhenSecondFails(t *testing.T) {
	g, k := fixture(t)
	run := g.Run
	g.Run = func(args ...string) (string, error) {
		if slices.Equal(args, []string{"/sbin/route", "-n", "add", "-net", blockNetworks[1], fallbackReject.Gateway, "-reject"}) {
			owned, err := g.loadOwnership(k.routes(), Route{})
			if err != nil || owned != [2]bool{true, false} {
				t.Fatal("first route was not recorded before the second add", owned, err)
			}
			return "", errors.New("second add failed")
		}
		return run(args...)
	}
	if up, err := g.Foreign(); up || err == nil || k.blocks != [2]bool{true, false} {
		t.Fatal(up, err, k.blocks)
	}
	g.Run = run
	k.wifi = true
	k.defaultRoute = Route{Gateway: g.WiFiGateway, Interface: g.WiFiInterface}
	k.blockRoute[0] = Route{Gateway: g.WiFiGateway, Interface: g.WiFiInterface, Reject: true}
	if up, err := g.Foreign(); !up || err != nil || k.blocks != [2]bool{} {
		t.Fatal(up, err, k.blocks)
	}
}

func TestFallbackClaimsOnlySuccessfullyAddedPrefixes(t *testing.T) {
	g, k := fixture(t)
	base := g.Run
	g.Run = func(args ...string) (string, error) {
		if len(args) > 5 && args[2] == "add" && args[4] == blockNetworks[0] {
			k.blocks[0] = true
			return "", errors.New("another writer installed the route first")
		}
		return base(args...)
	}
	if online, err := g.Foreign(); online || err != nil {
		t.Fatal(online, err)
	}
	if owned, err := g.loadOwnership(k.routes(), Route{}); err != nil || owned != [2]bool{false, true} {
		t.Fatal(owned, err)
	}
	k.wifi = true
	k.defaultRoute = Route{Gateway: g.WiFiGateway, Interface: g.WiFiInterface}
	k.blockRoute[0] = Route{Gateway: g.WiFiGateway, Interface: g.WiFiInterface, Reject: true}
	k.calls = nil
	if up, err := g.Foreign(); up || err == nil || !strings.Contains(err.Error(), "unowned") || len(actions(k)) != 0 {
		t.Fatal(up, err, actions(k))
	}
}

func TestUnsafeReceiptStillAllowsInstallingMissingProtection(t *testing.T) {
	g, k := fixture(t)
	if err := os.WriteFile(g.fallbackFile(), []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if up, err := g.Foreign(); up || err == nil || !k.routes().BothOnLoopback() || !slices.Equal(actions(k), []string{"block:add", "block:add"}) {
		t.Fatal(up, err, actions(k))
	}
}
