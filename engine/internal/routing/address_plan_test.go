package routing

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"network-owned-engine/internal/netbind"
	"network-owned-engine/internal/policy"
	"network-owned-engine/internal/runtimecheck"
)

// Optionally compare two local snapshots without running a worker or
// contacting a rule server. The optional kernel comparison is read-only.
func TestLocalAddressPlan(t *testing.T) {
	dir := os.Getenv("NETWORK_TEST_ADDRESS_DIR")
	if dir == "" {
		t.Skip("no local fixtures selected")
	}
	read := func(name string) []byte {
		v, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	old, extra, source := read("china_ip_list.txt"), read("domestic_extra_routes.txt"), read("network-domain-rules-independent/china.json")
	next, ops, err := addressPlan(old, extra, source)
	if err != nil {
		t.Fatal(err)
	}
	again, second, err := addressPlan(next, extra, source)
	if err != nil || string(next) != string(again) || len(second.Add)+len(second.Retire) != 0 {
		t.Fatalf("unstable second pass: %v", err)
	}
	t.Logf("add=%d retire=%d repeated_changes=0", len(ops.Add), len(ops.Retire))
	if os.Getenv("NETWORK_TEST_ADDRESS_TABLE") == "1" {
		want, err := netbind.LookupRoute(runtimecheck.Run, HealthTargets[0])
		if err != nil {
			t.Fatal(err)
		}
		table, err := netbind.StaticPrefixes(want)
		if err != nil {
			t.Fatal(err)
		}
		if err := ops.check(table); err != nil {
			t.Fatal(err)
		}
		if err := checkOverrides(table, old, next, extra, ops); err != nil {
			t.Fatal(err)
		}
	}
}

func testLists() (base, extra, source []byte) {
	var networks []string
	for _, ip := range HealthTargets {
		networks = append(networks, ip+"/32")
	}
	networks = append(networks, "101.0.0.0/16", guardTarget+"/32")
	base = []byte(strings.Join(networks, "\n") + "\n102.0.0.0/24\n")
	extra = []byte("102.0.0.5/32\n")
	source = []byte(fmt.Sprintf(`{"version":2,"rules":[{"ip_cidr":["%s","103.0.0.0/24","2001:db8::/32"]}]}`, strings.Join(networks, `","`)))
	return
}

func TestPlanProtectsExtraAndRejectsUnexpectedFeed(t *testing.T) {
	base, extra, source := testLists()
	next, ops, err := addressPlan(base, append(extra, []byte("102.0.0.0/24\n")...), source)
	if err != nil || len(ops.Retire) != 0 || len(ops.Add) != 1 || ops.Add[0].String() != "103.0.0.0/24" || !strings.HasPrefix(string(next), policy.ManagedHeader) {
		t.Fatalf("%v %v", ops, err)
	}
	for _, bad := range []string{"0.0.0.0/0", "10.0.0.0/8", "127.0.0.0/24", "192.0.0.0/8", "198.18.0.0/15", "103.0.0.1/24", "8.8.8.0/24", "1.1.1.0/24", "101.0.0.0/24", "103.0.0.0/8", "::ffff:10.0.0.1/128"} {
		if _, _, err := addressPlan(base, extra, []byte(strings.Replace(string(source), "103.0.0.0/24", bad, 1))); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	for _, bad := range []string{"", string(source) + " {}", strings.Replace(string(source), HealthTargets[0], "103.0.1.1", 1), strings.Replace(string(source), "ip_cidr", "domain", 1)} {
		if _, _, err := addressPlan(base, extra, []byte(bad)); err == nil {
			t.Error("accepted incomplete document")
		}
	}
}

func TestRetainPrefixesAcrossCoalescingAndSplitting(t *testing.T) {
	old, _ := listPrefixes([]byte("103.0.0.0/25\n103.0.0.128/25\n101.0.0.0/24\n"))
	want, _ := listPrefixes([]byte("103.0.0.0/24\n101.0.0.0/26\n101.0.0.128/25\n"))
	next := retainPrefixes(old, ranges(want))
	d := delta(old, next, nil)
	if !slices.Equal(ranges(want), ranges(next)) || len(d.Add) != 2 || !slices.Equal(d.Retire, []netip.Prefix{netip.MustParsePrefix("101.0.0.0/24")}) {
		t.Fatal(d)
	}
}
