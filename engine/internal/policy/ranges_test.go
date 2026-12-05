package policy

import (
	"net/netip"
	"slices"
	"testing"
)

func TestMergedRangesPreserveIPv4Membership(t *testing.T) {
	input := prefixes("192.0.2.2/32", "192.0.2.1/31", "192.0.2.1/32", "192.0.2.127/26",
		"255.255.255.255/32", "0.0.0.0/32", "192.0.2.2/32", "2001:db8::/32", "::ffff:192.0.2.0/120")
	var ranges IPv4Ranges
	for _, p := range input {
		ranges.AddPrefix(p)
	}
	ranges.AddPrefix(netip.Prefix{})
	ranges = ranges.Merge()
	if len(ranges) != 4 || !slices.Equal(slices.Clone(ranges), ranges.Merge()) {
		t.Fatal("unexpected merged intervals", ranges)
	}
	for i := range 256 {
		ip := netip.AddrFrom4([4]byte{192, 0, 2, byte(i)})
		want := slices.ContainsFunc(input, func(p netip.Prefix) bool { return p.Contains(ip) })
		if got := ranges.Contains(ip); got != want {
			t.Fatalf("contains %v = %v, want %v", ip, got, want)
		}
	}
	for _, s := range []string{"0.0.0.0", "255.255.255.255"} {
		if !ranges.Contains(netip.MustParseAddr(s)) {
			t.Fatal("lost boundary", s)
		}
	}
	if ranges.Contains(netip.MustParseAddr("255.255.255.254")) {
		t.Fatal("last singleton included its neighbor")
	}
	ranges.AddPrefix(netip.MustParsePrefix("0.0.0.0/0"))
	ranges = ranges.Merge()
	if !slices.Equal(ranges, IPv4Ranges{{0, ^uint32(0)}}) || !ranges.Contains(netip.MustParseAddr("203.0.113.5")) {
		t.Fatal("incomplete /0", ranges)
	}
	for _, ip := range []netip.Addr{{}, netip.MustParseAddr("::1"), netip.MustParseAddr("::ffff:192.0.2.1")} {
		if ranges.Contains(ip) {
			t.Fatal("non-IPv4 lookup matched", ip)
		}
	}
}
