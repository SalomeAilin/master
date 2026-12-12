package routing

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net/netip"
	"slices"
	"strings"

	"network-owned-engine/internal/policy"
)

const (
	guardTarget     = "163.181.253.200"
	maxAddressBytes = 4 << 20
	maxChanges      = 2048
)

type routeDelta struct {
	Add, Retire []netip.Prefix
}

func listPrefixes(data []byte) ([]netip.Prefix, error) {
	var prefixes []netip.Prefix
	for _, line := range strings.Split(string(data), "\n") {
		value, _, _ := strings.Cut(line, "#")
		if value = strings.TrimSpace(value); value != "" {
			p, err := policy.ParsePrefix(value)
			if err != nil {
				return nil, err
			}
			prefixes = append(prefixes, p)
		}
	}
	return prefixes, nil
}

func ranges(ps []netip.Prefix) policy.IPv4Ranges {
	var rs policy.IPv4Ranges
	for _, p := range ps {
		rs.AddPrefix(p)
	}
	return rs.Merge()
}

func countAddresses(rs policy.IPv4Ranges) uint64 {
	var n uint64
	for _, r := range rs {
		n += uint64(r[1]) - uint64(r[0]) + 1
	}
	return n
}

func parseSource(data []byte) (policy.IPv4Ranges, error) {
	var doc struct {
		Version int `json:"version"`
		Rules   []struct {
			CIDR []string `json:"ip_cidr"`
		} `json:"rules"`
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if len(data) > maxAddressBytes || d.Decode(&doc) != nil || d.Decode(new(any)) != io.EOF || doc.Version < 1 || doc.Version > 3 {
		return nil, errors.New("invalid address rule document")
	}
	var rs policy.IPv4Ranges
	var size uint64
	for _, rule := range doc.Rules {
		for _, v := range rule.CIDR {
			p, err := netip.ParsePrefix(v)
			if err != nil || p != p.Masked() || p.Addr().Is4In6() {
				return nil, errors.New("invalid address rule prefix")
			}
			if p.Addr().Is6() {
				continue
			}
			if p.Bits() < 8 || !policy.PublicPrefix(p) || len(rs) >= 32768 {
				return nil, errors.New("unsafe IPv4 address set")
			}
			size += 1 << (32 - p.Bits())
			rs.AddPrefix(p)
		}
	}
	rs = rs.Merge()
	if size == 0 || size != countAddresses(rs) {
		return nil, errors.New("empty or overlapping address set")
	}
	for _, ip := range HealthTargets {
		if !rs.Contains(netip.MustParseAddr(ip)) {
			return nil, errors.New("new address set omits a wired health target")
		}
	}
	for _, ip := range []string{"1.1.1.1", "8.8.8.8", "208.67.222.222"} {
		if rs.Contains(netip.MustParseAddr(ip)) {
			return nil, errors.New("new address set includes a Wi-Fi reference address")
		}
	}
	return rs, nil
}

func ip4(n uint32) netip.Addr {
	var a [4]byte
	binary.BigEndian.PutUint32(a[:], n)
	return netip.AddrFrom4(a)
}

// Fill uncovered intervals with the largest aligned prefixes. This avoids
// replacing thousands of routes when the upstream only merges neighbours.
func fillGap(out []netip.Prefix, first, end uint64) []netip.Prefix {
	for first < end {
		shift := min(bits.TrailingZeros64(first), bits.Len64(end-first)-1)
		out = append(out, netip.PrefixFrom(ip4(uint32(first)), 32-shift))
		first += 1 << shift
	}
	return out
}

func retainPrefixes(old []netip.Prefix, target policy.IPv4Ranges) []netip.Prefix {
	slices.SortFunc(old, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	var out []netip.Prefix
	i := 0
	for _, r := range target {
		cursor, end := uint64(r[0]), uint64(r[1])+1
		for i < len(old) {
			p := old[i]
			a := p.Addr().As4()
			start := uint64(binary.BigEndian.Uint32(a[:]))
			if start >= end {
				break
			}
			i++
			after := start + (1 << (32 - p.Bits()))
			if start < cursor || after > end {
				continue
			}
			out = append(fillGap(out, cursor, start), p)
			cursor = after
		}
		out = fillGap(out, cursor, end)
	}
	return out
}

func delta(old, next, extra []netip.Prefix) routeDelta {
	diff := func(a, b []netip.Prefix) []netip.Prefix {
		seen := make(map[netip.Prefix]bool, len(b)+len(extra))
		for _, ps := range [][]netip.Prefix{b, extra} {
			for _, p := range ps {
				seen[p] = true
			}
		}
		var out []netip.Prefix
		for _, p := range a {
			if !seen[p] {
				out = append(out, p)
				seen[p] = true
			}
		}
		return out
	}
	return routeDelta{Add: diff(next, old), Retire: diff(old, next)}
}

func addressPlan(base, extras, source []byte) ([]byte, routeDelta, error) {
	old, err := listPrefixes(base)
	if err != nil {
		return nil, routeDelta{}, err
	}
	extra, err := listPrefixes(extras)
	if err != nil {
		return nil, routeDelta{}, err
	}
	target, err := parseSource(source)
	if err != nil {
		return nil, routeDelta{}, err
	}
	// The guard already requires this host on Ethernet even when the feed
	// no longer covers its whole CDN prefix. Preserve only the single host.
	target.AddPrefix(netip.MustParsePrefix(guardTarget + "/32"))
	target = target.Merge()
	current := ranges(old)
	union := append(slices.Clone(current), target...).Merge()
	changed := 2*countAddresses(union) - countAddresses(current) - countAddresses(target)
	if len(current) == 0 || changed*100 > 2*countAddresses(current) {
		return nil, routeDelta{}, fmt.Errorf("refusing change of %d IPv4 addresses", changed)
	}
	next := retainPrefixes(old, target)
	d := delta(old, next, extra)
	if len(d.Add)+len(d.Retire) > maxChanges || len(next) > 32768 || !slices.Equal(ranges(next), target) {
		return nil, routeDelta{}, errors.New("excessive or inconsistent route delta")
	}
	var data bytes.Buffer
	data.WriteString(policy.ManagedHeader)
	for _, p := range next {
		fmt.Fprintln(&data, p)
	}
	return data.Bytes(), d, nil
}
