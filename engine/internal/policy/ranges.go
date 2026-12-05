package policy

import (
	"cmp"
	"net/netip"
	"slices"
	"sort"
)

// IPv4Ranges holds inclusive bounds. Call Merge after adding entries and
// before using Contains, including when building a replacement rule set.
type IPv4Ranges [][2]uint32

func (rs *IPv4Ranges) AddPrefix(p netip.Prefix) {
	if !p.IsValid() || !p.Addr().Is4() {
		return
	}
	first := toUint32(p.Masked().Addr())
	last := first | ^(uint32(0xffffffff) << (32 - p.Bits()))
	*rs = append(*rs, [2]uint32{first, last})
}

func (rs IPv4Ranges) Merge() IPv4Ranges {
	slices.SortFunc(rs, func(a, b [2]uint32) int {
		return cmp.Or(cmp.Compare(a[0], b[0]), cmp.Compare(a[1], b[1]))
	})
	out := rs[:0]
	for _, r := range rs {
		n := len(out)
		if n > 0 && uint64(r[0]) <= uint64(out[n-1][1])+1 {
			out[n-1][1] = max(out[n-1][1], r[1])
			continue
		}
		out = append(out, r)
	}
	if len(out) < cap(out)/2 {
		return slices.Clone(out)
	}
	return out
}

func (rs IPv4Ranges) Contains(ip netip.Addr) bool {
	if !ip.Is4() {
		return false
	}
	value := toUint32(ip)
	i := sort.Search(len(rs), func(i int) bool { return rs[i][1] >= value })
	return i < len(rs) && rs[i][0] <= value
}
