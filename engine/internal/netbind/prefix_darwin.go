package netbind

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// StaticPrefixes reads exact unscoped IPv4 gateway entries. A lookup for
// one address would also match covering networks or a cached host route.
// A false value records a conflict which the updater must leave alone.
func StaticPrefixes(want Route) (map[netip.Prefix]bool, error) {
	iface, err := LookupInterface(want.Interface)
	if err != nil {
		return nil, err
	}
	data, err := route.FetchRIB(syscall.AF_INET, route.RIBTypeRoute, 0)
	if err != nil {
		return nil, err
	}
	return prefixTable(data, iface.Index, want.Gateway)
}

func prefixTable(data []byte, index int, gateway string) (map[netip.Prefix]bool, error) {
	table := make(map[netip.Prefix]bool)
	for len(data) > 0 {
		var h syscall.RtMsghdr
		if _, err := binary.Decode(data, binary.NativeEndian, &h); err != nil {
			return nil, err
		}
		n := int(h.Msglen)
		if n < syscall.SizeofRtMsghdr || n > len(data) || h.Version != syscall.RTM_VERSION || h.Type != syscall.RTM_GET || h.Errno != 0 {
			return nil, errors.New("invalid IPv4 routing table record")
		}
		record := data[:n]
		data = data[n:]
		if h.Flags&(syscall.RTF_IFSCOPE|syscall.RTF_WASCLONED) != 0 || h.Flags&syscall.RTF_GATEWAY == 0 {
			continue
		}
		messages, err := route.ParseRIB(route.RIBTypeRoute, record)
		if err != nil || len(messages) != 1 {
			return nil, errors.New("incomplete IPv4 gateway record")
		}
		msg, ok := messages[0].(*route.RouteMessage)
		if !ok || len(msg.Addrs) <= syscall.RTAX_GATEWAY {
			return nil, errors.New("missing IPv4 gateway fields")
		}
		dst, ok := msg.Addrs[syscall.RTAX_DST].(*route.Inet4Addr)
		if !ok {
			return nil, errors.New("unknown IPv4 route destination")
		}
		width := 32
		if h.Flags&syscall.RTF_HOST == 0 {
			if dst.IP == [4]byte{} {
				continue
			}
			if len(msg.Addrs) <= syscall.RTAX_NETMASK {
				return nil, errors.New("missing route mask")
			}
			mask, ok := msg.Addrs[syscall.RTAX_NETMASK].(*route.Inet4Addr)
			if !ok {
				return nil, errors.New("invalid IPv4 route mask")
			}
			width, _ = net.IPMask(mask.IP[:]).Size()
			if width == 0 {
				return nil, errors.New("non-contiguous IPv4 route mask")
			}
		}
		p := netip.PrefixFrom(netip.AddrFrom4(dst.IP), width)
		gw, ok := msg.Addrs[syscall.RTAX_GATEWAY].(*route.Inet4Addr)
		const required = syscall.RTF_UP | syscall.RTF_STATIC | syscall.RTF_GATEWAY
		const allowed = required | syscall.RTF_HOST | syscall.RTF_DONE | syscall.RTF_PRCLONING | syscall.RTF_CLONING | syscall.RTF_IFREF | unix.RTF_GLOBAL
		_, duplicate := table[p]
		table[p] = !duplicate && p == p.Masked() && ok && msg.Index == index && netip.AddrFrom4(gw.IP).String() == gateway && msg.Flags&required == required && msg.Flags & ^allowed == 0
	}
	return table, nil
}
