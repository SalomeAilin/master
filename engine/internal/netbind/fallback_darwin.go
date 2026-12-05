package netbind

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

const rejectTable = route.RIBType(syscall.NET_RT_FLAGS)

// RoutingBootID identifies the kernel that holds the current routing table.
func RoutingBootID() (string, error) { return unix.Sysctl("kern.bootsessionuuid") }

// Look up exact prefixes in the routing table even when a host route shadows them.
func FallbackBlocks() (FallbackRoutes, error) {
	data, err := route.FetchRIB(syscall.AF_INET, rejectTable, syscall.RTF_REJECT)
	if err != nil {
		return FallbackRoutes{}, fmt.Errorf("read IPv4 reject routing table: %w", err)
	}
	return parseFallbackRIB(data, func(index int) (string, error) {
		iface, err := net.InterfaceByIndex(index)
		if err != nil {
			return "", err
		}
		return iface.Name, nil
	})
}

func parseFallbackRIB(data []byte, ifaceName func(int) (string, error)) (FallbackRoutes, error) {
	var blocks FallbackRoutes
	for len(data) > 0 {
		var h syscall.RtMsghdr
		if _, err := binary.Decode(data, binary.NativeEndian, &h); err != nil {
			return FallbackRoutes{}, err
		}
		n := int(h.Msglen)
		if h.Version != syscall.RTM_VERSION || h.Type != syscall.RTM_GET || n < syscall.SizeofRtMsghdr || n > len(data) {
			return FallbackRoutes{}, errors.New("invalid Darwin IPv4 routing table record")
		}
		// In a Darwin rt_msghdr the next field after errno is the use count.
		// x/net/route v0.57's RouteMessage.Err reads that next field.
		if h.Errno != 0 {
			return FallbackRoutes{}, syscall.Errno(h.Errno)
		}
		record := data[:n]
		data = data[n:]
		const required = syscall.RTF_UP | syscall.RTF_REJECT
		if h.Flags&required != required || h.Flags&(syscall.RTF_HOST|syscall.RTF_IFSCOPE) != 0 {
			continue
		}
		msgs, err := route.ParseRIB(rejectTable, record)
		if err != nil {
			return FallbackRoutes{}, err
		}
		if len(msgs) != 1 {
			return FallbackRoutes{}, errors.New("incomplete Darwin routing table record")
		}
		r, ok := msgs[0].(*route.RouteMessage)
		if !ok || len(r.Addrs) <= syscall.RTAX_NETMASK {
			return FallbackRoutes{}, errors.New("incomplete reject route")
		}
		dst, dok := r.Addrs[syscall.RTAX_DST].(*route.Inet4Addr)
		mask, mok := r.Addrs[syscall.RTAX_NETMASK].(*route.Inet4Addr)
		if !dok || !mok {
			return FallbackRoutes{}, errors.New("incomplete IPv4 reject route addresses")
		}
		if mask.IP != [4]byte{128} || (dst.IP != [4]byte{} && dst.IP != [4]byte{128}) {
			continue
		}
		i := int(dst.IP[0] >> 7)
		gw, gok := r.Addrs[syscall.RTAX_GATEWAY].(*route.Inet4Addr)
		const staticReject = required | syscall.RTF_GATEWAY | syscall.RTF_STATIC
		const knownFlags = staticReject | syscall.RTF_DONE | syscall.RTF_PRCLONING | syscall.RTF_CLONING | syscall.RTF_IFREF | unix.RTF_GLOBAL
		if !gok || r.Flags&staticReject != staticReject || r.Flags&^knownFlags != 0 || blocks[i] != (Route{}) {
			return FallbackRoutes{}, fmt.Errorf("conflicting reject route for %s/1", netip.AddrFrom4(dst.IP))
		}
		iface, err := ifaceName(r.Index)
		if err != nil {
			return FallbackRoutes{}, err
		}
		blocks[i] = Route{Interface: iface, Gateway: netip.AddrFrom4(gw.IP).String(), Reject: true}
	}
	return blocks, nil
}
