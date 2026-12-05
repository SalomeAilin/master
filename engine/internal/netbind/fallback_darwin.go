package netbind

import (
	"errors"
	"net"
	"syscall"

	"golang.org/x/net/route"
)

// FallbackBlocks reads the two unscoped IPv4 reject entries directly. A host
// route can obscure either prefix in a lookup of an individual destination.
func FallbackBlocks() ([2]bool, error) {
	lo, err := net.InterfaceByName("lo0")
	if err != nil {
		return [2]bool{}, err
	}
	const table = route.RIBType(syscall.NET_RT_FLAGS)
	data, err := route.FetchRIB(syscall.AF_INET, table, syscall.RTF_REJECT)
	if err != nil {
		return [2]bool{}, err
	}
	msgs, err := route.ParseRIB(table, data)
	if err != nil {
		return [2]bool{}, err
	}
	return fallbackEntries(msgs, lo.Index)
}

func fallbackEntries(msgs []route.Message, loopback int) ([2]bool, error) {
	var blocked [2]bool
	const required = syscall.RTF_UP | syscall.RTF_GATEWAY | syscall.RTF_REJECT
	for _, msg := range msgs {
		r, ok := msg.(*route.RouteMessage)
		if !ok {
			return [2]bool{}, errors.New("unexpected IPv4 routing table record")
		}
		if r.Err != nil {
			return [2]bool{}, r.Err
		}
		if r.Index != loopback || r.Flags&required != required || r.Flags&(syscall.RTF_HOST|syscall.RTF_IFSCOPE) != 0 {
			continue
		}
		if len(r.Addrs) <= syscall.RTAX_NETMASK {
			return [2]bool{}, errors.New("incomplete reject route")
		}
		dst, dok := r.Addrs[syscall.RTAX_DST].(*route.Inet4Addr)
		gw, gok := r.Addrs[syscall.RTAX_GATEWAY].(*route.Inet4Addr)
		mask, mok := r.Addrs[syscall.RTAX_NETMASK].(*route.Inet4Addr)
		if !dok || !gok || !mok {
			return [2]bool{}, errors.New("incomplete IPv4 reject route addresses")
		}
		if gw.IP != [4]byte{127, 0, 0, 1} || mask.IP != [4]byte{128} {
			continue
		}
		switch dst.IP {
		case [4]byte{}:
			blocked[0] = true
		case [4]byte{128}:
			blocked[1] = true
		}
	}
	return blocked, nil
}
