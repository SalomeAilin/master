// Package netbind pins outgoing IPv4 sockets to one kernel interface.
package netbind

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/net/route"
)

// The index is a hint. Recheck the name on every snapshot because the
// kernel can assign a disconnected adapter's index to another device.
func interfaceSnapshot(name string, family int) (*route.InterfaceMessage, []route.Message, error) {
	read := func(index int) (*route.InterfaceMessage, []route.Message, error) {
		data, err := route.FetchRIB(family, route.RIBTypeInterface, index)
		if err != nil {
			return nil, nil, err
		}
		records, err := route.ParseRIB(route.RIBTypeInterface, data)
		if err != nil {
			return nil, nil, err
		}
		if len(records) != 0 {
			link, ok := records[0].(*route.InterfaceMessage)
			if ok && link.Index == index && link.Name == name && index > 0 {
				return link, records[1:], nil
			}
		}
		return nil, nil, errors.New("egress interface changed during lookup")
	}
	if hint, ok := interfaceIndices.Load(name); ok {
		if link, rest, err := read(hint.(int)); err == nil {
			return link, rest, nil
		}
		interfaceIndices.CompareAndDelete(name, hint)
	}
	device, err := LookupInterface(name)
	if err != nil {
		return nil, nil, err
	}
	return read(device.Index)
}

// IPv4Fingerprint reads the flags and all IPv4 prefixes together. A change
// invalidates node timings, even if the other addresses stay the same.
func IPv4Fingerprint(name string) (string, error) {
	link, records, err := interfaceSnapshot(name, syscall.AF_INET)
	if err != nil {
		return "", err
	}
	return fingerprint(link, records)
}

func fingerprint(link *route.InterfaceMessage, records []route.Message) (string, error) {
	if link.Flags&syscall.IFF_UP == 0 || len(records) == 0 {
		return "", errors.New("no active IPv4 interface")
	}
	var local [2]string
	ipv4 := local[:0]
	for _, record := range records {
		a, ok := record.(*route.InterfaceAddrMessage)
		if !ok || a.Index != link.Index || len(a.Addrs) <= syscall.RTAX_IFA {
			return "", errors.New("unexpected IPv4 interface record")
		}
		ip, hasIP := a.Addrs[syscall.RTAX_IFA].(*route.Inet4Addr)
		mask, hasMask := a.Addrs[syscall.RTAX_NETMASK].(*route.Inet4Addr)
		if !hasIP || !hasMask {
			return "", errors.New("incomplete IPv4 prefix")
		}
		bits, width := net.IPMask(mask.IP[:]).Size()
		if width != 32 {
			return "", errors.New("invalid IPv4 interface mask")
		}
		ipv4 = append(ipv4, netip.PrefixFrom(netip.AddrFrom4(ip.IP), bits).String())
	}
	slices.Sort(ipv4)
	const flags = syscall.IFF_UP | syscall.IFF_RUNNING | syscall.IFF_BROADCAST | syscall.IFF_LOOPBACK | syscall.IFF_POINTOPOINT | syscall.IFF_MULTICAST
	return strconv.Itoa(link.Index) + ":" + strconv.Itoa(link.Flags&flags) + ":" + strings.Join(ipv4, ","), nil
}

func Control(iface string) func(context.Context, string, string, syscall.RawConn) error {
	return func(_ context.Context, network, _ string, raw syscall.RawConn) error {
		if network != "tcp4" && network != "udp4" {
			return errors.New("IPv4 socket required")
		}
		device, _, err := interfaceSnapshot(iface, syscall.AF_LINK)
		if err != nil {
			return err
		}
		if device.Flags&syscall.IFF_UP == 0 {
			return errors.New("egress interface is down")
		}
		var bound error
		if err := raw.Control(func(fd uintptr) {
			bound = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_BOUND_IF, device.Index)
		}); err != nil {
			return err
		}
		return bound
	}
}
