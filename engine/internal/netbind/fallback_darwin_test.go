package netbind

import (
	"encoding/binary"
	"syscall"
	"testing"

	"golang.org/x/net/route"
)

func TestDarwinCompactMaskFromRoutingTable(t *testing.T) {
	var data []byte
	for _, dst := range [][4]byte{{}, {128}} {
		a := []route.Addr{&route.Inet4Addr{IP: dst}, &route.Inet4Addr{IP: [4]byte{127, 0, 0, 1}}, &route.Inet4Addr{IP: [4]byte{128}}}
		r := route.RouteMessage{Type: syscall.RTM_GET, Index: 7, Flags: syscall.RTF_UP | syscall.RTF_GATEWAY | syscall.RTF_REJECT, Addrs: a}
		wire, err := r.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		// Darwin can encode the /1 mask as a five-byte AF_UNSPEC sockaddr
		// followed by three bytes of alignment padding.
		maskOffset := syscall.SizeofRtMsghdr + 2*syscall.SizeofSockaddrInet4
		wire = wire[:maskOffset+8]
		copy(wire[maskOffset:], []byte{5, 0, 0, 0, 128, 0, 0, 0})
		binary.NativeEndian.PutUint16(wire, uint16(len(wire)))
		data = append(data, wire...)
	}
	msgs, err := route.ParseRIB(route.RIBType(syscall.NET_RT_FLAGS), data)
	if err != nil {
		t.Fatal(err)
	}
	if blocked, err := fallbackEntries(msgs, 7); err != nil || blocked != [2]bool{true, true} {
		t.Fatal(blocked, err)
	}
}

func TestOnlyExactUnscopedFallbackEntriesCount(t *testing.T) {
	entry := func(dst, mask, gw [4]byte, flags, index int) *route.RouteMessage {
		a := make([]route.Addr, syscall.RTAX_MAX)
		a[syscall.RTAX_DST] = &route.Inet4Addr{IP: dst}
		a[syscall.RTAX_GATEWAY] = &route.Inet4Addr{IP: gw}
		a[syscall.RTAX_NETMASK] = &route.Inet4Addr{IP: mask}
		return &route.RouteMessage{Index: index, Flags: flags, Addrs: a}
	}
	flags := syscall.RTF_UP | syscall.RTF_GATEWAY | syscall.RTF_REJECT
	mask, gw := [4]byte{128}, [4]byte{127, 0, 0, 1}
	msgs := []route.Message{entry([4]byte{}, mask, gw, flags, 1), entry([4]byte{128}, mask, gw, flags|syscall.RTF_IFSCOPE, 1), entry([4]byte{128}, [4]byte{255}, gw, flags, 1), entry([4]byte{128}, mask, gw, flags, 2), entry([4]byte{128}, mask, [4]byte{127, 0, 0, 2}, flags, 1)}
	if b, err := fallbackEntries(msgs, 1); err != nil || b != [2]bool{true, false} {
		t.Fatal(b, err)
	}
	msgs = append(msgs, entry([4]byte{128}, mask, gw, flags, 1))
	if b, err := fallbackEntries(msgs, 1); err != nil || b != [2]bool{true, true} {
		t.Fatal(b, err)
	}
	msgs = append(msgs, &route.RouteMessage{Index: 1, Flags: flags})
	if _, err := fallbackEntries(msgs, 1); err == nil {
		t.Fatal("incomplete table accepted")
	}
}
