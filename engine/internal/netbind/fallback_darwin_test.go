package netbind

import (
	"encoding/binary"
	"errors"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

const rejectFlags = syscall.RTF_UP | syscall.RTF_STATIC | syscall.RTF_GATEWAY | syscall.RTF_REJECT

func ribRecord(t *testing.T, dst, gw, mask [4]byte, index, flags int) []byte {
	t.Helper()
	a := []route.Addr{&route.Inet4Addr{IP: dst}, &route.Inet4Addr{IP: gw}, &route.Inet4Addr{IP: mask}}
	r := route.RouteMessage{Type: syscall.RTM_GET, Index: index, Flags: flags, Addrs: a}
	wire, err := r.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	length := syscall.SizeofRtMsghdr + 3*syscall.SizeofSockaddrInet4
	wire = wire[:length]
	binary.NativeEndian.PutUint16(wire, uint16(length))
	return wire
}

func fixtureIface(idx int) (string, error) {
	switch idx {
	case 1:
		return "lo0", nil
	case 7:
		return "en1", nil
	}
	return "", errors.New("unknown interface")
}

func TestDarwinRoutingBootID(t *testing.T) {
	first, err := RoutingBootID()
	if err != nil || len(first) != 36 {
		t.Fatalf("could not read the routing table boot identity: %v", err)
	}
	if again, err := RoutingBootID(); err != nil || again != first {
		t.Fatal("routing table boot identity changed", err)
	}
}

func TestDarwinRIBDistinguishesErrnoFromRouteUse(t *testing.T) {
	var header syscall.RtMsghdr
	gw, mask := [4]byte{127, 0, 0, 1}, [4]byte{128}
	for _, count := range []uint32{0, 2, 5, 8, 150, 402} {
		first := ribRecord(t, [4]byte{}, gw, mask, 1, rejectFlags)
		second := ribRecord(t, [4]byte{128}, gw, mask, 1, rejectFlags)
		binary.NativeEndian.PutUint32(first[unsafe.Offsetof(header.Use):], count)
		binary.NativeEndian.PutUint32(second[unsafe.Offsetof(header.Use):], count+1)
		raw := append(first, second...)
		got, err := parseFallbackRIB(raw, fixtureIface)
		if err != nil || !got.BothOnLoopback() {
			t.Fatalf("use=%d: %v, %v", count, got, err)
		}
		binary.NativeEndian.PutUint32(raw[unsafe.Offsetof(header.Errno):], uint32(syscall.EIO))
		if _, err := parseFallbackRIB(raw, fixtureIface); !errors.Is(err, syscall.EIO) {
			t.Fatal("real errno discarded", err)
		}
	}
}

func TestDarwinCompactMaskFromRoutingTable(t *testing.T) {
	var data []byte
	for i, dst := range [][4]byte{{}, {128}} {
		gw, index, extra := [4]byte{127, 0, 0, 1}, 1, 0
		if i == 1 {
			gw, index, extra = [4]byte{198, 51, 100, 1}, 7, unix.RTF_GLOBAL
		}
		wire := ribRecord(t, dst, gw, [4]byte{128}, index, rejectFlags|syscall.RTF_PRCLONING|extra)
		// A five-byte AF_UNSPEC mask followed by three padding bytes is a /1.
		off := syscall.SizeofRtMsghdr + 2*syscall.SizeofSockaddrInet4
		wire = wire[:off+8]
		copy(wire[off:], []byte{5, 0, 0, 0, 128, 0, 0, 0})
		binary.NativeEndian.PutUint16(wire, uint16(len(wire)))
		data = append(data, wire...)
	}
	got, err := parseFallbackRIB(data, fixtureIface)
	want := FallbackRoutes{LoopbackReject(), {Gateway: "198.51.100.1", Interface: "en1", Reject: true}}
	if err != nil || got != want {
		t.Fatal(got, err)
	}
}

func TestOnlyExactUnscopedFallbackEntriesCount(t *testing.T) {
	gw, mask := [4]byte{127, 0, 0, 1}, [4]byte{128}
	raw := ribRecord(t, [4]byte{}, gw, mask, 1, rejectFlags)
	for _, extra := range [][]byte{
		ribRecord(t, [4]byte{128}, gw, mask, 1, rejectFlags|syscall.RTF_IFSCOPE),
		ribRecord(t, [4]byte{128}, gw, mask, 1, rejectFlags|syscall.RTF_HOST),
		ribRecord(t, [4]byte{128}, gw, [4]byte{255}, 1, rejectFlags),
		ribRecord(t, [4]byte{128}, gw, mask, 1, syscall.RTF_UP|syscall.RTF_GATEWAY),
	} {
		raw = append(raw, extra...)
	}
	if got, err := parseFallbackRIB(raw, fixtureIface); err != nil || got != (FallbackRoutes{LoopbackReject(), {}}) {
		t.Fatal(got, err)
	}
	for _, flags := range []int{rejectFlags | syscall.RTF_PROTO1, rejectFlags | syscall.RTF_BLACKHOLE, rejectFlags &^ syscall.RTF_STATIC} {
		if _, err := parseFallbackRIB(ribRecord(t, [4]byte{128}, gw, mask, 1, flags), fixtureIface); err == nil {
			t.Fatal("accepted conflicting flags", flags)
		}
	}
	if _, err := parseFallbackRIB(append(raw, ribRecord(t, [4]byte{}, gw, mask, 7, rejectFlags)...), fixtureIface); err == nil {
		t.Fatal("duplicate prefix accepted")
	}
	if _, err := parseFallbackRIB(raw[:len(raw)-1], fixtureIface); err == nil {
		t.Fatal("truncated table accepted")
	}
}
