package netbind

import (
	"context"
	"net"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/route"
)

func TestUDPPinningAndUnavailableInterface(t *testing.T) {
	listener, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	for _, iface := range []string{"lo0", "network-interface-that-does-not-exist"} {
		dialer := net.Dialer{Timeout: time.Second, ControlContext: Control(iface)}
		conn, err := dialer.DialContext(context.Background(), "udp4", listener.LocalAddr().String())
		if iface != "lo0" {
			if err == nil {
				conn.Close()
				t.Fatal("missing interface fell back")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write([]byte("pin")); err != nil {
			t.Fatal(err)
		}
		conn.Close()
		listener.SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 16)
		n, _, err := listener.ReadFrom(buf)
		if err != nil || string(buf[:n]) != "pin" {
			t.Fatal(n, err)
		}
	}
}

func TestTCPAndUDPSocketsKeepTheirKernelInterfaceBinding(t *testing.T) {
	loop, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	d := net.Dialer{Timeout: time.Second, ControlContext: Control(loop.Name)}
	for _, network := range []string{"tcp4", "udp4"} {
		t.Run(network, func(t *testing.T) {
			conn, err := d.Dial(network, ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			raw, err := conn.(syscall.Conn).SyscallConn()
			if err != nil {
				t.Fatal(err)
			}
			var bound int
			var optionErr error
			err = raw.Control(func(fd uintptr) {
				bound, optionErr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_BOUND_IF)
			})
			if err != nil || optionErr != nil || bound != loop.Index {
				t.Fatalf("bound index %d, want %d: control %v, getsockopt %v", bound, loop.Index, err, optionErr)
			}
		})
	}
}

func TestInterfaceSnapshotsVerifyCachedIndex(t *testing.T) {
	loop, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Fatal(err)
	}
	const missing = "split-missing"
	interfaceIndices.Store(missing, loop.Index)
	t.Cleanup(func() { interfaceIndices.Delete(missing); interfaceIndices.Delete(loop.Name) })
	if _, _, err := interfaceSnapshot(missing, syscall.AF_LINK); err == nil {
		t.Fatal("accepted a different interface")
	}
	interfaceIndices.Store(loop.Name, loop.Index+100000)
	if id, err := IPv4Fingerprint(loop.Name); err != nil || id == "" {
		t.Fatal("did not refresh the stale index", err)
	}
	link, _, err := interfaceSnapshot(loop.Name, syscall.AF_LINK)
	if err != nil || link.Index != loop.Index || link.Name != loop.Name {
		t.Fatal("binding used a stale interface", err)
	}
}

func TestIPv4FingerprintCoversAllAddressesAndLinkState(t *testing.T) {
	link := &route.InterfaceMessage{Index: 1, Flags: syscall.IFF_UP}
	address := func(last byte) *route.InterfaceAddrMessage {
		return &route.InterfaceAddrMessage{Index: 1, Addrs: []route.Addr{
			syscall.RTAX_IFA:     &route.Inet4Addr{IP: [4]byte{192, 0, 2, last}},
			syscall.RTAX_NETMASK: &route.Inet4Addr{IP: [4]byte{255, 255, 255, 0}},
		}}
	}
	a, b := address(1), address(2)
	snapshot := func(first, second route.Message) string {
		id, err := fingerprint(link, []route.Message{first, second})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	before := snapshot(a, b)
	if snapshot(b, a) != before || snapshot(a, address(3)) == before {
		t.Fatal("incorrect address comparison")
	}
	link.Flags |= syscall.IFF_RUNNING
	if snapshot(a, b) == before {
		t.Fatal("link state was ignored")
	}
	a.Index++
	if _, err := fingerprint(link, []route.Message{a}); err == nil {
		t.Fatal("accepted an address for another interface")
	}
	link.Flags = 0
	if _, err := fingerprint(link, []route.Message{b}); err == nil {
		t.Fatal("accepted a down interface")
	}
}

func TestInterfaceIndexMustStillBelongToTheConfiguredName(t *testing.T) {
	loop, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Fatal(err)
	}
	const missing = "split-missing"
	interfaceIndices.Store(missing, loop.Index)
	t.Cleanup(func() { interfaceIndices.Delete(missing) })
	if device, err := LookupInterface(missing); err == nil || device != nil {
		t.Fatal("index reused for a different interface", device, err)
	}
	if _, ok := interfaceIndices.Load(missing); ok {
		t.Fatal("kept an index that belongs to another interface")
	}
	interfaceIndices.Store(loop.Name, -1)
	t.Cleanup(func() { interfaceIndices.Delete(loop.Name) })
	for range 2 {
		device, err := LookupInterface(loop.Name)
		if err != nil || device.Name != loop.Name || device.Index != loop.Index || device.Flags != loop.Flags {
			t.Fatal("could not recover the current interface", device, err)
		}
	}
	if hint, ok := interfaceIndices.Load(loop.Name); !ok || hint != loop.Index {
		t.Fatal("stale interface index after lookup", hint)
	}
}
