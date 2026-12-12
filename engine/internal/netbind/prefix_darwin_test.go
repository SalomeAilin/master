package netbind

import (
	"net/netip"
	"os"
	"syscall"
	"testing"

	"network-owned-engine/internal/runtimecheck"
)

func TestStaticPrefixConflicts(t *testing.T) {
	flags := syscall.RTF_UP | syscall.RTF_GATEWAY | syscall.RTF_STATIC
	var data []byte
	for i, extra := range []int{0, syscall.RTF_REJECT, syscall.RTF_IFSCOPE, syscall.RTF_BLACKHOLE, syscall.RTF_HOST, 0} {
		index := 7
		if i == 5 {
			index = 1
		}
		data = append(data, ribRecord(t, [4]byte{101, byte(i), 0, 0}, [4]byte{192, 0, 2, 1}, [4]byte{255, 255, 0, 0}, index, flags|extra)...)
	}
	table, err := prefixTable(data, 7, "192.0.2.1")
	if err != nil || len(table) != 5 || !table[netip.MustParsePrefix("101.0.0.0/16")] || !table[netip.MustParsePrefix("101.4.0.0/32")] {
		t.Fatal(table, err)
	}
	for p, match := range table {
		if match && p.Addr().As4()[1] != 0 && p.Bits() != 32 {
			t.Error("unsafe match", p)
		}
	}
	if _, err := prefixTable(data[:len(data)-1], 7, "192.0.2.1"); err == nil {
		t.Fatal("accepted truncated snapshot")
	}
}

func TestLocalStaticSnapshot(t *testing.T) {
	if os.Getenv("NETWORK_TEST_ADDRESS_DIR") == "" {
		t.Skip("no local fixtures selected")
	}
	want, err := LookupRoute(runtimecheck.Run, "223.5.5.5")
	if err != nil {
		t.Fatal(err)
	}
	table, err := StaticPrefixes(want)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, ok := range table {
		if ok {
			count++
		}
	}
	t.Logf("static routes with reference gateway and interface: %d", count)
	if count == 0 {
		t.Fatal("no matching static routes in snapshot")
	}
}
