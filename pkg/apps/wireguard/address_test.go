package wireguard

import (
	"net/netip"
	"testing"

	"github.com/scionproto/scion/pkg/addr"

	"github.com/fancl20/cion/pkg/core/trust"
)

// generated returns the AS the network draws for a node: the private range's
// marker beside the forty bits of value.
func generated(value uint64) addr.AS {
	return addr.AS(0xfd0000000000 | value&0xffffffffff)
}

// TestRangeDerivesFromTheISDAS checks a node's range of the network: the
// network's prefix, the ISD's last byte, and the AS without its first — a
// masked /96 inside the network that the ISD and the AS each name alone and
// that shares no address with another node's.
func TestRangeDerivesFromTheISDAS(t *testing.T) {
	ia := addr.MustIAFrom(16, generated(0x123456789a))
	nodeRange := Range(ia)
	if want := "fd63:69:6f6e:1012:3456:789a::/96"; nodeRange.String() != want {
		t.Errorf("the range of %s = %s, want %s", ia, nodeRange, want)
	}
	if nodeRange.Bits() != 96 || nodeRange != nodeRange.Masked() {
		t.Errorf("the range of %s = %s, want a masked /96", ia, nodeRange)
	}
	if !Network.Contains(nodeRange.Addr()) {
		t.Errorf("the range %s lies outside the network %s", nodeRange, Network)
	}
	otherISD := Range(addr.MustIAFrom(17, ia.AS()))
	if otherISD.Overlaps(nodeRange) || otherISD == nodeRange {
		t.Errorf("another ISD's range %s overlaps %s", otherISD, nodeRange)
	}
	otherAS := Range(addr.MustIAFrom(16, generated(0x123456789b)))
	if otherAS.Overlaps(nodeRange) || otherAS == nodeRange {
		t.Errorf("another node's range %s overlaps %s", otherAS, nodeRange)
	}
}

// TestRangeKeepsTheASsLastFortyBits checks the AS's place in the range: the
// AS's first byte names nothing, so a node the network drew and the same AS
// pinned with another marker share a range — the premise the range rests
// on, that a network's ASes differ in their last forty bits.
func TestRangeKeepsTheASsLastFortyBits(t *testing.T) {
	drawn := Range(addr.MustIAFrom(16, generated(0x123456789a)))
	pinned := Range(addr.MustIAFrom(16, addr.AS(0xff123456789a)))
	if pinned != drawn {
		t.Errorf("the same AS with another first byte ranges %s, want the drawn node's %s",
			pinned, drawn)
	}
}

// TestRangeHoldsTheDrawnISDAS checks the premises a range rests on against
// the identity the network draws: every ISD fits the byte the range keeps,
// and a drawn AS's first byte is one marker, the byte the range drops.
// Nothing at runtime refuses an identity outside them; this is where the
// trust layer's ranges and the addressing are held together.
func TestRangeHoldsTheDrawnISDAS(t *testing.T) {
	var marker byte
	for i := range 1000 {
		ia, err := trust.GenerateIA()
		if err != nil {
			t.Fatal(err)
		}
		if isd := ia.ISD(); isd > 0xff {
			t.Fatalf("the network draws ISD %d, past the byte a range keeps", isd)
		}
		if first := byte(ia.AS() >> 40); i == 0 {
			marker = first
		} else if first != marker {
			t.Fatalf("the network draws AS %s, whose first byte is not the marker %#x a range drops",
				ia.AS(), marker)
		}
	}
}

// TestAddressEmbedsTheIPv4Address checks the overlay address: the node's
// range around an IPv4 address, whose last 32 bits read back as the address,
// at the edges of the address space and inside it, and a different node
// around the same address.
func TestAddressEmbedsTheIPv4Address(t *testing.T) {
	ia := addr.MustIAFrom(16, generated(0x123456789a))
	for _, c := range []struct{ v4, want string }{
		{"198.51.100.7", "fd63:69:6f6e:1012:3456:789a:c633:6407"},
		{"100.64.1.2", "fd63:69:6f6e:1012:3456:789a:6440:102"},
		{"0.0.0.0", "fd63:69:6f6e:1012:3456:789a::"},
		{"255.255.255.255", "fd63:69:6f6e:1012:3456:789a:ffff:ffff"},
	} {
		v4 := netip.MustParseAddr(c.v4)
		got := Address(ia, v4)
		if got.String() != c.want {
			t.Errorf("the address of %s in %s = %s, want %s", v4, ia, got, c.want)
			continue
		}
		if !Range(ia).Contains(got) {
			t.Errorf("the address %s lies outside the node's range %s", got, Range(ia))
		}
		if back := Embedded(got); back != v4 {
			t.Errorf("the address %s carries %s, want %s", got, back, v4)
		}
		elsewhere := Address(addr.MustIAFrom(17, ia.AS()), v4)
		if elsewhere == got || !Range(addr.MustIAFrom(17, ia.AS())).Contains(elsewhere) {
			t.Errorf("the address of %s in another ISD = %s, want one of that ISD's range", v4, elsewhere)
		}
	}
}

// TestEmbeddedReadsTheIPv4Address checks what an address carries: an IPv4
// address itself, and the address an overlay address was built around.
func TestEmbeddedReadsTheIPv4Address(t *testing.T) {
	ia := addr.MustIAFrom(16, generated(0x123456789a))
	for _, v4 := range []netip.Addr{
		netip.MustParseAddr("192.0.2.1"),
		netip.MustParseAddr("100.64.1.2"),
		netip.MustParseAddr("0.0.0.0"),
	} {
		if got := Embedded(v4); got != v4 {
			t.Errorf("the address %s carries %s, want itself", v4, got)
		}
		if got := Embedded(Address(ia, v4)); got != v4 {
			t.Errorf("the overlay address of %s carries %s, want %s", v4, got, v4)
		}
	}
}
