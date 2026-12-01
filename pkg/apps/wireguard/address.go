package wireguard

import (
	"encoding/binary"
	"net/netip"

	"github.com/scionproto/scion/pkg/addr"
)

// Network is the overlay's IPv6 network: a unique-local /48 that every
// node's range is a slice of, the counterpart of the tailnet range. An
// address of it carries an IPv4 address in its last 32 bits — an IPv4 packet
// rides the mesh as IPv6 with this network around its addresses, nowhere
// else.
var Network = netip.MustParsePrefix("fd63:69:6f6e::/48")

// networkBase is the network's first address: its prefix, zero-padded to
// the 128 bits an address of the range is built in.
var networkBase = Network.Masked().Addr().As16()

// Range returns the node's range of the network: the network's prefix, six
// bytes of the node's ISD-AS — the ISD's last and the AS's last five — and
// nothing beside. The /96 holds the whole IPv4 address space and derives
// from the ISD-AS alone, with no assignment and no directory field. A packet
// addressed into it is the node's: its internet exit unwraps the IPv4
// address an address of it carries.
func Range(ia addr.IA) netip.Prefix {
	return netip.PrefixFrom(overlayAddress(ia, [4]byte{}), 96)
}

// Address returns the overlay address of the IPv4 address v4 inside the node
// ia's range: the address a host or a site's device behind the node holds in
// the network, and the address the internet is reached at through the node.
func Address(ia addr.IA, v4 netip.Addr) netip.Addr {
	host := v4.As16()
	return overlayAddress(ia, [4]byte(host[12:]))
}

// Embedded returns the IPv4 address an address carries: the address itself
// for an IPv4 one, and the last 32 bits for any other — the IPv4 address an
// overlay address was built around.
func Embedded(addr netip.Addr) netip.Addr {
	b := addr.As16()
	return netip.AddrFrom4([4]byte(b[12:]))
}

// overlayAddress builds the address of the network's prefix around a node's
// ISD-AS and an IPv4 address's bytes: the ISD's last byte, then the AS
// without its first. A node's ISD comes from the private range, which a byte
// holds, and a generated AS is the private range's marker beside forty bits,
// so the range names the node alone; an AS pinned with another first byte
// shares its range with every node whose last forty bits match.
func overlayAddress(ia addr.IA, host [4]byte) netip.Addr {
	var bytes [8]byte
	binary.BigEndian.PutUint64(bytes[:], uint64(ia))
	var b [16]byte
	copy(b[:6], networkBase[:6])
	b[6] = bytes[1]
	copy(b[7:12], bytes[3:8])
	copy(b[12:], host[:])
	return netip.AddrFrom16(b)
}
