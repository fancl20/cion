package gateway

import (
	"encoding/binary"
	"net/netip"

	"github.com/scionproto/scion/pkg/addr"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"

	"github.com/fancl20/cion/pkg/apps/wireguard"
)

// The offset of the checksum in each segment: behind a TCP header's ports,
// sequence, acknowledgment, and window; behind a UDP header's ports and
// length; behind an ICMP message's type, code, and nothing else.
const (
	tcpChecksum  = 16
	udpChecksum  = 6
	icmpChecksum = 2
)

// toNetwork writes the packet a device's datagram rides the mesh as: the
// transport segment as the device sent it, behind an IPv6 header in place of
// the IPv4 one — the source this node's range around the device's address,
// the destination the exit's range around the internet destination, the
// traffic class copied and the hop limit a router's decrement of the
// device's time to live, the IPv4 options dropped. The segment's checksum
// moves from the IPv4 pseudo-header to the IPv6 one without a pass over the
// segment, so a checksum the device computed wrongly stays wrong; a UDP
// segment the device left unchecked is checked in full, IPv6 taking no
// unchecked datagram; and an echo request becomes an ICMPv6 one.
func toNetwork(ia, exit addr.IA, ip header.IPv4, payload []byte) []byte {
	src := netip.AddrFrom4([4]byte(ip.SourceAddressSlice()))
	dst := netip.AddrFrom4([4]byte(ip.DestinationAddressSlice()))
	protocol := ip.Protocol()
	// ICMP changes number with its header: the Internet Message Protocol in
	// IPv4, its own protocol in IPv6.
	next := protocol
	if tcpip.TransportProtocolNumber(protocol) == header.ICMPv4ProtocolNumber {
		next = uint8(header.ICMPv6ProtocolNumber)
	}
	ofSrc, ofDst := wireguard.Address(ia, src), wireguard.Address(exit, dst)
	out := make([]byte, header.IPv6MinimumSize+len(payload))
	tos, _ := ip.TOS()
	header.IPv6(out).Encode(&header.IPv6Fields{
		TrafficClass:      tos,
		PayloadLength:     uint16(len(payload)),
		TransportProtocol: tcpip.TransportProtocolNumber(next),
		HopLimit:          max(ip.TTL(), 1) - 1,
		SrcAddr:           tcpip.AddrFrom16(ofSrc.As16()),
		DstAddr:           tcpip.AddrFrom16(ofDst.As16()),
	})
	seg := out[header.IPv6MinimumSize:]
	copy(seg, payload)
	length := segmentLength(protocol, payload)
	from := pseudo4(src, dst, protocol, length)
	to := pseudo6(ofSrc, ofDst, next, length)
	switch tcpip.TransportProtocolNumber(protocol) {
	case tcp.ProtocolNumber:
		moveChecksum(seg, tcpChecksum, from, to, false)
	case udp.ProtocolNumber:
		moveChecksum(seg, udpChecksum, from, to, true)
	case header.ICMPv4ProtocolNumber:
		// The message's type moves with its first byte, a word of its sum.
		// ICMPv4 sums its message alone, so no pseudo-header leaves it.
		seg[0] = byte(header.ICMPv6EchoRequest)
		moveChecksum(seg, icmpChecksum,
			typeWord(uint8(header.ICMPv4Echo)),
			fold(to, typeWord(uint8(header.ICMPv6EchoRequest))), false)
	}
	return out
}

// toSite restores an answer to the device's shape: the segment as the exit
// sent it, behind an IPv4 header in place of the IPv6 one — the addresses
// the two of the network carried in their last bits, the traffic class
// copied and the hop limit kept, the datagram marked unfragmentable and
// never identified, for nothing of it fragments. The segment's checksum
// moves from the IPv6 pseudo-header to the IPv4 one, and an ICMPv6 echo
// reply becomes an ICMPv4 one. The caller hands over a segment of TCP, of
// UDP, or an echo reply alone.
func toSite(ip header.IPv6, payload []byte) []byte {
	ofSrc := netip.AddrFrom16([16]byte(ip.SourceAddressSlice()))
	ofDst := netip.AddrFrom16([16]byte(ip.DestinationAddressSlice()))
	src, dst := wireguard.Embedded(ofSrc), wireguard.Embedded(ofDst)
	next := ip.NextHeader()
	// ICMP changes number with its header: its own protocol in IPv6, the
	// Internet Message Protocol in IPv4.
	protocol := next
	if tcpip.TransportProtocolNumber(next) == header.ICMPv6ProtocolNumber {
		protocol = uint8(header.ICMPv4ProtocolNumber)
	}
	out := make([]byte, header.IPv4MinimumSize+len(payload))
	tos, _ := ip.TOS()
	v4 := header.IPv4(out)
	v4.Encode(&header.IPv4Fields{
		TOS:         tos,
		TotalLength: uint16(len(out)),
		Flags:       header.IPv4FlagDontFragment,
		TTL:         ip.HopLimit(),
		Protocol:    protocol,
		SrcAddr:     tcpip.AddrFrom4(src.As4()),
		DstAddr:     tcpip.AddrFrom4(dst.As4()),
	})
	v4.SetChecksum(^v4.CalculateChecksum())
	seg := out[header.IPv4MinimumSize:]
	copy(seg, payload)
	length := segmentLength(protocol, payload)
	from := pseudo6(ofSrc, ofDst, next, length)
	to := pseudo4(src, dst, protocol, length)
	switch tcpip.TransportProtocolNumber(next) {
	case tcp.ProtocolNumber:
		moveChecksum(seg, tcpChecksum, from, to, false)
	case udp.ProtocolNumber:
		moveChecksum(seg, udpChecksum, from, to, false)
	case header.ICMPv6ProtocolNumber:
		// The message's type moves with its first byte, a word of its sum;
		// ICMPv4 sums its message alone.
		seg[0] = byte(header.ICMPv4EchoReply)
		moveChecksum(seg, icmpChecksum,
			fold(from, typeWord(uint8(header.ICMPv6EchoReply))), typeWord(uint8(header.ICMPv4EchoReply)), false)
	}
	return out
}

// segmentLength is the length the segment's checksum covers: a UDP segment
// names its own, every other is as long as it is.
func segmentLength(protocol uint8, payload []byte) int {
	if tcpip.TransportProtocolNumber(protocol) == udp.ProtocolNumber &&
		len(payload) >= header.UDPMinimumSize {
		return int(header.UDP(payload).Length())
	}
	return len(payload)
}

// moveChecksum rewrites the checksum seg[offset:] names from one
// pseudo-header's to the other's. A checksum that stands moves by the
// difference, so a wrong one stays wrong, and none moves the same way, for
// a segment may rightly sum to none, which one's complement spells 0x0000
// or 0xffff alike. UDP alone leaves a segment unchecked — mayBeUnchecked —
// and its blank checksum is computed over the segment instead, IPv6 taking
// no unchecked datagram. A result of zero is written as all ones, for a UDP
// checksum of zero names an unchecked datagram.
func moveChecksum(seg []byte, offset int, from, to uint16, mayBeUnchecked bool) {
	var sum uint16
	switch old := binary.BigEndian.Uint16(seg[offset:]); {
	case old == 0 && mayBeUnchecked:
		sum = ^fold(to, onesSum(seg))
	default:
		sum = recheck(old, from, to)
	}
	if sum == 0 {
		sum = 0xffff
	}
	binary.BigEndian.PutUint16(seg[offset:], sum)
}

// typeWord is what an ICMP message's type adds to its sum: the message's
// first word, the type in its high byte.
func typeWord(typ uint8) uint16 { return uint16(typ) << 8 }

// recheck moves a checksum from one pseudo-header to another: the segment's
// own sum stands, so the checksum changes by the difference between the two
// pseudo-header sums.
func recheck(checksum, from, to uint16) uint16 {
	return ^fold(^checksum, ^from, to)
}

// pseudo4 is the one's-complement sum of the IPv4 pseudo-header a segment's
// checksum covers: the two addresses, the protocol, and the length.
func pseudo4(src, dst netip.Addr, protocol uint8, length int) uint16 {
	s, d := src.As4(), dst.As4()
	var size [2]byte
	binary.BigEndian.PutUint16(size[:], uint16(length))
	return onesSum(s[:], d[:], []byte{0, protocol}, size[:])
}

// pseudo6 is the one's-complement sum of the IPv6 pseudo-header: the two
// addresses, the length in thirty-two bits, the protocol, and the padding.
func pseudo6(src, dst netip.Addr, protocol uint8, length int) uint16 {
	s, d := src.As16(), dst.As16()
	var size [4]byte
	binary.BigEndian.PutUint32(size[:], uint32(length))
	return onesSum(s[:], d[:], size[:], []byte{0, 0, 0, protocol})
}

// onesSum is the one's-complement sum of the parts, each read as sixteen-bit
// words big-endian, an odd part's last byte padded with a zero.
func onesSum(parts ...[]byte) uint16 {
	var sum uint32
	for _, part := range parts {
		for i := 0; i+1 < len(part); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(part[i:]))
		}
		if len(part)%2 != 0 {
			sum += uint32(part[len(part)-1]) << 8
		}
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return uint16(sum)
}

// fold is the one's-complement sum of the words, in sixteen bits.
func fold(words ...uint16) uint16 {
	var sum uint32
	for _, word := range words {
		sum += uint32(word)
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return uint16(sum)
}
