package gateway

import (
	"log/slog"
	"net/netip"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"

	"github.com/fancl20/cion/pkg/apps/wireguard"
)

// deliver takes a packet the router hands over for an address of the site, a
// device's decryption or the node's own egress's answer alike: an answer to
// a flow the device opened, from the range of the exit the flow's packets
// were given to, or an error an exit's netstack reported about such a flow —
// either restored to the device's shape and written back through the
// intake. Everything else drops in silence, as a claim's address serves no
// destination: a packet answering no flow the device opened, one from another
// range than its flow's exit, one behind an extension header, and a
// malformed packet.
func (a *App) deliver(pkt []byte) {
	out := a.answerFor(pkt)
	if out == nil {
		a.cnt.droppedPackets.Add(1)
		return
	}
	if a.write(out) {
		a.cnt.answeredPackets.Add(1)
	}
}

// answerFor restores to the device's shape the answer pkt carries, or
// reports nil for a packet no flow of a device of the site answers.
func (a *App) answerFor(pkt []byte) []byte {
	ip := header.IPv6(pkt)
	if !ip.IsValid(len(pkt)) {
		return nil
	}
	payload := ip.Payload()
	ofSrc := netip.AddrFrom16([16]byte(ip.SourceAddressSlice()))
	ofDst := netip.AddrFrom16([16]byte(ip.DestinationAddressSlice()))
	if tcpip.TransportProtocolNumber(ip.NextHeader()) == header.ICMPv6ProtocolNumber {
		return a.icmpFor(ip, payload, ofSrc, ofDst)
	}
	// The answer's flow: the destination is the device and the source the
	// peer, and their ports follow — the segment travels the other way.
	f := flow{
		device:   wireguard.Embedded(ofDst),
		peer:     wireguard.Embedded(ofSrc),
		protocol: ip.NextHeader(),
	}
	var ok bool
	if f.peerPort, f.devicePort, ok = ports(f.protocol, payload); !ok {
		return nil
	}
	if !a.admits(f, ofSrc) {
		return nil
	}
	return toSite(ip, payload)
}

// admits reports whether a packet answers the flow it names: a device of
// the site opened the flow, and the packet comes from the range of the exit
// the flow's packets were given to. The peer's address alone decides
// nothing, for every exit's range holds the same peer. An admitted answer
// is the flow speaking, and its row is touched; a refused one leaves the
// row as it was.
func (a *App) admits(f flow, from netip.Addr) bool {
	exit, ok := a.answer(f)
	if !ok || !wireguard.Range(exit).Contains(from) {
		return false
	}
	a.touch(f)
	return true
}

// icmpFor restores an ICMPv6 message of the exit's to the device's ICMP: an
// echo reply to a flow the device's ping opened, or an error about a TCP or
// UDP flow of its — and nil for every other message.
func (a *App) icmpFor(ip header.IPv6, payload []byte, ofSrc, ofDst netip.Addr) []byte {
	if len(payload) < header.ICMPv6MinimumSize {
		return nil
	}
	icmp := header.ICMPv6(payload)
	switch icmp.Type() {
	case header.ICMPv6EchoReply:
		f := flow{
			protocol:   uint8(header.ICMPv4ProtocolNumber),
			device:     wireguard.Embedded(ofDst),
			peer:       wireguard.Embedded(ofSrc),
			devicePort: icmp.Ident(),
		}
		if !a.admits(f, ofSrc) {
			return nil
		}
		return toSite(ip, payload)
	case header.ICMPv6DstUnreachable, header.ICMPv6PacketTooBig, header.ICMPv6TimeExceeded:
		return a.errorFor(icmp, ofSrc)
	}
	return nil
}

// errorFor restores to the device an error an exit's netstack reported about
// a packet of its flow, as the ICMPv4 error it is: from the internet address
// the exit's address of the network carries, the device's own datagram
// quoted behind its IPv4 header with the first bytes of its segment. The
// quoted datagram must name a TCP or UDP flow the device opened, and the
// error must come from the exit's range and be about a packet the device
// sent toward it.
func (a *App) errorFor(icmp header.ICMPv6, from netip.Addr) []byte {
	quotedAt := header.ICMPv6MinimumSize
	segmentAt := quotedAt + header.IPv6MinimumSize
	if len(icmp) < segmentAt {
		return nil
	}
	kind, code, ok := errorKind(icmp.Type(), icmp.Code())
	if !ok {
		return nil
	}
	quoted := header.IPv6(icmp[quotedAt:])
	protocol := quoted.NextHeader()
	if tcpip.TransportProtocolNumber(protocol) != tcp.ProtocolNumber &&
		tcpip.TransportProtocolNumber(protocol) != udp.ProtocolNumber {
		return nil
	}
	ofPeer := netip.AddrFrom16([16]byte(quoted.DestinationAddressSlice()))
	seg := icmp[segmentAt:]
	f := flow{
		protocol: protocol,
		device:   wireguard.Embedded(netip.AddrFrom16([16]byte(quoted.SourceAddressSlice()))),
		peer:     wireguard.Embedded(ofPeer),
	}
	// The quoted datagram is the device's own: its source port is the
	// device's.
	if f.devicePort, f.peerPort, ok = ports(protocol, seg); !ok {
		return nil
	}
	exit, ok := a.answer(f)
	if !ok || !wireguard.Range(exit).Contains(from) || !wireguard.Range(exit).Contains(ofPeer) {
		return nil
	}
	a.touch(f)

	body := min(len(seg), header.ICMPv4MinimumErrorPayloadSize)
	out := make([]byte, 2*header.IPv4MinimumSize+header.ICMPv4MinimumSize+body)
	header.IPv4(out).Encode(&header.IPv4Fields{
		TotalLength: uint16(len(out)),
		Flags:       header.IPv4FlagDontFragment,
		TTL:         64,
		Protocol:    uint8(header.ICMPv4ProtocolNumber),
		SrcAddr:     tcpip.AddrFrom4(wireguard.Embedded(from).As4()),
		DstAddr:     tcpip.AddrFrom4(f.device.As4()),
	})
	header.IPv4(out).SetChecksum(^header.IPv4(out).CalculateChecksum())
	msg := header.ICMPv4(out[header.IPv4MinimumSize:])
	msg.SetType(kind)
	msg.SetCode(code)
	if kind == header.ICMPv4DstUnreachable && code == header.ICMPv4FragmentationNeeded {
		msg.SetMTU(uint16(max(min(int(icmp.MTU())-header.IPv6MinimumSize+
			header.IPv4MinimumSize, maxDatagram), header.IPv4MinimumMTU)))
	}
	// The quoted datagram in its IPv4 shape, the part an error names a
	// datagram by: its header, and eight bytes of its segment. A stack
	// matches the quote by its addresses and ports; it reads no checksum
	// of the quote.
	tos, _ := quoted.TOS()
	datagram := header.IPv4(msg.Payload())
	datagram.Encode(&header.IPv4Fields{
		TOS:         tos,
		TotalLength: uint16(header.IPv4MinimumSize + quoted.PayloadLength()),
		Flags:       header.IPv4FlagDontFragment,
		TTL:         quoted.HopLimit(),
		Protocol:    protocol,
		SrcAddr:     tcpip.AddrFrom4(f.device.As4()),
		DstAddr:     tcpip.AddrFrom4(f.peer.As4()),
	})
	datagram.SetChecksum(^datagram.CalculateChecksum())
	// The quote holds the datagram's first bytes alone, its header naming
	// the whole: the bytes follow the header where they lie, not at the
	// length it declares.
	copy(datagram[header.IPv4MinimumSize:], seg[:body])
	msg.SetChecksum(header.ICMPv4Checksum(msg, 0))
	return out
}

// errorKind names the ICMPv4 error an ICMPv6 error is, and reports false for
// a message that reports none.
func errorKind(typ header.ICMPv6Type, code header.ICMPv6Code) (header.ICMPv4Type, header.ICMPv4Code, bool) {
	switch typ {
	case header.ICMPv6PacketTooBig:
		return header.ICMPv4DstUnreachable, header.ICMPv4FragmentationNeeded, true
	case header.ICMPv6TimeExceeded:
		if code == header.ICMPv6HopLimitExceeded || code == header.ICMPv6ReassemblyTimeout {
			return header.ICMPv4TimeExceeded, header.ICMPv4Code(code), true
		}
	case header.ICMPv6DstUnreachable:
		switch code {
		case header.ICMPv6NetworkUnreachable:
			return header.ICMPv4DstUnreachable, header.ICMPv4NetUnreachable, true
		case header.ICMPv6Prohibited, header.ICMPv6Policy, header.ICMPv6RejectRoute:
			return header.ICMPv4DstUnreachable, header.ICMPv4AdminProhibited, true
		case header.ICMPv6BeyondScope, header.ICMPv6AddressUnreachable:
			return header.ICMPv4DstUnreachable, header.ICMPv4HostUnreachable, true
		case header.ICMPv6PortUnreachable:
			return header.ICMPv4DstUnreachable, header.ICMPv4PortUnreachable, true
		}
	}
	return 0, 0, false
}

// prohibit reports to the device that no exit is named for its packet.
func (a *App) prohibit(pkt []byte) {
	a.report(header.ICMPv4AdminProhibited, 0, pkt)
}

// tooBig reports to the device the largest datagram the mesh carries.
func (a *App) tooBig(pkt []byte) {
	a.report(header.ICMPv4FragmentationNeeded, maxDatagram, pkt)
}

// report writes back through the intake the error a device's datagram
// earned: from the destination the datagram addressed — the gateway holds no
// address of its own on the site — quoting the datagram's header and the
// first bytes of its payload, the least a stack matches a datagram by.
func (a *App) report(code header.ICMPv4Code, mtu uint16, pkt []byte) {
	ip := header.IPv4(pkt)
	// The segment's first bytes, as many as the intake handed over: a
	// datagram it cut short still names its length in its header.
	quoted := min(len(pkt)-int(ip.HeaderLength()), header.ICMPv4MinimumErrorPayloadSize)
	out := make([]byte, header.IPv4MinimumSize+header.ICMPv4MinimumSize+
		int(ip.HeaderLength())+quoted)
	header.IPv4(out).Encode(&header.IPv4Fields{
		TotalLength: uint16(len(out)),
		TTL:         64,
		Protocol:    uint8(header.ICMPv4ProtocolNumber),
		SrcAddr:     ip.DestinationAddress(),
		DstAddr:     ip.SourceAddress(),
	})
	header.IPv4(out).SetChecksum(^header.IPv4(out).CalculateChecksum())
	msg := header.ICMPv4(out[header.IPv4MinimumSize:])
	msg.SetType(header.ICMPv4DstUnreachable)
	msg.SetCode(code)
	msg.SetMTU(mtu)
	copy(msg.Payload(), pkt[:int(ip.HeaderLength())+quoted])
	msg.SetChecksum(header.ICMPv4Checksum(msg, 0))
	a.cnt.reportedPackets.Add(1)
	a.write(out)
}

// write returns one packet to the site through the intake, and reports
// whether the intake took it.
func (a *App) write(pkt []byte) bool {
	if _, err := a.intake.Write([][]byte{pkt}, 0); err != nil {
		a.cnt.droppedPackets.Add(1)
		slog.Debug("Gateway writing back to the site", "err", err)
		return false
	}
	return true
}
