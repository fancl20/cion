package egress

import (
	"encoding/binary"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"golang.org/x/net/icmp"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"

	"github.com/fancl20/cion/pkg/apps/wireguard"
)

// icmpSocket is the datagram ICMP socket the echo relay rides.
type icmpSocket interface {
	WriteTo(b []byte, dst netip.Addr) error
	ReadFrom(b []byte) (int, netip.Addr, error)
	Close() error
}

// osICMPSocket is the unprivileged ping socket.
type osICMPSocket struct {
	conn *icmp.PacketConn
}

// openICMPSocket opens the unprivileged ping socket, which the system offers
// only to the groups its ping group range names.
func openICMPSocket() (icmpSocket, error) {
	conn, err := icmp.ListenPacket("udp4", "0.0.0.0")
	if err != nil {
		return nil, err
	}
	return &osICMPSocket{conn: conn}, nil
}

func (s *osICMPSocket) WriteTo(b []byte, dst netip.Addr) error {
	_, err := s.conn.WriteTo(b, &net.UDPAddr{IP: dst.AsSlice()})
	return err
}

func (s *osICMPSocket) ReadFrom(b []byte) (int, netip.Addr, error) {
	n, from, err := s.conn.ReadFrom(b)
	if err != nil {
		return 0, netip.Addr{}, err
	}
	udp, ok := from.(*net.UDPAddr)
	if !ok {
		return 0, netip.Addr{}, net.InvalidAddrError(from.String())
	}
	ip, ok := netip.AddrFromSlice(udp.IP)
	if !ok {
		return 0, netip.Addr{}, net.InvalidAddrError(from.String())
	}
	return n, ip.Unmap(), nil
}

func (s *osICMPSocket) Close() error { return s.conn.Close() }

// echo is one echo request as a packet for the internet carried it.
type echo struct {
	// src and dst are the packet's source and destination as written: the
	// host that sent it, and the internet destination it pinged — the
	// address its reply returns from, in the family the request came in.
	src, dst netip.Addr
	// target is the IPv4 address pinged.
	target netip.Addr
	// id and seq are the host's own identifier and sequence.
	id, seq uint16
	// payload is the request's data.
	payload []byte
}

// echoFlow is one echo request in flight: where its reply returns.
type echoFlow struct {
	// src and dst are the request's source and destination as written: the
	// host that sent it, and the internet destination it pinged, the one
	// source its reply comes from.
	src, dst netip.Addr
	// target is the IPv4 address pinged, the one the reply must come from.
	target netip.Addr
	// id and seq are the host's own identifier and sequence, restored on
	// the reply.
	id, seq uint16
	// sent is when the request left, which the echo timeout counts from.
	sent time.Time
}

// parseEcho reads the echo request of an ICMP packet the delivery handed
// over — IPv4, or IPv6 of the network with the IPv4 destination in its
// address. An IPv4 fragment, a malformed one, and any ICMP but an echo
// request report false.
func parseEcho(pkt []byte) (echo, bool) {
	var e echo
	var request []byte
	switch {
	case isIPv4(pkt):
		ip := header.IPv4(pkt)
		if !ip.IsValid(len(pkt)) || ip.More() || ip.FragmentOffset() != 0 ||
			len(ip.Payload()) < header.ICMPv4MinimumSize {
			return echo{}, false
		}
		request = ip.Payload()
		if header.ICMPv4(request).Type() != header.ICMPv4Echo {
			return echo{}, false
		}
		e.src = addressToNetip(ip.SourceAddress())
		e.dst = addressToNetip(ip.DestinationAddress())
		e.target = e.dst
	case isOfNetwork(pkt):
		ip := header.IPv6(pkt)
		if !ip.IsValid(len(pkt)) || len(ip.Payload()) < header.ICMPv6EchoMinimumSize {
			return echo{}, false
		}
		request = ip.Payload()
		if header.ICMPv6(request).Type() != header.ICMPv6EchoRequest {
			return echo{}, false
		}
		e.src = addressToNetip(ip.SourceAddress())
		e.dst = addressToNetip(ip.DestinationAddress())
		e.target = wireguard.Embedded(e.dst)
	default:
		return echo{}, false
	}
	// An echo's identifier, sequence, and data follow its type, code, and
	// checksum at the same offsets in both ICMPs.
	e.id = binary.BigEndian.Uint16(request[4:6])
	e.seq = binary.BigEndian.Uint16(request[6:8])
	e.payload = request[header.ICMPv4MinimumSize:]
	return e, true
}

// relayEcho relays one echo request a host sent toward the internet, by
// either family's address: it leaves the node's own ICMP socket as an IPv4
// echo toward the IPv4 address pinged, under a relay sequence the reply is
// demultiplexed by, the system rewriting the identifier to the socket's own;
// its mapping waits for the reply under the echo bound and the echo timeout.
// Other ICMP, a fragment, a malformed packet, a request past the echo bound,
// and every request where the system offers no ping socket drop and count.
func (a *App) relayEcho(pkt []byte) {
	ask, ok := parseEcho(pkt)
	if !ok {
		a.cnt.droppedPackets.Add(1)
		return
	}
	a.mtx.Lock()
	defer a.mtx.Unlock()
	if a.stopped || a.echoSocket == nil || len(a.echoes) >= a.echoBound {
		a.cnt.droppedPackets.Add(1)
		return
	}
	seq := a.echoSeq
	a.echoSeq++
	relay := header.ICMPv4(make([]byte, header.ICMPv4MinimumSize+len(ask.payload)))
	relay.SetType(header.ICMPv4Echo)
	relay.SetSequence(seq)
	copy(relay.Payload(), ask.payload)
	if err := a.echoSocket.WriteTo(relay, ask.target); err != nil {
		a.cnt.droppedPackets.Add(1)
		slog.Debug("Egress relaying an echo request", "dst", ask.target, "err", err)
		return
	}
	a.echoes[seq] = echoFlow{
		src: ask.src, dst: ask.dst, target: ask.target,
		id: ask.id, seq: ask.seq, sent: time.Now(),
	}
}

// relayEchoReplies takes the echo replies the internet returns on the
// socket until it closes, each rewritten to the request its relay sequence
// names and routed to the request's host in the family it came in. A reply
// no mapping names, or one from another source than the IPv4 address
// pinged, is dropped.
func (a *App) relayEchoReplies(socket icmpSocket) {
	buf := make([]byte, 64<<10)
	for {
		n, from, err := socket.ReadFrom(buf)
		if err != nil {
			return
		}
		if n < header.ICMPv4MinimumSize {
			continue
		}
		reply := header.ICMPv4(buf[:n])
		if reply.Type() != header.ICMPv4EchoReply {
			continue
		}
		a.mtx.Lock()
		flow, ok := a.echoes[reply.Sequence()]
		ok = ok && flow.target == from
		if ok {
			delete(a.echoes, reply.Sequence())
		}
		a.mtx.Unlock()
		if ok {
			a.router.Route(echoReplyPacket(flow, reply.Payload()))
		}
	}
}

// echoReplyPacket builds the packet returning an echo reply to its host, in
// the family the request came in: from the destination the host pinged, to
// the host, under the host's own identifier and sequence, with fresh
// checksums.
func echoReplyPacket(flow echoFlow, payload []byte) []byte {
	if !flow.dst.Is4() {
		return overlayEchoReply(flow, payload)
	}
	pkt := make([]byte, header.IPv4MinimumSize+header.ICMPv4MinimumSize+len(payload))
	ip := header.IPv4(pkt)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(pkt)),
		TTL:         64,
		Protocol:    uint8(header.ICMPv4ProtocolNumber),
		SrcAddr:     tcpip.AddrFrom4(flow.dst.As4()),
		DstAddr:     tcpip.AddrFrom4(flow.src.As4()),
	})
	ip.SetChecksum(internetChecksum(pkt[:header.IPv4MinimumSize]))
	reply := header.ICMPv4(ip.Payload())
	reply.SetType(header.ICMPv4EchoReply)
	reply.SetIdent(flow.id)
	reply.SetSequence(flow.seq)
	copy(reply.Payload(), payload)
	reply.SetChecksum(internetChecksum(reply))
	return pkt
}

// overlayEchoReply builds the IPv6 packet returning an echo reply to a host
// that pinged through an address of the network: an ICMPv6 echo reply whose
// checksum covers the IPv6 pseudo-header of the request's addresses, which
// it swaps.
func overlayEchoReply(flow echoFlow, payload []byte) []byte {
	size := header.IPv6MinimumSize + header.ICMPv6EchoMinimumSize + len(payload)
	pkt := make([]byte, size)
	ip := header.IPv6(pkt)
	ip.Encode(&header.IPv6Fields{
		PayloadLength:     uint16(header.ICMPv6EchoMinimumSize + len(payload)),
		TransportProtocol: header.ICMPv6ProtocolNumber,
		HopLimit:          64,
		SrcAddr:           tcpip.AddrFromSlice(flow.dst.AsSlice()),
		DstAddr:           tcpip.AddrFromSlice(flow.src.AsSlice()),
	})
	reply := header.ICMPv6(ip.Payload())
	reply.SetType(header.ICMPv6EchoReply)
	reply.SetIdent(flow.id)
	reply.SetSequence(flow.seq)
	copy(reply.Payload(), payload)
	reply.SetChecksum(header.ICMPv6Checksum(header.ICMPv6ChecksumParams{
		Header: reply,
		Src:    ip.SourceAddress(),
		Dst:    ip.DestinationAddress(),
	}))
	return pkt
}

// internetChecksum is the ones-complement checksum IPv4 and ICMP carry.
func internetChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}
