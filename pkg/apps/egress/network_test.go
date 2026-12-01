package egress

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"

	"github.com/fancl20/cion/pkg/apps/wireguard"
)

// The network's tests: the flows a client opens naming the node its exit by
// its range of the network — an IPv6 packet carrying the IPv4 destination in
// its address — against the lab's IPv4 ones.

// TestServesFlowsNamedByTheNetwork checks the flows a host opens naming the
// node its exit by its range of the network: a TCP flow and a UDP flow from
// the host's address of the network reach the internet destination each
// address carries — the outbound legs dialed toward the IPv4 address alone —
// and the internet's answers return to the host from the very address it
// addressed, a stream long enough to segment both ways.
func TestServesFlowsNamedByTheNetwork(t *testing.T) {
	tcpIPv4 := netip.MustParseAddrPort("198.51.100.7:7")
	udpIPv4 := netip.MustParseAddrPort("198.51.100.9:9")
	tcpDst, udpDst := ofNetwork(tcpIPv4), ofNetwork(udpIPv4)
	internet := map[netip.AddrPort]netip.AddrPort{
		tcpIPv4: reachLab(tcpEcho(t)),
		udpIPv4: reachLab(udpEcho(t)),
	}
	l := newHostLab(t, func(cfg *Config) {
		cfg.Internet = func(dst netip.AddrPort) netip.AddrPort { return internet[dst] }
	})

	conn, err := dialHost(t, l.host, tcpDst)
	if err != nil {
		t.Fatalf("the host's handshake naming the exit by %s: %v", tcpDst, err)
	}
	if got := remoteOf(t, conn); got != tcpDst {
		t.Errorf("the flow's far end = %s, want the address the host named %s", got, tcpDst)
	}
	stream := make([]byte, 200<<10)
	for i := range stream {
		stream[i] = byte(i)
	}
	written := make(chan struct{})
	go func() {
		defer close(written)
		_, _ = conn.Write(stream)
	}()
	_ = conn.SetReadDeadline(time.Now().Add(wait))
	echo := make([]byte, len(stream))
	if _, err := io.ReadFull(conn, echo); err != nil {
		t.Fatalf("reading the stream back: %v", err)
	}
	<-written
	if !bytes.Equal(stream, echo) {
		t.Errorf("the stream came back altered: %d bytes returned against %d sent",
			len(echo), len(stream))
	}

	udp := hostUDP(t, l.host, udpDst)
	if got := roundTrip(t, udp, "udp over the network"); got != "udp over the network" {
		t.Errorf("echo = %q, want %q", got, "udp over the network")
	}
	if got := remoteOf(t, udp); got != udpDst {
		t.Errorf("the datagram flow's far end = %s, want the address the host named %s", got, udpDst)
	}

	l.app.mtx.Lock()
	var legs []netip.AddrPort
	for f := range l.app.tcpFlows {
		legs = append(legs, f.out.RemoteAddr().(*net.TCPAddr).AddrPort())
	}
	for f := range l.app.udpFlows {
		legs = append(legs, f.out.RemoteAddr().(*net.UDPAddr).AddrPort())
	}
	l.app.mtx.Unlock()
	if diff := cmp.Diff([]netip.AddrPort{internet[tcpIPv4], internet[udpIPv4]}, legs,
		cmpopts.EquateComparable(netip.AddrPort{})); diff != "" {
		t.Errorf("the outbound legs' peers (-want +got):\n%s", diff)
	}
	if got := l.app.cnt.droppedPackets.Load(); got != 0 {
		t.Errorf("dropped = %d, want none", got)
	}
}

// TestRefusesTheTailnetNamedByTheNetwork checks an address of the network
// keeps the tailnet out of the internet: a TCP flow whose address carries a
// tailnet address — the node's own among them, which the egress serves in
// IPv4 alone — dials nothing and ends in a reset from the address it named,
// and a UDP flow is declined with an unreachable port.
func TestRefusesTheTailnetNamedByTheNetwork(t *testing.T) {
	var dials atomic.Int64
	l := newLab(t, func(cfg *Config) {
		cfg.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			dials.Add(1)
			var d net.Dialer
			return d.DialContext(ctx, network, reachLab(tcpEcho(t)).String())
		}
	})
	l.claim(t)
	host := netip.AddrPortFrom(labHostOfNetwork, 4000)

	for _, name := range []string{"100.64.9.9", labOwn.String()} {
		named := ofNetwork(netip.AddrPortFrom(netip.MustParseAddr(name), 80))
		if !l.router.send(syn6(host, named)) {
			t.Fatalf("no delivery took the handshake naming the exit by %s", named)
		}
		if pkt := l.router.awaitRouted(t); !isResetTo(pkt, host, named) {
			t.Errorf("the handshake naming the exit by %s was answered with %x, want a reset",
				named, pkt)
		}
	}
	declined := ofNetwork(netip.AddrPortFrom(netip.MustParseAddr("100.64.9.9"), 5353))
	l.router.send(udp6Packet(host, declined, "own"))
	want := icmp6Packet{
		Src: declined.Addr(), Dst: labHostOfNetwork,
		Type: header.ICMPv6DstUnreachable, Code: header.ICMPv6PortUnreachable,
	}
	if diff := cmp.Diff(want, decodeICMP6(t, l.router.awaitRouted(t)),
		cmpopts.EquateComparable(netip.Addr{}),
		cmpopts.IgnoreFields(icmp6Packet{}, "Ident", "Seq", "Payload", "Summed")); diff != "" {
		t.Errorf("the netstack's answer (-want +got):\n%s", diff)
	}
	if got := dials.Load(); got != 0 {
		t.Errorf("the egress dialed %d times toward the tailnet, want none", got)
	}
	if got := l.app.flowCount(); got != 0 {
		t.Errorf("flows held = %d, want none", got)
	}
	if got := l.app.cnt.droppedPackets.Load(); got != 3 {
		t.Errorf("dropped = %d, want the two refused flows and the declined datagram", got)
	}
}

// TestSegmentSizeFollowsTheHeader checks the segment size each family's
// flows advertise: the netstack answers a host's SYN with the bytes the
// overlay's MTU leaves beneath its header — 1240 of an IPv4 one, 1220 of the
// 20-byte-longer IPv6 one — so no segment the exit writes toward a client
// exceeds the MTU on the way, whichever address the client named it by.
func TestSegmentSizeFollowsTheHeader(t *testing.T) {
	synacks := make(chan []byte, 4)
	router := newLabRouter()
	router.tap = func(pkt []byte) {
		if synAckOf(pkt) != nil {
			synacks <- bytes.Clone(pkt)
		}
	}
	l := runLab(t, router, newHostStack(t, router), nil)

	for _, c := range []struct {
		family string
		dst    netip.AddrPort
		want   uint16
	}{
		{"IPv4", tcpEcho(t), wireguard.OverlayMTU - 40},
		{"IPv6", ofNetwork(tcpEcho(t)), wireguard.OverlayMTU - 40 - 20},
	} {
		if _, err := dialHost(t, l.host, c.dst); err != nil {
			t.Fatalf("the host's %s handshake toward %s: %v", c.family, c.dst, err)
		}
		select {
		case pkt := <-synacks:
			if got := mssOf(synAckOf(pkt)); got != c.want {
				t.Errorf("the %s SYN-ACK advertises segments of %d bytes, want %d",
					c.family, got, c.want)
			}
			if len(pkt) > wireguard.OverlayMTU {
				t.Errorf("the %s SYN-ACK is %d bytes, want at most the MTU %d",
					c.family, len(pkt), wireguard.OverlayMTU)
			}
		case <-time.After(wait):
			t.Fatalf("no %s SYN-ACK left the egress", c.family)
		}
	}
}

// TestRelaysEchoNamedByTheNetwork checks the echo relay for a request a site
// names the node its exit by: the request leaves the node's socket as an
// IPv4 echo toward the address the overlay address carries, never entering
// the netstack, and the reply returns to the site's device from the address
// it pinged, under its own identifier and sequence with a checksum over the
// pseudo-header. A reply from another source than the address pinged routes
// nothing.
func TestRelaysEchoNamedByTheNetwork(t *testing.T) {
	l := newLab(t, func(cfg *Config) { cfg.EchoTimeout = time.Hour })
	// A site's device behind a gateway naming the node its exit: the exit
	// reads the IPv4 destination the address carries, and nothing of the
	// device's own address.
	site := wireguard.Address(labIA, netip.MustParseAddr("192.168.1.5"))
	target := netip.MustParseAddr("192.0.2.53")
	named := ofNetwork(netip.AddrPortFrom(target, 0)).Addr()

	before := received(l.app)
	l.router.send(echo6Request(site, named, 0x5252, 9, "over the network"))
	want := relayed{Dst: target, Type: header.ICMPv4Echo, Seq: 0, Payload: "over the network"}
	if diff := cmp.Diff(want, decodeRelayed(l.echo.awaitSent(t)),
		cmpopts.EquateComparable(netip.Addr{})); diff != "" {
		t.Errorf("the relayed request (-want +got):\n%s", diff)
	}
	if got := received(l.app); got != before {
		t.Errorf("the netstack took in %d packets, want none", got-before)
	}
	l.echo.replies <- icmpDatagram{data: echoReply(0, "over the network"), addr: target}
	wantReply := icmp6Packet{
		Src: named, Dst: site, Type: header.ICMPv6EchoReply,
		Ident: 0x5252, Seq: 9, Payload: "over the network", Summed: true,
	}
	if diff := cmp.Diff(wantReply, decodeICMP6(t, l.router.awaitRouted(t)),
		cmpopts.EquateComparable(netip.Addr{})); diff != "" {
		t.Errorf("the reply routed to the site's device (-want +got):\n%s", diff)
	}
	if got := echoCount(l.app); got != 0 {
		t.Errorf("echo mappings held after the reply = %d, want none", got)
	}

	// The next request's reply from a stranger routes nothing ahead of it.
	l.router.send(echo6Request(site, named, 0x5253, 10, "again"))
	l.echo.awaitSent(t)
	l.echo.replies <- icmpDatagram{data: echoReply(1, "again"), addr: netip.MustParseAddr("192.0.2.66")}
	select {
	case pkt := <-l.router.routed:
		t.Fatalf("a reply from a stranger routed %x", pkt)
	case <-time.After(50 * time.Millisecond):
	}
	if got := echoCount(l.app); got != 1 {
		t.Errorf("echo mappings held = %d after the stranger's reply, want the request's", got)
	}
}

// TestDropsLoopbackNamedByTheNetwork checks the node's loopback stays out of
// reach behind an address of the network: a TCP handshake, a UDP datagram,
// and an echo request whose address carries a loopback address drop and
// count, entering neither the netstack nor the relay's socket.
func TestDropsLoopbackNamedByTheNetwork(t *testing.T) {
	l := newLab(t, nil)
	loopback := ofNetwork(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), 0)).Addr()
	syn := header.TCP(make([]byte, header.TCPMinimumSize))
	syn.Encode(&header.TCPFields{
		SrcPort:    4000,
		DstPort:    22,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagSyn,
		WindowSize: 65535,
	})

	before := received(l.app)
	for _, pkt := range [][]byte{
		ip6Packet(labHostOfNetwork, loopback, header.TCPProtocolNumber, syn),
		udp6Packet(netip.AddrPortFrom(labHostOfNetwork, 4000), netip.AddrPortFrom(loopback, 53), "query"),
		echo6Request(labHostOfNetwork, loopback, 1, 1, "ping"),
	} {
		if !l.router.send(pkt) {
			t.Fatalf("no delivery took %x", pkt)
		}
	}
	if got := l.app.cnt.droppedPackets.Load(); got != 3 {
		t.Errorf("dropped = %d, want all three", got)
	}
	if got := received(l.app); got != before {
		t.Errorf("the netstack took in %d packets, want none", got-before)
	}
	if got := len(l.echo.sent); got != 0 {
		t.Errorf("the echo relay sent %d requests, want none", got)
	}
	if got := l.app.flowCount(); got != 0 {
		t.Errorf("flows held = %d, want none", got)
	}
}

// TestDropsWhatTheNetworkCarriesNot checks what an address of the network
// carries into the egress: TCP, UDP, and an echo request alone. A protocol
// the egress carries none of, a packet behind a fragment header, an ICMP
// message that is no echo request, and a packet truncated inside its
// payload drop and count, entering neither the netstack nor the relay's
// socket.
func TestDropsWhatTheNetworkCarriesNot(t *testing.T) {
	l := newLab(t, nil)
	site := wireguard.Address(labIA, netip.MustParseAddr("192.168.1.5"))
	named := ofNetwork(netip.MustParseAddrPort("198.51.100.7:7")).Addr()
	// An echo request's message behind a fragment header, the header's first
	// bytes reading as an echo request themselves: the next header field
	// alone tells the packet apart from one.
	fragmented := append(make([]byte, 8), echo6Request(site, named, 1, 1, "ping")[header.IPv6MinimumSize:]...)
	fragmented[0] = uint8(header.ICMPv6EchoRequest)
	// A well-formed packet with a payload length reaching past its bytes.
	truncated := echo6Request(site, named, 1, 2, "truncated inside")
	header.IPv6(truncated).SetPayloadLength(header.IPv6(truncated).PayloadLength() + 100)
	notEcho := echo6Request(site, named, 1, 3, "no request")
	header.ICMPv6(notEcho[header.IPv6MinimumSize:]).SetType(header.ICMPv6EchoReply)

	before := received(l.app)
	for _, pkt := range [][]byte{
		ip6Packet(site, named, 47, make([]byte, 8)), // GRE
		ip6Packet(site, named, 44, fragmented),
		truncated,
		notEcho,
	} {
		if !l.router.send(pkt) {
			t.Fatalf("no delivery took %x", pkt)
		}
	}
	if got := l.app.cnt.droppedPackets.Load(); got != 4 {
		t.Errorf("dropped = %d, want all four", got)
	}
	if got := received(l.app); got != before {
		t.Errorf("the netstack took in %d packets, want none", got-before)
	}
	if got := len(l.echo.sent); got != 0 {
		t.Errorf("the echo relay sent %d requests, want none", got)
	}
	if got := echoCount(l.app); got != 0 {
		t.Errorf("echo mappings held = %d, want none", got)
	}
}

// TestIPv6OutsideTheNetworkNeverEnters checks the egress carries IPv6 for the
// network alone: a packet outside the network drops and counts on either
// delivery, and so does the network's own packet on the own address's
// delivery — the node serves that address in IPv4 alone — none entering the
// netstack.
func TestIPv6OutsideTheNetworkNeverEnters(t *testing.T) {
	l := newLab(t, nil)
	l.claim(t)
	native := make([]byte, header.IPv6MinimumSize+8)
	header.IPv6(native).Encode(&header.IPv6Fields{
		PayloadLength:     8,
		TransportProtocol: header.UDPProtocolNumber,
		HopLimit:          64,
		DstAddr:           tcpip.AddrFrom16(netip.MustParseAddr("2001:db8::1").As16()),
	})
	own := udp6Packet(netip.AddrPortFrom(labHostOfNetwork, 4000),
		ofNetwork(netip.AddrPortFrom(labOwn, 53)), "own")

	before := received(l.app)
	l.app.deliverDefault(native)
	l.app.deliverOwn(native)
	l.app.deliverOwn(own)
	if got := l.app.cnt.droppedPackets.Load(); got != 3 {
		t.Errorf("dropped = %d, want all three IPv6 packets", got)
	}
	if got := received(l.app); got != before {
		t.Errorf("the netstack took in %d packets, want none", got-before)
	}
}
