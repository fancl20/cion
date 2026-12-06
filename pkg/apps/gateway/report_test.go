package gateway

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/scionproto/scion/pkg/addr"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"

	"github.com/fancl20/cion/pkg/apps/wireguard"
)

// echoReply is an echo reply read apart, for go-cmp: where it comes from,
// where it goes, its type, identifier, and sequence, its data, and whether
// both its checksums hold.
type echoReply struct {
	From, To   string
	Type       header.ICMPv4Type
	Ident, Seq uint16
	Data       string
	Sound      bool
}

// readEchoReply reads the echo reply an IPv4 datagram carries.
func readEchoReply(pkt []byte) echoReply {
	ip := header.IPv4(pkt)
	msg := header.ICMPv4(ip.Payload())
	return echoReply{
		From:  netip.AddrFrom4([4]byte(ip.SourceAddressSlice())).String(),
		To:    netip.AddrFrom4([4]byte(ip.DestinationAddressSlice())).String(),
		Type:  msg.Type(),
		Ident: msg.Ident(), Seq: msg.Sequence(),
		Data:  string(msg.Payload()),
		Sound: ip.IsChecksumValid() && header.ICMPv4Checksum(msg, 0) == msg.Checksum(),
	}
}

// echo6 is an ICMPv6 echo message — a request or a reply, as typ says —
// with its identifier, sequence, and payload, and without its checksum.
func echo6(typ header.ICMPv6Type, ident, seq uint16, payload []byte) []byte {
	msg := header.ICMPv6(make([]byte, header.ICMPv6EchoMinimumSize+len(payload)))
	msg.SetType(typ)
	msg.SetIdent(ident)
	msg.SetSequence(seq)
	copy(msg.Payload(), payload)
	return msg
}

// silent is the want of a packet the gateway drops without a word.
var silent *addressed

// refusedBy returns what the report of a datagram must say: the code it is
// refused under, and the datagram quoted by its header and the first eight
// bytes of its segment.
func refusedBy(code header.ICMPv4Code, mtu uint16, pkt []byte) *addressed {
	ip := header.IPv4(pkt)
	return &addressed{
		Src:   netip.AddrFrom4([4]byte(ip.DestinationAddressSlice())).String(),
		Dst:   netip.AddrFrom4([4]byte(ip.SourceAddressSlice())).String(),
		Type:  header.ICMPv4DstUnreachable,
		Code:  code,
		MTU:   mtu,
		Quote: pkt[:header.IPv4MinimumSize],
		Rest:  pkt[header.IPv4MinimumSize:min(len(pkt), header.IPv4MinimumSize+8)],
	}
}

// TestReportsWhatTheDeviceMustKnow checks the gateway's reports and its
// silences. What no exit is named for is refused to the device, the datagram
// quoted; a datagram too large for the mesh is reported too big when it may
// not fragment and refused when it may. What a router drops in silence, the
// gateway drops in silence: a packet from outside the site, a later
// fragment, a destination no router forwards, a protocol or ICMP message no
// exit carries, and a malformed datagram.
func TestReportsWhatTheDeviceMustKnow(t *testing.T) {
	l := newLab(t, nil)
	udp := uint8(header.UDPProtocolNumber)
	icmp := uint8(header.ICMPv4ProtocolNumber)
	stranger := netip.MustParseAddr("10.1.1.1")
	big := datagram(devicePort, peerPort, make([]byte, maxDatagram-header.IPv4MinimumSize-header.UDPMinimumSize+1))
	truncated := site(device, peer, udp, header.IPv4FlagDontFragment, 0,
		datagram(devicePort, peerPort, make([]byte, 1400)))[:wireguard.OverlayMTU]
	prohibited := header.ICMPv4AdminProhibited
	for _, tc := range []struct {
		name string
		send func() []byte
		want *addressed
	}{
		{
			"a datagram too large that may not fragment",
			func() []byte { return site(device, peer, udp, header.IPv4FlagDontFragment, 0, big) },
			refusedBy(header.ICMPv4FragmentationNeeded, maxDatagram, site(device, peer, udp, header.IPv4FlagDontFragment, 0, big)),
		},
		{
			"a datagram too large that may fragment",
			func() []byte { return site(device, peer, udp, 0, 0, big) },
			refusedBy(prohibited, 0, site(device, peer, udp, 0, 0, big)),
		},
		{
			"an oversized datagram the intake handed over cut short",
			func() []byte { return truncated },
			&addressed{
				Src: peer.String(), Dst: device.String(),
				Type: header.ICMPv4DstUnreachable, Code: header.ICMPv4FragmentationNeeded, MTU: maxDatagram,
				Quote: truncated[:header.IPv4MinimumSize],
				Rest:  truncated[header.IPv4MinimumSize : header.IPv4MinimumSize+8],
			},
		},
		{
			"a first fragment",
			func() []byte {
				return site(device, peer, udp, header.IPv4FlagMoreFragments, 0, datagram(devicePort, peerPort, []byte("a fragment")))
			},
			refusedBy(prohibited, 0, site(device, peer, udp, header.IPv4FlagMoreFragments, 0, datagram(devicePort, peerPort, []byte("a fragment")))),
		},
		{"a later fragment", func() []byte {
			return site(device, peer, udp, header.IPv4FlagMoreFragments, 8, make([]byte, 16))
		}, silent},
		{
			"a destination among the site's own addresses",
			func() []byte {
				return site(device, netip.MustParseAddr("192.168.1.20"), tcpProtocol(), 0, 0, syn(devicePort, peerPort))
			},
			refusedBy(prohibited, 0, site(device, netip.MustParseAddr("192.168.1.20"), tcpProtocol(), 0, 0, syn(devicePort, peerPort))),
		},
		{"a destination in the tailnet", func() []byte {
			return site(device, netip.MustParseAddr("100.64.9.9"), tcpProtocol(), 0, 0, syn(devicePort, peerPort))
		}, refusedBy(prohibited, 0, site(device, netip.MustParseAddr("100.64.9.9"), tcpProtocol(), 0, 0, syn(devicePort, peerPort)))},
		{"a loopback destination", func() []byte {
			return site(device, netip.MustParseAddr("127.0.0.1"), tcpProtocol(), 0, 0, syn(devicePort, peerPort))
		}, silent},
		{"a multicast destination", func() []byte {
			return site(device, netip.MustParseAddr("224.0.0.251"), udp, 0, 0, datagram(devicePort, peerPort, nil))
		}, silent},
		{"a source outside the site", func() []byte {
			return site(stranger, peer, tcpProtocol(), 0, 0, syn(netip.MustParseAddrPort("10.1.1.1:4000"), peerPort))
		}, silent},
		{"a protocol no exit carries", func() []byte {
			return site(device, peer, 47, 0, 0, make([]byte, 4))
		}, silent},
		{"an ICMP message that is no echo", func() []byte {
			return site(device, peer, icmp, 0, 0, echo(header.ICMPv4DstUnreachable, 0, 0, nil))
		}, silent},
		{"a segment too short to read", func() []byte {
			return site(device, peer, tcpProtocol(), 0, 0, make([]byte, 10))
		}, silent},
		{"a datagram no IPv4 header holds", func() []byte { return []byte("not a datagram") }, silent},
		{"a datagram cut short of the length it claims", func() []byte {
			return site(device, peer, tcpProtocol(), 0, 0, syn(devicePort, peerPort))[:30]
		}, silent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pkt := tc.send()
			l.send(pkt)
			if tc.want == nil {
				l.flush(t)
				l.wroteNothing(t)
				return
			}
			if diff := cmp.Diff(*tc.want, decodeRefused(t, l.written(t)).addressed()); diff != "" {
				t.Errorf("the report to the device (-want +got):\n%s", diff)
			}
		})
	}
	if got := l.counter("reported_packets_total"); got != 6 {
		t.Errorf("reported = %d, want the six refusals", got)
	}
}

// tcpProtocol is TCP's protocol number as a site's datagram carries it.
func tcpProtocol() uint8 { return uint8(tcp.ProtocolNumber) }

// TestCarriesTheLargestDatagram checks the size's edge: the largest IPv4
// datagram the mesh carries rides as the largest IPv6 packet the overlay
// takes, and one byte more is reported too big.
func TestCarriesTheLargestDatagram(t *testing.T) {
	l := newLab(t, nil)
	udp := uint8(header.UDPProtocolNumber)
	payload := maxDatagram - header.IPv4MinimumSize - header.UDPMinimumSize
	l.send(site(device, peer, udp, header.IPv4FlagDontFragment, 0, datagram(devicePort, peerPort, make([]byte, payload))))
	if got := len(l.carried(t)); got != wireguard.OverlayMTU {
		t.Errorf("the carried packet is %d bytes, want the overlay MTU %d", got, wireguard.OverlayMTU)
	}
	one := site(device, peer, udp, header.IPv4FlagDontFragment, 0, datagram(devicePort, peerPort, make([]byte, payload+1)))
	l.send(one)
	if diff := cmp.Diff(*refusedBy(header.ICMPv4FragmentationNeeded, maxDatagram, one),
		decodeRefused(t, l.written(t)).addressed()); diff != "" {
		t.Errorf("the report to the device (-want +got):\n%s", diff)
	}
}

// TestAnswersForNoNamedExit checks the two ways a packet has no exit named
// for it although the argument stands: a rule that names none for its
// destination, and the node's own exit with no egress beside it — which only
// the default delivery takes, and nothing does here.
func TestAnswersForNoNamedExit(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*Config)
		own    bool
	}{
		{"a rule that names none", func(cfg *Config) {
			cfg.Choose = func(netip.Addr) (addr.IA, bool) { return 0, false }
		}, false},
		{"the node's own exit with no egress beside it", func(cfg *Config) { cfg.Exit = labIA }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newLab(t, tc.mutate)
			if tc.own {
				// Nothing takes a packet of the node's own range: no egress
				// stands beside the gateway.
				l.router.takes = func([]byte) bool { return false }
			}
			pkt := site(device, peer, tcpProtocol(), 0, 0, syn(devicePort, peerPort))
			l.send(pkt)
			if diff := cmp.Diff(*refusedBy(header.ICMPv4AdminProhibited, 0, pkt),
				decodeRefused(t, l.written(t)).addressed()); diff != "" {
				t.Errorf("the report to the device (-want +got):\n%s", diff)
			}
			if got := l.counter("carried_packets_total"); got != 0 {
				t.Errorf("carried = %d, want none", got)
			}
		})
	}
}

// TestRefusesAFlowPastTheRows checks the row bound: the flows whose rows
// stand go on taking their exit, and no flow opens past the bound, its
// packets refused to the device.
func TestRefusesAFlowPastTheRows(t *testing.T) {
	l := newLab(t, func(cfg *Config) { cfg.Rows = 1 })
	first := site(device, peer, tcpProtocol(), 0, 0, syn(devicePort, peerPort))
	l.send(first)
	l.carried(t)
	second := site(device, peer, tcpProtocol(), 0, 0, syn(netip.AddrPortFrom(device, 40001), peerPort))
	l.send(second)
	if diff := cmp.Diff(*refusedBy(header.ICMPv4AdminProhibited, 0, second),
		decodeRefused(t, l.written(t)).addressed()); diff != "" {
		t.Errorf("the report to the device (-want +got):\n%s", diff)
	}
	l.send(first)
	if got := header.IPv6(l.carried(t)); !holds(got) || got.NextHeader() != tcpProtocol() {
		t.Errorf("the first flow's later packet = %x, want its segment carried sound", got)
	}
	if got := l.app.rowCount(); got != 1 {
		t.Errorf("rows = %d, want the one bound allows", got)
	}
}

// TestForgetsASilentFlow checks the row's life by the clock the sweep is
// given: a sweep well inside the idle bound keeps the row of a flow answered
// inside it, and a sweep past the bound forgets it, an answer to the flow
// dropping afterward.
func TestForgetsASilentFlow(t *testing.T) {
	l := newLab(t, func(cfg *Config) { cfg.Idle = time.Hour })
	l.send(site(device, peer, tcpProtocol(), 0, 0, syn(devicePort, peerPort)))
	l.carried(t)
	answer := func() bool {
		return l.router.send(network(wireguard.Address(labExit, peer), wireguard.Address(labIA, device),
			tcpProtocol(), syn(peerPort, devicePort)))
	}

	if !answer() {
		t.Fatal("the claim took not the answer")
	}
	l.written(t)
	l.app.expire(time.Now().Add(10 * time.Minute))
	if got := l.app.rowCount(); got != 1 {
		t.Errorf("rows = %d after a sweep ten minutes along a bound of an hour, want the answered flow's", got)
	}

	l.app.expire(time.Now().Add(2 * time.Hour))
	if got := l.app.rowCount(); got != 0 {
		t.Errorf("rows = %d after a sweep past the bound, want the silent flow forgotten", got)
	}
	if !answer() {
		t.Fatal("the claim took not the answer")
	}
	l.wroteNothing(t)
}

// TestCarriesAnEcho checks a device's ping both ways: its echo request rides
// to the exit as an ICMPv6 echo request, identifier, sequence, and payload
// kept and the checksum moved to the pseudo-header of the network; the
// exit's reply comes back as the ICMPv4 echo reply the device's ping
// matches, and a reply to an identifier the device never used reaches
// nothing.
func TestCarriesAnEcho(t *testing.T) {
	l := newLab(t, nil)
	icmp, icmp6 := uint8(header.ICMPv4ProtocolNumber), uint8(header.ICMPv6ProtocolNumber)
	ask := echo(header.ICMPv4Echo, 0x4242, 7, []byte("ping"))
	l.send(site(device, peer, icmp, 0, 0, ask))

	got := header.IPv6(l.carried(t))
	if got.NextHeader() != icmp6 || !holds(got) {
		t.Errorf("the carried echo's next header = %d (checksum holds: %v), want ICMPv6", got.NextHeader(), holds(got))
	}
	// The message is the device's own with its type and checksum moved.
	want := echo6(header.ICMPv6EchoRequest, 0x4242, 7, []byte("ping"))
	if carried := got.Payload(); !bytes.Equal(carried[4:], want[4:]) || carried[1] != want[1] {
		t.Errorf("the carried echo = %x, want the device's message as %x with its type and checksum moved", carried, want)
	}

	from := wireguard.Address(labExit, peer)
	to := wireguard.Address(labIA, device)
	if !l.router.send(network(from, to, icmp6, echo6(header.ICMPv6EchoReply, 0x4242, 7, []byte("ping")))) {
		t.Fatal("the claim took not the echo reply")
	}
	back := header.IPv4(l.written(t))
	wantReply := echoReply{
		From: peer.String(), To: device.String(), Type: header.ICMPv4EchoReply,
		Ident: 0x4242, Seq: 7, Data: "ping", Sound: true,
	}
	if diff := cmp.Diff(wantReply, readEchoReply(back)); diff != "" {
		t.Errorf("the echo reply back (-want +got):\n%s", diff)
	}
	if !l.router.send(network(from, to, icmp6, echo6(header.ICMPv6EchoReply, 0x9999, 7, nil))) {
		t.Fatal("the claim took not the stranger's reply")
	}
	l.wroteNothing(t)
	if got := l.counter("dropped_packets_total"); got != 1 {
		t.Errorf("dropped = %d, want the stranger's reply alone", got)
	}
}

// TestRelaysAnExitsError checks the errors an exit's netstack reports about a
// device's flow: every one the exit may report — an unreachable port, a
// packet too big, a time exceeded, and the other unreachable codes — reaches
// the device as the ICMP error it is, from the address the exit's range
// carries, the device's own datagram quoted in its IPv4 shape. An error
// about a flow the device never opened, one from outside the exit's range,
// one about a packet the device sent toward another exit, a parameter
// problem, which names a byte of a header the device never sent, one quoting
// too little to read, an answer behind an extension header, and a message
// with nothing in it reach nothing.
func TestRelaysAnExitsError(t *testing.T) {
	l := newLab(t, nil)
	icmp6 := uint8(header.ICMPv6ProtocolNumber)
	udp := uint8(header.UDPProtocolNumber)
	l.send(site(device, peer, udp, header.IPv4FlagDontFragment, 0, datagram(devicePort, peerPort, []byte("a datagram"))))
	carried := l.carried(t)
	from, to := wireguard.Address(labExit, peer), wireguard.Address(labIA, device)
	quoted := func() addressed {
		ip := header.IPv4(make([]byte, header.IPv4MinimumSize))
		ip.Encode(&header.IPv4Fields{
			TOS: 0x10, TotalLength: header.IPv4MinimumSize + header.IPv6(carried).PayloadLength(), Flags: header.IPv4FlagDontFragment,
			TTL: 63, Protocol: udp,
			SrcAddr: tcpip.AddrFrom4(device.As4()), DstAddr: tcpip.AddrFrom4(peer.As4()),
		})
		ip.SetChecksum(^ip.CalculateChecksum())
		// The quote's segment is the device's as it rode the mesh, the
		// checksum it carried there included.
		return addressed{
			Src: peer.String(), Dst: device.String(),
			Rest:  carried[header.IPv6MinimumSize : header.IPv6MinimumSize+header.ICMPv4MinimumErrorPayloadSize],
			Quote: ip,
		}
	}
	// relayed is the error the device hears: its own datagram quoted, under
	// the ICMPv4 error the exit's is.
	relayed := func(kind header.ICMPv4Type, code header.ICMPv4Code) addressed {
		w := quoted()
		w.Type, w.Code = kind, code
		return w
	}
	unreachable, exceeded := header.ICMPv4DstUnreachable, header.ICMPv4TimeExceeded
	// An exit whose netstack saw a smaller MTU than the overlay's: the
	// device hears it in the IPv4 datagram's terms.
	tooBig := error6(header.ICMPv6PacketTooBig, 0, carried)
	header.ICMPv6(tooBig).SetMTU(1000)
	for _, tc := range []struct {
		name string
		send []byte
		want addressed
	}{
		{"an unreachable port",
			error6(header.ICMPv6DstUnreachable, header.ICMPv6PortUnreachable, carried),
			relayed(unreachable, header.ICMPv4PortUnreachable)},
		{"a packet too big", tooBig, func() addressed {
			w := relayed(unreachable, header.ICMPv4FragmentationNeeded)
			w.MTU = 980
			return w
		}()},
		{"a hop limit exceeded",
			error6(header.ICMPv6TimeExceeded, header.ICMPv6HopLimitExceeded, carried),
			relayed(exceeded, header.ICMPv4TTLExceeded)},
		{"a network unreachable",
			error6(header.ICMPv6DstUnreachable, header.ICMPv6NetworkUnreachable, carried),
			relayed(unreachable, header.ICMPv4NetUnreachable)},
		{"a destination administratively prohibited",
			error6(header.ICMPv6DstUnreachable, header.ICMPv6Prohibited, carried),
			relayed(unreachable, header.ICMPv4AdminProhibited)},
		{"a destination prohibited by policy",
			error6(header.ICMPv6DstUnreachable, header.ICMPv6Policy, carried),
			relayed(unreachable, header.ICMPv4AdminProhibited)},
		{"a route rejected",
			error6(header.ICMPv6DstUnreachable, header.ICMPv6RejectRoute, carried),
			relayed(unreachable, header.ICMPv4AdminProhibited)},
		{"a destination beyond the source's scope",
			error6(header.ICMPv6DstUnreachable, header.ICMPv6BeyondScope, carried),
			relayed(unreachable, header.ICMPv4HostUnreachable)},
		{"an address unreachable",
			error6(header.ICMPv6DstUnreachable, header.ICMPv6AddressUnreachable, carried),
			relayed(unreachable, header.ICMPv4HostUnreachable)},
		{"a reassembly timed out",
			error6(header.ICMPv6TimeExceeded, header.ICMPv6ReassemblyTimeout, carried),
			relayed(exceeded, header.ICMPv4ReassemblyTimeout)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !l.router.send(network(from, to, icmp6, tc.send)) {
				t.Fatal("the claim took not the exit's error")
			}
			if diff := cmp.Diff(tc.want, decodeRefused(t, l.written(t)).addressed()); diff != "" {
				t.Errorf("the error to the device (-want +got):\n%s", diff)
			}
		})
	}
	for _, tc := range []struct {
		name string
		send []byte
	}{
		{"a parameter problem", network(from, to, icmp6, error6(header.ICMPv6ParamProblem, 0, carried))},
		{"an error from outside the exit's range", network(wireguard.Address(labElse, peer), to, icmp6,
			error6(header.ICMPv6DstUnreachable, header.ICMPv6PortUnreachable, carried))},
		{"an error about a flow the device never opened", network(from, to, icmp6,
			error6(header.ICMPv6DstUnreachable, header.ICMPv6PortUnreachable,
				network(wireguard.Address(labIA, device), wireguard.Address(labExit, peer), udp,
					datagram(netip.AddrPortFrom(device, 40001), peerPort, nil))))},
		{"an error quoting a datagram too short to read", network(from, to, icmp6,
			error6(header.ICMPv6DstUnreachable, header.ICMPv6PortUnreachable, carried[:header.IPv6MinimumSize+2]))},
		{"an error about a packet the device sent toward another exit", network(from, to, icmp6,
			error6(header.ICMPv6DstUnreachable, header.ICMPv6PortUnreachable,
				network(wireguard.Address(labIA, device), wireguard.Address(labElse, peer), udp,
					datagram(devicePort, peerPort, []byte("a datagram")))))},
		// The gateway reads no extension header: what stands behind the IPv6
		// header is the segment, an answer behind anything else being no
		// flow's.
		{"an answer behind an extension header", network(from, to,
			uint8(header.IPv6HopByHopOptionsExtHdrIdentifier), append([]byte{udp, 0, 0, 0, 0, 0, 0, 0},
				network(wireguard.Address(labExit, peer), wireguard.Address(labIA, device), udp,
					datagram(peerPort, devicePort, []byte("an answer")))[header.IPv6MinimumSize:]...))},
		{"a message with nothing in it", network(from, to, icmp6, nil)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !l.router.send(tc.send) {
				t.Fatal("the claim took not the stranger's error")
			}
			l.wroteNothing(t)
		})
	}
	if got := l.counter("dropped_packets_total"); got != 7 || l.counter("answered_packets_total") != 10 {
		t.Errorf("dropped = %d and answered = %d, want the seven strangers dropped and the ten errors",
			got, l.counter("answered_packets_total"))
	}
}

// TestRunClaimsTheSiteAndCloseUnclaims checks the gateway's life beside the
// router: Run claims the site's addresses on the node's range, ends cleanly
// with its context, and Close unclaims them and closes the intake; an intake
// that fails ends Run with its error; and a second Close releases nothing
// again.
func TestRunClaimsTheSiteAndCloseUnclaims(t *testing.T) {
	// Two site prefixes: a claim takes packets while the next is installed.
	l := newLab(t, func(cfg *Config) {
		cfg.Site = []netip.Prefix{labSite, netip.MustParsePrefix("10.0.0.0/8")}
	})
	other := netip.PrefixFrom(wireguard.Address(labIA, netip.MustParseAddr("10.0.0.0")), 104)
	if diff := cmp.Diff([]string{labClaimed.String(), other.String()}, l.router.claimsStanding(),
		cmpopts.EquateComparable(netip.Prefix{})); diff != "" {
		t.Errorf("the claims Run installed (-want +got):\n%s", diff)
	}
	l.send(site(device, peer, tcpProtocol(), 0, 0, syn(devicePort, peerPort)))
	l.carried(t)
	if got := l.router.underRows.Load(); got != 0 {
		t.Errorf("the gateway made %d router calls under its rows' lock, want none: a claim's delivery takes that lock under the router's", got)
	}
	if err := l.stop(); err != nil {
		t.Fatalf("Run returned %v once its context ended, want nil", err)
	}
	l.app.Close()
	l.app.Close()
	if got := l.router.claimsStanding(); len(got) != 0 {
		t.Errorf("the claims after the close = %v, want none", got)
	}
	select {
	case <-l.intake.closed:
	default:
		t.Error("Close left the intake open")
	}

	// A gateway that never ran releases its intake alone — a failed boot
	// releases applications whose Run never started — and claims nothing.
	router, intake := newLabRouter(), newLabIntake()
	unrun, err := New(Config{
		IA: labIA, Router: router, Intake: intake,
		Site: []netip.Prefix{labSite}, Exit: labExit,
	})
	if err != nil {
		t.Fatal(err)
	}
	unrun.Close()
	select {
	case <-intake.closed:
	default:
		t.Error("Close left open the intake of a gateway that never ran")
	}
	if got := router.claimsStanding(); len(got) != 0 {
		t.Errorf("a gateway that never ran claimed %v", got)
	}
	// A run starting after the release installs claims that uninstall at
	// once: the release took none, and none stays.
	if err := unrun.claim(); err == nil || !strings.Contains(err.Error(), "closed") {
		t.Errorf("a claim installed after the close returned %v, want it undone and refused", err)
	}
	if got := router.claimsStanding(); len(got) != 0 {
		t.Errorf("claims installed after the close stand: %v", got)
	}

	failing := newLab(t, nil)
	failing.intake.failing.Store(true)
	failing.send(site(device, peer, tcpProtocol(), 0, 0, syn(devicePort, peerPort)))
	if err := failing.stop(); err == nil || !strings.Contains(err.Error(), "reading the site's packets") {
		t.Errorf("Run returned %v over a failing intake, want its error", err)
	}
}

// TestRunUnclaimsWhatStoodWhenAClaimRefuses checks the claims' rollback:
// a claim the router refuses ends Run naming the site's prefix, and the
// claims that stood before it leave with it, no address of the site left
// half served.
func TestRunUnclaimsWhatStoodWhenAClaimRefuses(t *testing.T) {
	router, intake := newLabRouter(), newLabIntake()
	router.refuses = func(prefix netip.Prefix) bool { return prefix == otherClaimed }
	// The lab takes the first claim as its start; the second refuses.
	l := newLabWith(t, router, intake, func(cfg *Config) {
		cfg.Site = []netip.Prefix{labSite, otherSite}
	})
	if err := l.stop(); err == nil || !strings.Contains(err.Error(), "claiming the site's "+otherClaimed.String()) {
		t.Fatalf("Run returned %v, want the refusal of the site's second prefix", err)
	}
	if got := router.claimsStanding(); len(got) != 0 {
		t.Errorf("claims stand after the refused one: %v, want the first uninstalled", got)
	}
}

// TestAStrangersAnswerKeepsNoRowAlive checks what a refused packet says of a
// flow: nothing. In virtual time, a device opens a flow and falls silent;
// four minutes on, a stranger's answer names the flow from another exit's
// range and is refused; and six minutes on — past the five-minute bound of
// the device's last word, inside the bound of the stranger's — the sweep has
// forgotten the flow, the stranger's packet having touched nothing.
func TestAStrangersAnswerKeepsNoRowAlive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLab(t, nil)
		l.send(site(device, peer, tcpProtocol(), 0, 0, syn(devicePort, peerPort)))
		l.carried(t)

		time.Sleep(4 * time.Minute)
		stranger := network(wireguard.Address(labElse, peer), wireguard.Address(labIA, device),
			tcpProtocol(), syn(peerPort, devicePort))
		if !l.router.send(stranger) {
			t.Fatal("the claim took not the stranger's answer")
		}
		l.wroteNothing(t)
		if got := l.counter("dropped_packets_total"); got != 1 {
			t.Fatalf("dropped = %d for the stranger's answer, want it dropped", got)
		}

		time.Sleep(2 * time.Minute)
		l.app.expire(time.Now())
		if got := l.app.rowCount(); got != 0 {
			t.Fatalf("rows = %d six minutes after the device's last word, want the flow forgotten: "+
				"a stranger's packet keeps no row alive", got)
		}
	})
}

// TestAnAdmittedAnswerKeepsTheRowAlive checks the other side of the touch:
// an answer the exit's range admits is the flow speaking. In virtual time,
// a device opens a flow and falls silent; four minutes on, the exit's
// answer is admitted and touches the row; and six minutes on — past the
// five-minute bound of the device's last word, inside the bound of the
// answer's — the row stands.
func TestAnAdmittedAnswerKeepsTheRowAlive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLab(t, nil)
		l.send(site(device, peer, tcpProtocol(), 0, 0, syn(devicePort, peerPort)))
		l.carried(t)

		time.Sleep(4 * time.Minute)
		answer := network(wireguard.Address(labExit, peer), wireguard.Address(labIA, device),
			tcpProtocol(), syn(peerPort, devicePort))
		if !l.router.send(answer) {
			t.Fatal("the claim took not the exit's answer")
		}
		l.written(t)

		time.Sleep(2 * time.Minute)
		l.app.expire(time.Now())
		if got := l.app.rowCount(); got != 1 {
			t.Fatalf("rows = %d two minutes after the exit's answer, want the answered flow's row standing", got)
		}
	})
}

// TestDropsWhatNoExitTakes checks the one drop an exit earns: a packet for
// an exit the directory holds no device of reaches the router and is taken
// by nothing, as a router's next hop that is down — dropped in silence,
// counted, neither carried nor reported to the device.
func TestDropsWhatNoExitTakes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLab(t, nil)
		// The router sees every packet, and takes none: no tunnel holds
		// the exit's range.
		l.router.takes = func([]byte) bool { return false }
		l.send(site(device, peer, tcpProtocol(), 0, 0, syn(devicePort, peerPort)))
		l.carried(t)
		// The reader is back at the intake, the packet's handling done.
		time.Sleep(time.Millisecond)
		if carried, dropped, reported := l.counter("carried_packets_total"),
			l.counter("dropped_packets_total"), l.counter("reported_packets_total"); carried != 0 ||
			dropped != 1 || reported != 0 {
			t.Errorf("carried = %d, dropped = %d, reported = %d for a packet no exit takes; want none carried, one dropped, none reported",
				carried, dropped, reported)
		}
		l.wroteNothing(t)
	})
}

// TestSweepsSilentFlows checks the sweep Run starts forgets a silent flow on
// its own clock, in virtual time: a row idle past a short bound leaves
// without the test touching it.
func TestSweepsSilentFlows(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLab(t, func(cfg *Config) { cfg.Idle = 40 * time.Millisecond })
		l.send(site(device, peer, tcpProtocol(), 0, 0, syn(devicePort, peerPort)))
		l.carried(t)
		if got := l.app.rowCount(); got != 1 {
			t.Fatalf("rows = %d, want the flow's", got)
		}
		// The sweep runs twice each bound, and forgets a row silent for
		// more than one bound: two bounds on, a sweep past the bound has
		// run.
		time.Sleep(80 * time.Millisecond)
		if got := l.app.rowCount(); got != 0 {
			t.Fatalf("rows = %d two bounds on, want the sweep to have forgotten the silent flow", got)
		}
	})
}

// TestSiteRefusesWhatNoSiteHolds checks the assembly's refusals: a site may
// not overlap the tailnet range, whose addresses name hosts, nor the
// loopback; and the node, the router, the intake, the exit, and the site
// are each required.
func TestSiteRefusesWhatNoSiteHolds(t *testing.T) {
	site := []netip.Prefix{labSite}
	for _, tc := range []struct {
		name   string
		mutate func(*Config)
		want   string
	}{
		{"no ISD-AS", func(c *Config) { c.IA = 0 }, "no ISD-AS"},
		{"no router", func(c *Config) { c.Router = nil }, "no router"},
		{"no intake", func(c *Config) { c.Intake = nil }, "no intake"},
		{"no exit", func(c *Config) { c.Exit = 0 }, "no exit"},
		{"no site", func(c *Config) { c.Site = nil }, "no site addresses"},
		{"a site that is no prefix", func(c *Config) { c.Site = []netip.Prefix{{}} }, "is no IPv4 prefix"},
		{"a site of another family", func(c *Config) {
			c.Site = []netip.Prefix{netip.MustParsePrefix("2001:db8::/64")}
		}, "is no IPv4 prefix"},
		{"a site over the tailnet range", func(c *Config) {
			c.Site = []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10")}
		}, "overlaps the tailnet range"},
		{"a site inside the tailnet range", func(c *Config) {
			c.Site = []netip.Prefix{netip.MustParsePrefix("100.100.100.0/24")}
		}, "overlaps the tailnet range"},
		{"a site over the loopback", func(c *Config) {
			c.Site = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
		}, "overlaps 127.0.0.0/8, a range no device of a site holds"},
		{"a site over the unspecified", func(c *Config) {
			c.Site = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/8")}
		}, "overlaps 0.0.0.0/8, a range no device of a site holds"},
		{"a site over the link-local", func(c *Config) {
			c.Site = []netip.Prefix{netip.MustParsePrefix("169.254.0.0/16")}
		}, "overlaps 169.254.0.0/16, a range no device of a site holds"},
		{"a site over the multicast", func(c *Config) {
			c.Site = []netip.Prefix{netip.MustParsePrefix("224.0.0.0/4")}
		}, "overlaps 224.0.0.0/4, a range no device of a site holds"},
		{"a site over the broadcast", func(c *Config) {
			c.Site = []netip.Prefix{netip.MustParsePrefix("255.255.255.255/32")}
		}, "overlaps 255.255.255.255/32, a range no device of a site holds"},
		{"a site around everything", func(c *Config) {
			c.Site = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
		}, "the site 0.0.0.0/0 overlaps"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Config{IA: labIA, Router: newLabRouter(), Intake: newLabIntake(), Site: site, Exit: labExit}
			tc.mutate(&cfg)
			if _, err := New(cfg); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("New returned %v, want a refusal carrying %q", err, tc.want)
			}
		})
	}

	// A sound assembly masks each site prefix, counts its claim inside the
	// node's range, and holds no row.
	app, err := New(Config{
		IA: labIA, Router: newLabRouter(), Intake: newLabIntake(), Exit: labExit,
		Site: []netip.Prefix{netip.MustParsePrefix("192.168.2.99/24"), netip.MustParsePrefix("10.0.0.0/8")},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.Prefix{
		netip.PrefixFrom(wireguard.Address(labIA, netip.MustParseAddr("192.168.2.0")), 120),
		netip.PrefixFrom(wireguard.Address(labIA, netip.MustParseAddr("10.0.0.0")), 104),
	}
	if diff := cmp.Diff(want, app.claimed, cmpopts.EquateComparable(netip.Prefix{})); diff != "" {
		t.Errorf("the site's claims (-want +got):\n%s", diff)
	}
	if app.idle != gatewayIdle || app.bound != maxRows || app.rowCount() != 0 {
		t.Errorf("idle = %v, bound = %d, rows = %d; want the constants and no row", app.idle, app.bound, app.rowCount())
	}
	app.Close()
	if got := app.Counters()["gateway.dropped_packets_total"]; got != 0 {
		t.Errorf("dropped = %d, want none", got)
	}
}
