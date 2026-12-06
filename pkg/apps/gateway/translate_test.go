package gateway

import (
	"bytes"
	"encoding/binary"
	"math/rand/v2"
	"net/netip"
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"

	"github.com/fancl20/cion/pkg/apps/wireguard"
)

// TestTranslationMovesTheChecksums checks the checksum arithmetic against
// full recomputation over every datagram the mesh carries: each protocol's
// every segment length from its least to the largest that fits the overlay,
// so of either parity, with contents drawn at random from a fixed seed. A
// datagram sealed for its IPv4 pseudo-header rides with a checksum that
// holds for the IPv6 one, and the answer it becomes comes back holding for
// IPv4 with the very segment the device sent — a wrong checksum staying
// wrong, and a UDP segment the device left unchecked, one in four, checked
// in full on the way out and never blank again on the way back.
func TestTranslationMovesTheChecksums(t *testing.T) {
	random := rand.New(rand.NewPCG(7, 11))
	draws, uncheckedSeen := 0, 0
	for _, protocol := range []uint8{
		uint8(tcp.ProtocolNumber), uint8(header.UDPProtocolNumber),
		uint8(header.ICMPv4ProtocolNumber),
	} {
		for length := leastSegment(protocol); length <= maxDatagram-header.IPv4MinimumSize; length++ {
			draws++
			seg := randomSegment(random, protocol, length)
			if tcpip.TransportProtocolNumber(protocol) == header.ICMPv4ProtocolNumber {
				seg[0] = byte(header.ICMPv4Echo)
			}
			src := netip.AddrFrom4([4]byte{192, 168, byte(random.IntN(4)), byte(random.IntN(256))})
			dst := netip.AddrFrom4([4]byte{198, 51, 100, byte(random.IntN(256))})
			pkt := site(src, dst, protocol, header.IPv4FlagDontFragment, 0, seg)
			ip := header.IPv4(pkt)
			unchecked := tcpip.TransportProtocolNumber(protocol) == header.UDPProtocolNumber &&
				draws%4 == 0
			if unchecked {
				// A UDP datagram the device left unchecked, as IPv4 allows.
				binary.BigEndian.PutUint16(pkt[header.IPv4MinimumSize+udpChecksum:], 0)
				if holds(pkt) {
					t.Fatalf("segment %d of %d bytes: the unchecked datagram's checksum holds", draws, length)
				}
				uncheckedSeen++
			} else if !holds(pkt) {
				t.Fatalf("segment %d of %d bytes: the device's checksum does not hold; the test's own sealing is wrong", draws, length)
			}

			carried := toNetwork(labIA, labExit, ip, ip.Payload())
			if !holds(carried) {
				t.Fatalf("segment %d of %d bytes: the carried packet's checksum does not hold:\n%x", draws, length, carried)
			}
			segment := carried[header.IPv6MinimumSize:]
			if tcpip.TransportProtocolNumber(protocol) == header.ICMPv4ProtocolNumber {
				// An echo comes back as the reply it is: the exit turns the
				// request around before the way back is taken.
				segment[0] = byte(header.ICMPv6EchoReply)
				segment = network(wireguard.Address(labExit, dst), wireguard.Address(labIA, src),
					uint8(header.ICMPv6ProtocolNumber), segment)[header.IPv6MinimumSize:]
			}
			back := toSite(header.IPv6(carried), segment)
			if !holds(back) {
				t.Fatalf("segment %d of %d bytes: the restored datagram's checksum does not hold:\n%x", draws, length, back)
			}
			backSeg, sent := header.IPv4(back).Payload(), ip.Payload()
			if tcpip.TransportProtocolNumber(protocol) == header.ICMPv4ProtocolNumber {
				// Its type alone differs: a reply, where the device asked.
				if backSeg[0] != byte(header.ICMPv4EchoReply) {
					t.Fatalf("segment %d: the echo came back as type %d, want a reply", draws, backSeg[0])
				}
				backSeg, sent = backSeg[1:], sent[1:]
				binary.BigEndian.PutUint16(backSeg[icmpChecksum-1:], 0)
				binary.BigEndian.PutUint16(sent[icmpChecksum-1:], 0)
			}
			switch {
			case unchecked:
				if binary.BigEndian.Uint16(backSeg[udpChecksum:]) == 0 {
					t.Fatalf("segment %d of %d bytes: the unchecked datagram came back unchecked", draws, length)
				}
			case !bytes.Equal(backSeg, sent):
				t.Fatalf("segment %d of %d bytes: the segment came back altered:\n%x\nwant\n%x", draws, length, backSeg, sent)
			}
		}
	}
	// Every length of each protocol rode, and the unchecked variant with
	// them: the boundaries themselves among the rest. The lengths count
	// from each protocol's least segment to the largest that fits.
	lengths := func(least int) int { return maxDatagram - header.IPv4MinimumSize - least + 1 }
	tcpLengths, udpLengths := lengths(header.TCPMinimumSize), lengths(header.UDPMinimumSize)
	wantDraws := tcpLengths + udpLengths + lengths(header.ICMPv4MinimumSize)
	// One datagram in four goes unchecked, counted over the whole ride:
	// the UDP ones are every fourth draw from after TCP's.
	wantUnchecked := (tcpLengths+udpLengths)/4 - tcpLengths/4
	if draws != wantDraws || uncheckedSeen != wantUnchecked {
		t.Fatalf("rode %d datagrams with %d unchecked, want every carried length of the three protocols, %d with %d unchecked",
			draws, uncheckedSeen, wantDraws, wantUnchecked)
	}
}

// leastSegment is the least length a protocol's segment reads to.
func leastSegment(protocol uint8) int {
	switch tcpip.TransportProtocolNumber(protocol) {
	case tcp.ProtocolNumber:
		return header.TCPMinimumSize
	case header.UDPProtocolNumber:
		return header.UDPMinimumSize
	default:
		return header.ICMPv4MinimumSize
	}
}

// randomSegment is a segment of the length given, its bytes drawn from
// random, its protocol's header encoded over them.
func randomSegment(random *rand.Rand, protocol uint8, length int) []byte {
	seg := make([]byte, length)
	for i := range seg {
		seg[i] = byte(random.IntN(256))
	}
	switch tcpip.TransportProtocolNumber(protocol) {
	case tcp.ProtocolNumber:
		header.TCP(seg).Encode(&header.TCPFields{
			SrcPort: uint16(random.IntN(65536)), DstPort: uint16(random.IntN(65536)),
			DataOffset: header.TCPMinimumSize,
		})
	case header.UDPProtocolNumber:
		header.UDP(seg).Encode(&header.UDPFields{
			SrcPort: uint16(random.IntN(65536)), DstPort: uint16(random.IntN(65536)), Length: uint16(len(seg)),
		})
	}
	return seg
}

// TestASegmentSummingToNoneMovesItsChecksum checks the checksum none, which
// one's complement spells 0x0000 or 0xffff alike and a reader could take
// for one not given, as it is for UDP alone. TCP takes no unchecked segment
// and neither does an echo, and a segment may rightly sum to none — Linux
// and the netstack both write such a checksum as 0x0000. It moves to the
// pseudo-header of the network and back all the same: a TCP segment each
// way, and an echo whose request sums to none, with the reply that does.
func TestASegmentSummingToNoneMovesItsChecksum(t *testing.T) {
	tcp := uint8(header.TCPProtocolNumber)
	ofDevice, ofPeer := wireguard.Address(labIA, device), wireguard.Address(labExit, peer)
	// A TCP segment of two bytes of payload, the payload chosen so that the
	// segment sums to none under the pseudo-header it is sealed with: it
	// carries the checksum a payload of zero leaves, the complement of the
	// rest of the sum.
	summingToNone := func(sealed func(seg []byte) []byte, checksumAt int) []byte {
		seg := make([]byte, header.TCPMinimumSize+2)
		header.TCP(seg).Encode(&header.TCPFields{
			SrcPort: devicePort.Port(), DstPort: peerPort.Port(),
			DataOffset: header.TCPMinimumSize, Flags: header.TCPFlagAck, WindowSize: 0xffff,
		})
		binary.BigEndian.PutUint16(seg[header.TCPMinimumSize:],
			binary.BigEndian.Uint16(sealed(seg)[checksumAt:]))
		return sealed(seg)
	}
	// blank reports whether the packet's checksum is none spelled 0x0000
	// and holds.
	blank := func(pkt []byte, checksumAt int) bool {
		return binary.BigEndian.Uint16(pkt[checksumAt:]) == 0 && holds(pkt)
	}

	pkt := summingToNone(func(seg []byte) []byte {
		return site(device, peer, tcp, header.IPv4FlagDontFragment, 0, seg)
	}, header.IPv4MinimumSize+tcpChecksum)
	if !blank(pkt, header.IPv4MinimumSize+tcpChecksum) {
		t.Fatalf("the test's TCP segment carries checksum %04x and holds %v; want none, spelled blank",
			binary.BigEndian.Uint16(pkt[header.IPv4MinimumSize+tcpChecksum:]), holds(pkt))
	}
	carried := toNetwork(labIA, labExit, header.IPv4(pkt), pkt[header.IPv4MinimumSize:])
	if !holds(carried) {
		t.Errorf("the TCP segment that sums to none rides with its checksum %04x unmoved, which does not hold",
			binary.BigEndian.Uint16(carried[header.IPv6MinimumSize+tcpChecksum:]))
	}

	// The way back, from a segment the network carries with its checksum
	// none under its own pseudo-header, as an exit's netstack writes it.
	pkt6 := summingToNone(func(seg []byte) []byte {
		return network(ofDevice, ofPeer, tcp, seg)
	}, header.IPv6MinimumSize+tcpChecksum)
	if !blank(pkt6, header.IPv6MinimumSize+tcpChecksum) {
		t.Fatalf("the test's TCP segment of the network carries checksum %04x and holds %v; want none, spelled blank",
			binary.BigEndian.Uint16(pkt6[header.IPv6MinimumSize+tcpChecksum:]), holds(pkt6))
	}
	back := toSite(header.IPv6(pkt6), pkt6[header.IPv6MinimumSize:])
	if !holds(back) {
		t.Errorf("the TCP segment of the network that sums to none comes back with its checksum %04x unmoved, "+
			"which does not hold", binary.BigEndian.Uint16(back[header.IPv4MinimumSize+tcpChecksum:]))
	}

	request := site(device, peer, uint8(header.ICMPv4ProtocolNumber), 0, 0,
		echo(header.ICMPv4Echo, 0xf7ff, 0, nil))
	if got := binary.BigEndian.Uint16(request[header.IPv4MinimumSize+icmpChecksum:]); got != 0 {
		t.Fatalf("the test's echo request carries checksum %04x, want none", got)
	}
	if !holds(request) {
		t.Fatal("the test's echo request does not hold")
	}
	// An echo, the same way out: a request that sums to none — an
	// identifier of 0xF7FF, a sequence of zero, and no data makes one.
	carried = toNetwork(labIA, labExit, header.IPv4(request),
		request[header.IPv4MinimumSize:])
	if !holds(carried) {
		t.Errorf("the echo request that sums to none rides with its checksum %04x unmoved, which does not hold",
			binary.BigEndian.Uint16(carried[header.IPv6MinimumSize+icmpChecksum:]))
	}

	// A reply sums to none over its pseudo-header too, so the identifier
	// that makes it do so is the complement of all it covers beside it.
	ident := ^fold(pseudo6(ofPeer, ofDevice, uint8(header.ICMPv6ProtocolNumber),
		header.ICMPv6EchoMinimumSize), typeWord(uint8(header.ICMPv6EchoReply)))
	reply := network(ofPeer, ofDevice,
		uint8(header.ICMPv6ProtocolNumber), echo6(header.ICMPv6EchoReply, ident, 0, nil))
	if got := binary.BigEndian.Uint16(reply[header.IPv6MinimumSize+icmpChecksum:]); got != 0 {
		t.Fatalf("the test's echo reply carries checksum %04x, want none", got)
	}
	if !holds(reply) {
		t.Fatal("the test's echo reply does not hold")
	}
	back = toSite(header.IPv6(reply), reply[header.IPv6MinimumSize:])
	if !holds(back) {
		t.Errorf("the echo reply that sums to none comes back with its checksum %04x unmoved, which does not hold",
			binary.BigEndian.Uint16(back[header.IPv4MinimumSize+icmpChecksum:]))
	}
}

// TestAWrongChecksumStaysWrong checks that the gateway launders nothing: a
// segment whose checksum the device computed wrongly rides with a checksum
// that is wrong by the same amount, for the exit to drop as the destination
// would.
func TestAWrongChecksumStaysWrong(t *testing.T) {
	pkt := site(device, peer, uint8(tcp.ProtocolNumber), 0, 0, syn(devicePort, peerPort))
	ip := header.IPv4(pkt)
	wrong := binary.BigEndian.Uint16(pkt[header.IPv4MinimumSize+tcpChecksum:]) + 1
	binary.BigEndian.PutUint16(pkt[header.IPv4MinimumSize+tcpChecksum:], wrong)

	carried := toNetwork(labIA, labExit, ip, ip.Payload())
	if holds(carried) {
		t.Fatal("the carried packet's checksum holds, want the device's error kept")
	}
	// The error is the same one: moving the carried checksum back to the
	// device's pseudo-header gives the device's wrong checksum again.
	back := toSite(header.IPv6(carried), carried[header.IPv6MinimumSize:])
	if got := binary.BigEndian.Uint16(header.IPv4(back).Payload()[tcpChecksum:]); got != wrong {
		t.Errorf("the checksum moved back = %x, want the device's wrong %x", got, wrong)
	}
}

// TestAZeroChecksumIsWrittenAsAllOnes checks the one's-complement spellings
// of none: a checksum that rechecks to zero is written as all ones, for a
// UDP checksum of zero names an unchecked datagram.
func TestAZeroChecksumIsWrittenAsAllOnes(t *testing.T) {
	seg := []byte{0, 0, 0xff, 0xff}
	// All ones is none in one's complement; moving none between equal
	// pseudo-headers leaves none, which must stay spelled as it was.
	moveChecksum(seg, icmpChecksum, 0x1234, 0x1234, false)
	if got := binary.BigEndian.Uint16(seg[icmpChecksum:]); got != 0xffff {
		t.Errorf("the checksum none rechecked to = %x, want all ones", got)
	}

	// A checksum computed over a segment that sums to none with its
	// pseudo-header is written as all ones as well.
	seg = []byte{0, 0, 0, 0, 0xed, 0xcb}
	moveChecksum(seg, icmpChecksum, 0x1234, 0x1234, true)
	if got := binary.BigEndian.Uint16(seg[icmpChecksum:]); got != 0xffff {
		t.Errorf("the checksum computed over a segment summing to none = %x, want all ones", got)
	}

	// A UDP checksum left blank is computed over the segment and the
	// pseudo-header it rides under.
	seg = datagram(devicePort, peerPort, []byte("unchecked"))
	moveChecksum(seg, udpChecksum, 0, pseudo6(
		wireguard.Address(labIA, device), wireguard.Address(labExit, peer),
		uint8(header.UDPProtocolNumber), len(seg)), true)
	if got := binary.BigEndian.Uint16(seg[udpChecksum:]); got == 0 {
		t.Error("the unchecked datagram's checksum stayed blank")
	}
	if !holds(network(wireguard.Address(labIA, device), wireguard.Address(labExit, peer),
		uint8(header.UDPProtocolNumber), seg)) {
		t.Error("the checksum computed for the unchecked datagram does not hold")
	}
}
