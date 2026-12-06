package gateway

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/scionproto/scion/pkg/addr"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"

	"github.com/fancl20/cion/pkg/apps/wireguard"
)

// The lab's facts: the node the gateway serves, the exit it names, another
// exit, the site's prefix and its claim inside the node's range, a device
// of the site, an internet destination, and the ports a flow between them
// uses.
var (
	labIA      = addr.MustIAFrom(20, 0xff0000000001)
	labExit    = addr.MustIAFrom(20, 0xff0000000002)
	labElse    = addr.MustIAFrom(20, 0xff0000000003)
	labSite    = netip.MustParsePrefix("192.168.1.0/24")
	labClaimed = netip.PrefixFrom(wireguard.Address(labIA, labSite.Addr()), 96+labSite.Bits())
	device     = netip.MustParseAddr("192.168.1.10")
	peer       = netip.MustParseAddr("198.51.100.7")
	devicePort = netip.MustParseAddrPort("192.168.1.10:40000")
	peerPort   = netip.MustParseAddrPort("198.51.100.7:7")
	// probePort belongs to no test's flow: a packet from it is the probe a
	// test sends to learn that the gateway handled everything before it.
	probePort = netip.MustParseAddrPort("192.168.1.10:49999")
	// otherSite is a second prefix of the site, and otherClaimed its claim
	// inside the node's range.
	otherSite    = netip.MustParsePrefix("10.0.0.0/8")
	otherClaimed = netip.PrefixFrom(wireguard.Address(labIA, netip.MustParseAddr("10.0.0.0")), 104)
)

// wait bounds every wait for an event the lab expects.
const wait = 10 * time.Second

// syn is a TCP segment opening a connection from src to dst.
func syn(src, dst netip.AddrPort) []byte {
	seg := header.TCP(make([]byte, header.TCPMinimumSize))
	seg.Encode(&header.TCPFields{
		SrcPort: src.Port(), DstPort: dst.Port(),
		DataOffset: header.TCPMinimumSize, Flags: header.TCPFlagSyn, WindowSize: 0xffff,
	})
	return seg
}

// datagram is a UDP segment of payload from src to dst.
func datagram(src, dst netip.AddrPort, payload []byte) []byte {
	seg := header.UDP(make([]byte, header.UDPMinimumSize+len(payload)))
	seg.Encode(&header.UDPFields{
		SrcPort: src.Port(), DstPort: dst.Port(), Length: uint16(len(seg)),
	})
	copy(seg.Payload(), payload)
	return seg
}

// echo is an ICMP echo message — a request or a reply, as typ says — with
// its identifier and sequence.
func echo(typ header.ICMPv4Type, ident, seq uint16, payload []byte) []byte {
	msg := header.ICMPv4(make([]byte, header.ICMPv4MinimumSize+len(payload)))
	msg.SetType(typ)
	msg.SetIdent(ident)
	msg.SetSequence(seq)
	copy(msg.Payload(), payload)
	return msg
}

// site carries seg from src to dst as a site's datagram: an IPv4 header
// under the flags, its transport checksum set over the pseudo-header of the
// two addresses.
func site(src, dst netip.Addr, protocol uint8, flags uint8, offset uint16, seg []byte) []byte {
	pkt := header.IPv4(make([]byte, header.IPv4MinimumSize+len(seg)))
	header.IPv4(pkt).Encode(&header.IPv4Fields{
		TOS:            0x10,
		TotalLength:    uint16(len(pkt)),
		ID:             0x5150,
		Flags:          flags,
		FragmentOffset: offset,
		TTL:            64,
		Protocol:       protocol,
		SrcAddr:        tcpip.AddrFrom4(src.As4()),
		DstAddr:        tcpip.AddrFrom4(dst.As4()),
	})
	copy(header.IPv4(pkt).Payload(), seg)
	return seal(pkt)
}

// network carries seg from src to dst, two addresses of the network: an IPv6
// header, its transport checksum set over the pseudo-header of the two
// addresses.
func network(src, dst netip.Addr, protocol uint8, seg []byte) []byte {
	pkt := header.IPv6(make([]byte, header.IPv6MinimumSize+len(seg)))
	header.IPv6(pkt).Encode(&header.IPv6Fields{
		PayloadLength:     uint16(len(seg)),
		TransportProtocol: tcpip.TransportProtocolNumber(protocol),
		HopLimit:          64,
		SrcAddr:           tcpip.AddrFrom16(src.As16()),
		DstAddr:           tcpip.AddrFrom16(dst.As16()),
	})
	copy(pkt[header.IPv6MinimumSize:], seg)
	return seal(pkt)
}

// seal sets the transport checksum of the packet its header declares: over
// its pseudo-header for TCP, UDP, and ICMPv6, over the message alone for
// ICMPv4.
func seal(pkt []byte) []byte {
	var src, dst netip.Addr
	var protocol uint8
	var seg, pseudo []byte
	if header.IPVersion(pkt) == header.IPv4Version {
		ip := header.IPv4(pkt)
		src = netip.AddrFrom4([4]byte(ip.SourceAddressSlice()))
		dst = netip.AddrFrom4([4]byte(ip.DestinationAddressSlice()))
		protocol, seg = ip.Protocol(), ip.Payload()
		s, d := src.As4(), dst.As4()
		if protocol != uint8(header.ICMPv4ProtocolNumber) {
			pseudo = append(pseudo, s[:]...)
			pseudo = append(pseudo, d[:]...)
			pseudo = append(pseudo, 0, protocol, byte(len(seg)>>8), byte(len(seg)))
		}
	} else {
		ip := header.IPv6(pkt)
		src = netip.AddrFrom16([16]byte(ip.SourceAddressSlice()))
		dst = netip.AddrFrom16([16]byte(ip.DestinationAddressSlice()))
		protocol, seg = ip.NextHeader(), pkt[header.IPv6MinimumSize:]
		s, d := src.As16(), dst.As16()
		pseudo = append(pseudo, s[:]...)
		pseudo = append(pseudo, d[:]...)
		pseudo = append(pseudo, byte(len(seg)>>24), byte(len(seg)>>16), byte(len(seg)>>8), byte(len(seg)),
			0, 0, 0, protocol)
	}
	// A segment too short to hold its checksum stays as it is: it is no
	// sound segment, and a test sends it to see the gateway refuse it.
	offset, ok := map[uint8]int{
		uint8(tcp.ProtocolNumber):          tcpChecksum,
		uint8(header.UDPProtocolNumber):    udpChecksum,
		uint8(header.ICMPv4ProtocolNumber): icmpChecksum,
		uint8(header.ICMPv6ProtocolNumber): icmpChecksum,
	}[protocol]
	if ok && len(seg) >= offset+2 {
		// The checksum sums its segment with the field itself blank.
		binary.BigEndian.PutUint16(seg[offset:], 0)
		binary.BigEndian.PutUint16(seg[offset:], ^onesSum(pseudo, seg))
	}
	return pkt
}

// holds reports whether a packet's transport checksum holds as the packet
// stands: the one's-complement sum of its pseudo-header and its segment, the
// checksum included, is all ones. It sums byte by byte, apart from the
// gateway's own summing.
func holds(pkt []byte) bool {
	var all []byte
	if header.IPVersion(pkt) == header.IPv4Version {
		ip := header.IPv4(pkt)
		if ip.Protocol() != uint8(header.ICMPv4ProtocolNumber) {
			all = append(all, ip.SourceAddressSlice()...)
			all = append(all, ip.DestinationAddressSlice()...)
			all = append(all, 0, ip.Protocol(), byte(len(ip.Payload())>>8), byte(len(ip.Payload())))
		}
		all = append(all, ip.Payload()...)
	} else {
		ip := header.IPv6(pkt)
		seg := ip.Payload()
		all = append(all, ip.SourceAddressSlice()...)
		all = append(all, ip.DestinationAddressSlice()...)
		all = append(all, byte(len(seg)>>24), byte(len(seg)>>16), byte(len(seg)>>8), byte(len(seg)),
			0, 0, 0, ip.NextHeader())
		all = append(all, seg...)
	}
	var sum uint32
	for i, b := range all {
		if i%2 == 0 {
			sum += uint32(b) << 8
		} else {
			sum += uint32(b)
		}
	}
	for sum > 0xffff {
		sum = sum&0xffff + sum>>16
	}
	return sum == 0xffff
}

// ofNetwork is an overlay packet's header read apart, for go-cmp: where it
// comes from, where it goes, and what it carries.
type ofNetwork struct {
	From, To string
	Next     uint8
	Hops     uint8
}

// readOfNetwork reads an IPv6 packet's header.
func readOfNetwork(pkt []byte) ofNetwork {
	ip := header.IPv6(pkt)
	return ofNetwork{
		From: netip.AddrFrom16([16]byte(ip.SourceAddressSlice())).String(),
		To:   netip.AddrFrom16([16]byte(ip.DestinationAddressSlice())).String(),
		Next: ip.NextHeader(),
		Hops: ip.HopLimit(),
	}
}

// ofSite is a site's datagram's header read apart, for go-cmp: where it
// comes from, where it goes, what it carries, and its flags.
type ofSite struct {
	From, To string
	Protocol uint8
	Flags    uint8
}

// readOfSite reads an IPv4 datagram's header.
func readOfSite(pkt []byte) ofSite {
	ip := header.IPv4(pkt)
	return ofSite{
		From:     netip.AddrFrom4([4]byte(ip.SourceAddressSlice())).String(),
		To:       netip.AddrFrom4([4]byte(ip.DestinationAddressSlice())).String(),
		Protocol: ip.Protocol(),
		Flags:    ip.Flags(),
	}
}

// error6 is the ICMPv6 message an exit's netstack sends about a datagram of
// a device's: its type and code, then the datagram as the exit read it.
func error6(typ header.ICMPv6Type, code header.ICMPv6Code, quoted []byte) []byte {
	msg := header.ICMPv6(make([]byte, header.ICMPv6MinimumSize+len(quoted)))
	msg.SetType(typ)
	msg.SetCode(code)
	copy(msg[header.ICMPv6MinimumSize:], quoted)
	return msg
}

// labRouter is the borrowed router's stand-in. It records the claims the
// gateway installs and hands a packet to the one its destination lies in,
// under its read lock the way the router does; the packets the gateway
// carries reach carried.
type labRouter struct {
	carried chan []byte
	claimed chan string
	// takes decides whether Carry reports the packet taken; nil takes
	// every one.
	takes func(pkt []byte) bool
	// rowsHeld reports whether the gateway's rows are locked; nil where the
	// lab wired none.
	rowsHeld func() bool
	// refuses names the prefixes whose claims the router refuses; nil
	// refuses none.
	refuses func(prefix netip.Prefix) bool
	// underRows counts the calls made while the rows were locked.
	underRows atomic.Int64

	mtx     sync.RWMutex
	claims  []netip.Prefix
	deliver func(pkt []byte)
}

func newLabRouter() *labRouter {
	return &labRouter{carried: make(chan []byte, 64), claimed: make(chan string, 8)}
}

// Route, Deliver, and DeliverDefault are the egress's borrows, which the
// gateway never uses.
func (r *labRouter) Route([]byte)                                   {}
func (r *labRouter) Deliver(netip.Addr, func(pkt []byte)) func()    { return func() {} }
func (r *labRouter) DeliverDefault(deliver func(pkt []byte)) func() { return func() {} }

func (r *labRouter) Claim(prefix netip.Prefix, deliver func(pkt []byte)) (func(), error) {
	if r.rowsHeld != nil && r.rowsHeld() {
		r.underRows.Add(1)
	}
	if r.refuses != nil && r.refuses(prefix) {
		return nil, fmt.Errorf("claiming %s: not a prefix of the node's range", prefix)
	}
	r.mtx.Lock()
	defer r.mtx.Unlock()
	r.claims = append(r.claims, prefix)
	r.deliver = deliver
	r.claimed <- prefix.String()
	return func() {
		r.mtx.Lock()
		defer r.mtx.Unlock()
		r.claims = r.claims[:len(r.claims)-1]
	}, nil
}

func (r *labRouter) Carry(pkt []byte) bool {
	if r.rowsHeld != nil && r.rowsHeld() {
		r.underRows.Add(1)
	}
	r.carried <- bytes.Clone(pkt)
	if r.takes != nil {
		return r.takes(pkt)
	}
	return true
}

// claimsStanding lists the claims standing, in the order of their
// installation.
func (r *labRouter) claimsStanding() []string {
	r.mtx.RLock()
	defer r.mtx.RUnlock()
	names := make([]string, 0, len(r.claims))
	for _, prefix := range r.claims {
		names = append(names, prefix.String())
	}
	return names
}

// send hands a decrypted packet to the claim its destination lies in and
// reports whether one took it.
func (r *labRouter) send(pkt []byte) bool {
	dst := netip.AddrFrom16([16]byte(header.IPv6(pkt).DestinationAddressSlice()))
	r.mtx.RLock()
	defer r.mtx.RUnlock()
	for _, prefix := range r.claims {
		if prefix.Contains(dst) {
			r.deliver(pkt)
			return true
		}
	}
	return false
}

// labIntake is the site's interface in process: the kernel's side of it
// hands the gateway the packets a test sends, and takes what the gateway
// writes back into written.
type labIntake struct {
	from    chan []byte
	written chan []byte
	closed  chan struct{}
	once    sync.Once
	// failing makes the next read fail with the site gone.
	failing atomic.Bool
}

func newLabIntake() *labIntake {
	return &labIntake{
		from:    make(chan []byte, 64),
		written: make(chan []byte, 64),
		closed:  make(chan struct{}),
	}
}

func (i *labIntake) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	if i.failing.Load() {
		return 0, errors.New("the site is gone")
	}
	select {
	case pkt := <-i.from:
		copy(bufs[0][offset:], pkt)
		sizes[0] = len(pkt)
		return 1, nil
	case <-i.closed:
		return 0, os.ErrClosed
	}
}

func (i *labIntake) Write(bufs [][]byte, offset int) (int, error) {
	for _, buf := range bufs {
		i.written <- bytes.Clone(buf[offset:])
	}
	return len(bufs), nil
}

func (i *labIntake) MTU() (int, error) { return 1500, nil }

func (i *labIntake) Close() error {
	i.once.Do(func() { close(i.closed) })
	return nil
}

// lab is one running gateway beside its router and intake doubles.
type lab struct {
	app    *App
	router *labRouter
	intake *labIntake
	// stop cancels Run's context and returns what Run returned, or an
	// error once the wait passes without its return.
	stop func() error
}

// newLab runs the gateway over the doubles until the test's cleanup stops
// and closes it, its site's claim installed when it returns.
func newLab(t *testing.T, mutate func(*Config)) *lab {
	t.Helper()
	return newLabWith(t, newLabRouter(), newLabIntake(), mutate)
}

// newLabWith is newLab over the router and the intake given.
func newLabWith(t *testing.T, router *labRouter, intake *labIntake, mutate func(*Config)) *lab {
	t.Helper()
	l := &lab{router: router, intake: intake}
	cfg := Config{
		IA:     labIA,
		Router: l.router,
		Intake: l.intake,
		Site:   []netip.Prefix{labSite},
		Exit:   labExit,
	}
	if mutate != nil {
		mutate(&cfg)
	}
	app, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	l.app = app
	l.router.rowsHeld = func() bool {
		if app.mtx.TryLock() {
			app.mtx.Unlock()
			return false
		}
		return true
	}
	// stopped marks a stop the test made itself: the cleanup then holds the
	// gateway stopped and keeps its result the test's to judge.
	ctx, cancel := context.WithCancel(context.Background())
	returned := make(chan error, 1)
	go func() { returned <- app.Run(ctx) }()
	stopped := false
	l.stop = func() error {
		if stopped {
			return nil
		}
		stopped = true
		cancel()
		select {
		case err := <-returned:
			return err
		case <-time.After(wait):
			return errors.New("Run did not return once its context was canceled")
		}
	}
	t.Cleanup(func() {
		if err := l.stop(); err != nil {
			t.Error(err)
		}
		app.Close()
	})
	select {
	case got := <-l.router.claimed:
		if got != labClaimed.String() {
			t.Fatalf("the gateway's claim = %s, want the site's %s", got, labClaimed)
		}
	case <-time.After(wait):
		t.Fatal("the gateway claimed nothing")
	}
	return l
}

// send hands the gateway a packet of a device's.
func (l *lab) send(pkt []byte) { l.intake.from <- pkt }

// carried waits for the next packet the gateway carried to an exit.
func (l *lab) carried(t *testing.T) []byte {
	t.Helper()
	select {
	case pkt := <-l.router.carried:
		return pkt
	case <-time.After(wait):
		t.Fatal("the gateway carried nothing")
		return nil
	}
}

// written waits for the next packet the gateway wrote back to the site.
func (l *lab) written(t *testing.T) []byte {
	t.Helper()
	select {
	case pkt := <-l.intake.written:
		return pkt
	case <-time.After(wait):
		t.Fatal("the gateway wrote nothing back to the site")
		return nil
	}
}

// flush sends a probe from a port no test's flow uses and waits for the
// gateway to carry it: the gateway handled every packet sent before it.
func (l *lab) flush(t *testing.T) {
	t.Helper()
	l.send(site(device, peer, uint8(tcp.ProtocolNumber), 0, 0, syn(probePort, peerPort)))
	// The probe alone may be the next packet carried: a packet before it
	// reaching an exit was one the test meant to see dropped.
	got := header.IPv6(l.carried(t))
	if seg := got.Payload(); got.NextHeader() != uint8(tcp.ProtocolNumber) ||
		binary.BigEndian.Uint16(seg[:2]) != probePort.Port() {
		t.Fatalf("the gateway carried a packet of the site's before the probe: %x", got)
	}
}

// wroteNothing reports whether the gateway wrote nothing back to the site.
func (l *lab) wroteNothing(t *testing.T) bool {
	t.Helper()
	select {
	case pkt := <-l.intake.written:
		t.Fatalf("the gateway wrote %x back to the site, want nothing", pkt)
		return false
	default:
		return true
	}
}

// counter reads one of the gateway's counters by its name under the
// application's.
func (l *lab) counter(name string) int64 { return l.app.Counters()["gateway."+name] }

// refused is an error the gateway reported to the device, read apart.
type refused struct {
	Src, Dst string
	Type     header.ICMPv4Type
	Code     header.ICMPv4Code
	MTU      uint16
	// Quote is the datagram's header the message quotes.
	Quote header.IPv4
	// Rest is the quoted segment's first bytes.
	Rest []byte
}

// decodeRefused reads the error the gateway wrote to a device, checking
// both checksums on the way.
func decodeRefused(t *testing.T, pkt []byte) refused {
	t.Helper()
	ip := header.IPv4(pkt)
	if !ip.IsValid(len(pkt)) || !ip.IsChecksumValid() {
		t.Fatalf("the report %x is no sound IPv4 datagram", pkt)
	}
	msg := header.ICMPv4(ip.Payload())
	if got := header.ICMPv4Checksum(msg, 0); got != msg.Checksum() {
		t.Fatalf("the report's ICMP checksum = %x, want %x", msg.Checksum(), got)
	}
	quote := header.IPv4(msg.Payload())
	return refused{
		Src:   netip.AddrFrom4([4]byte(ip.SourceAddressSlice())).String(),
		Dst:   netip.AddrFrom4([4]byte(ip.DestinationAddressSlice())).String(),
		Type:  msg.Type(),
		Code:  msg.Code(),
		MTU:   msg.MTU(),
		Quote: quote[:int(quote.HeaderLength())],
		Rest:  msg.Payload()[quote.HeaderLength():],
	}
}

// addressed is what a report says of itself and of the datagram it quotes,
// for go-cmp: the strings of the addresses and the bytes of the rest.
type addressed struct {
	Src, Dst string
	Type     header.ICMPv4Type
	Code     header.ICMPv4Code
	MTU      uint16
	Quote    []byte
	Rest     []byte
}

func (r refused) addressed() addressed {
	return addressed{
		Src: r.Src, Dst: r.Dst, Type: r.Type, Code: r.Code, MTU: r.MTU,
		Quote: r.Quote, Rest: r.Rest,
	}
}

// TestCarriesAFlowsPacketsByRange checks the way out and the way back: a
// device's datagram rides as the node's range around its address toward the
// exit's range around the destination, the segment untouched behind a
// checksum that holds; the exit's answer reaches the device as the plain
// IPv4 datagram it expects, its checksum holding too; and a packet from
// another exit's range, or for a flow the device never opened, reaches
// nothing.
func TestCarriesAFlowsPacketsByRange(t *testing.T) {
	l := newLab(t, nil)
	// The datagram as the kernel hands it over, its segment sealed with the
	// checksum the device computed.
	pkt := site(device, peer, uint8(tcp.ProtocolNumber), 0, 0, syn(devicePort, peerPort))
	seg := header.IPv4(pkt).Payload()
	l.send(pkt)

	got := header.IPv6(l.carried(t))
	want := ofNetwork{
		From: wireguard.Address(labIA, device).String(),
		To:   wireguard.Address(labExit, peer).String(),
		Next: uint8(tcp.ProtocolNumber), Hops: 63,
	}
	if diff := cmp.Diff(want, readOfNetwork(got)); diff != "" {
		t.Errorf("the carried packet's header (-want +got):\n%s", diff)
	}
	// The segment is the device's own, its checksum alone moved to the
	// pseudo-header of the network; both checksums hold.
	carried, sent := bytes.Clone(got.Payload()), bytes.Clone(seg)
	binary.BigEndian.PutUint16(carried[tcpChecksum:], 0)
	binary.BigEndian.PutUint16(sent[tcpChecksum:], 0)
	if !bytes.Equal(carried, sent) || !holds(got) || !holds(pkt) {
		t.Errorf("the carried segment = %x (checksum holds: %v; the device's held: %v), want %x with its checksum moved",
			got.Payload(), holds(got), holds(pkt), seg)
	}
	if l.app.rowCount() != 1 {
		t.Errorf("rows = %d, want the flow's", l.app.rowCount())
	}

	// The answer from the exit's range, to the device's address of the
	// node's range, the ports swapped.
	answer := syn(peerPort, devicePort)
	if !l.router.send(network(wireguard.Address(labExit, peer), wireguard.Address(labIA, device),
		uint8(tcp.ProtocolNumber), answer)) {
		t.Fatal("the claim took not the exit's answer")
	}
	back := header.IPv4(l.written(t))
	if !back.IsValid(len(back)) || !back.IsChecksumValid() || !holds(back) {
		t.Fatalf("the restored datagram %x is no sound IPv4 datagram", back)
	}
	restored := ofSite{
		From: peer.String(), To: device.String(),
		Protocol: uint8(tcp.ProtocolNumber), Flags: header.IPv4FlagDontFragment,
	}
	if diff := cmp.Diff(restored, readOfSite(back)); diff != "" {
		t.Errorf("the restored datagram's header (-want +got):\n%s", diff)
	}
	// The segment is the exit's own, its checksum moved to the IPv4
	// pseudo-header; the datagram may not fragment.
	backSeg, answerSeg := bytes.Clone(back.Payload()), bytes.Clone(answer)
	binary.BigEndian.PutUint16(backSeg[tcpChecksum:], 0)
	binary.BigEndian.PutUint16(answerSeg[tcpChecksum:], 0)
	if back.Flags()&header.IPv4FlagDontFragment == 0 || !bytes.Equal(backSeg, answerSeg) {
		t.Errorf("the restored datagram's flags = %b and segment = %x, want unfragmentable and the exit's %x with its checksum moved",
			back.Flags(), back.Payload(), answer)
	}
	if l.counter("answered_packets_total") != 1 {
		t.Errorf("answered = %d, want one", l.counter("answered_packets_total"))
	}

	// Another exit's range answers the flow: dropped, for the flow rides
	// its own exit alone. Another port of the device answers nothing the
	// device opened: dropped.
	stranger := network(wireguard.Address(labElse, peer), wireguard.Address(labIA, device),
		uint8(tcp.ProtocolNumber), answer)
	if !l.router.send(stranger) {
		t.Fatal("the claim took not the stranger's answer")
	}
	if !l.router.send(network(wireguard.Address(labExit, peer), wireguard.Address(labIA, device),
		uint8(tcp.ProtocolNumber), syn(peerPort, netip.AddrPortFrom(device, 40001)))) {
		t.Fatal("the claim took not the unsought answer")
	}
	// The probe tells that the gateway handled every packet before it,
	// counters included; it is the second packet carried.
	l.flush(t)
	if got, answered := l.counter("dropped_packets_total"), l.counter("answered_packets_total"); got != 2 || answered != 1 {
		t.Errorf("dropped = %d and answered = %d, want the two strangers dropped and the one answer", got, answered)
	}
	if got := l.counter("carried_packets_total"); got != 2 {
		t.Errorf("carried = %d, want the flow's packet and the probe", got)
	}
	l.wroteNothing(t)
}

// TestKeepsTheFlowsFirstExit checks the row's work: a flow's later packets
// take the exit its first packet was given, though the rule would name
// another, for another would show the peer a new source address.
func TestKeepsTheFlowsFirstExit(t *testing.T) {
	var first atomic.Bool
	first.Store(true)
	l := newLab(t, func(cfg *Config) {
		cfg.Choose = func(netip.Addr) (addr.IA, bool) {
			if first.Swap(false) {
				return labExit, true
			}
			return labElse, true
		}
	})
	seg := syn(devicePort, peerPort)
	l.send(site(device, peer, uint8(tcp.ProtocolNumber), 0, 0, seg))
	l.send(site(device, peer, uint8(tcp.ProtocolNumber), 0, 0, seg))
	for i := range 2 {
		got := header.IPv6(l.carried(t))
		if dst := netip.AddrFrom16([16]byte(got.DestinationAddressSlice())); dst != wireguard.Address(labExit, peer) {
			t.Errorf("packet %d of the flow left toward %s, want the exit its first packet was given", i, dst)
		}
	}
}

// TestBindsAFlowByWhatTellsItApart checks that nothing but the flow's own
// packets reach it: the same ports over UDP, and an echo with the same
// number where a port would be, are flows of their own.
func TestBindsAFlowByWhatTellsItApart(t *testing.T) {
	l := newLab(t, nil)
	l.send(site(device, peer, uint8(tcp.ProtocolNumber), 0, 0, syn(devicePort, peerPort)))
	l.carried(t)

	// The UDP flow of the same addresses and ports was never opened.
	udpt := datagram(peerPort, devicePort, []byte("a stranger"))
	if !l.router.send(network(wireguard.Address(labExit, peer), wireguard.Address(labIA, device),
		uint8(header.UDPProtocolNumber), udpt)) {
		t.Fatal("the claim took not the datagram")
	}
	// An echo reply with the flow's port for its identifier: no echo of the
	// device's answers it.
	reply := network(wireguard.Address(labExit, peer), wireguard.Address(labIA, device),
		uint8(header.ICMPv6ProtocolNumber), echo6(header.ICMPv6EchoReply, devicePort.Port(), 1, nil))
	if !l.router.send(reply) {
		t.Fatal("the claim took not the echo reply")
	}
	l.wroteNothing(t)
	l.flush(t)
	if got := l.counter("dropped_packets_total"); got != 2 {
		t.Errorf("dropped = %d, want the two strangers", got)
	}
}
