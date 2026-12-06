package testnetwork

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/scionproto/scion/pkg/addr"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"

	"github.com/fancl20/cion/internal/services"
	"github.com/fancl20/cion/pkg/apps"
	"github.com/fancl20/cion/pkg/apps/gateway"
	"github.com/fancl20/cion/pkg/apps/wireguard"
	"github.com/fancl20/cion/pkg/core/webpki/webpkitest"
)

// The gateway suite rides the WireGuard topology — the core and the leaf,
// each an exit beside its WireGuard application — with a site on the leaf:
// the gateway application there takes a device's plain IPv4 through an
// intake in process, which stands for the kernel's side of the interface the
// helper hands over, and carries each flow to the exit its argument names.
// The lab's internet answers in the name of the exit that carried the flow,
// so the device learns which exit served it while holding no key and no
// client.

// The lab's site: its addresses, a device of it, and the port its flows
// leave from.
var (
	labSite     = "192.168.1.0/24"
	labDevice   = netip.MustParseAddr("192.168.1.10")
	labDeviceAt = netip.AddrPortFrom(labDevice, 40000)
)

// gatewayOf returns a node's booted gateway application.
func gatewayOf(n *Node) *gateway.App {
	return n.app.Application("gateway").(*gateway.App)
}

// siteIntake is the gateway's intake in process. Its reading side hands the
// gateway the packets the site's kernel directed into the interface — a
// device's, as its netstack writes them, or a test's own — and its writing
// side takes what the gateway writes back: each packet reaches the device's
// netstack, as the kernel forwards it on, and stays in a log for the test.
type siteIntake struct {
	// from carries the site's packets into the gateway.
	from chan []byte
	// to carries the gateway's packets to the device's netstack.
	to chan []byte

	mtx sync.Mutex
	log [][]byte

	closed chan struct{}
	once   sync.Once
}

func newSiteIntake() *siteIntake {
	return &siteIntake{
		from:   make(chan []byte, 256),
		to:     make(chan []byte, 256),
		closed: make(chan struct{}),
	}
}

func (i *siteIntake) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case pkt := <-i.from:
		copy(bufs[0][offset:], pkt)
		sizes[0] = len(pkt)
		return 1, nil
	case <-i.closed:
		return 0, os.ErrClosed
	}
}

func (i *siteIntake) Write(bufs [][]byte, offset int) (int, error) {
	for _, buf := range bufs {
		pkt := slices.Clone(buf[offset:])
		i.mtx.Lock()
		i.log = append(i.log, pkt)
		i.mtx.Unlock()
		select {
		case i.to <- pkt:
		case <-i.closed:
			return 0, os.ErrClosed
		}
	}
	return len(bufs), nil
}

func (i *siteIntake) MTU() (int, error) { return 1500, nil }

func (i *siteIntake) Close() error {
	i.once.Do(func() { close(i.closed) })
	return nil
}

// written counts the packets the gateway wrote back to the site.
func (i *siteIntake) written() int {
	i.mtx.Lock()
	defer i.mtx.Unlock()
	return len(i.log)
}

// awaitReport waits for the first ICMP error the gateway wrote back to the
// site past the given count, checked sound, and fails the test if none
// comes.
func (i *siteIntake) awaitReport(t *testing.T, past int) header.IPv4 {
	t.Helper()
	var report header.IPv4
	PollErr(t, "the gateway's sound ICMP error back to the site", func() error {
		i.mtx.Lock()
		log := slices.Clone(i.log)
		i.mtx.Unlock()
		for _, pkt := range log[min(past, len(log)):] {
			if ip := header.IPv4(pkt); ip.IsValid(len(pkt)) &&
				ip.Protocol() == uint8(header.ICMPv4ProtocolNumber) && ip.IsChecksumValid() {
				report = ip
				return nil
			}
		}
		return fmt.Errorf("%d packets written so far", len(log))
	})
	return report
}

// siteDevice is one device of the site: a netstack at a private address of
// the site's prefix whose default route leads into the intake, the way the
// site's kernel routes a packet bound for the network into the interface.
// It holds no key and runs no client.
type siteDevice struct {
	stack *stack.Stack
}

// newSiteDevice builds the device at labDevice behind the intake, pumping
// both ways until the test ends.
func newSiteDevice(t *testing.T, intake *siteIntake) *siteDevice {
	t.Helper()
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	t.Cleanup(s.Destroy)
	link := channel.New(512, 1500, "")
	if err := s.CreateNIC(1, link); err != nil {
		t.Fatal(err)
	}
	if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol: ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address: tcpip.AddrFrom4(labDevice.As4()), PrefixLen: 24,
		},
	}, stack.AddressProperties{}); err != nil {
		t.Fatal(err)
	}
	site := tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{192, 168, 1, 0}), PrefixLen: 24}
	s.SetRouteTable([]tcpip.Route{
		{Destination: site.Subnet(), NIC: 1},
		{Destination: header.IPv4EmptySubnet, NIC: 1},
	})

	ctx, cancel := context.WithCancel(t.Context())
	var pumped sync.WaitGroup
	// The device's packets go into the intake, as the kernel directs them
	// into the interface; the gateway's come back into the device.
	pumped.Go(func() {
		for {
			pkt := link.ReadContext(ctx)
			if pkt == nil {
				return
			}
			wire := stack.BufferSince(pkt.LinkHeader())
			raw := slices.Clone(wire.Flatten())
			wire.Release()
			pkt.DecRef()
			select {
			case intake.from <- raw:
			case <-ctx.Done():
				return
			}
		}
	})
	pumped.Go(func() {
		for {
			var pkt []byte
			select {
			case pkt = <-intake.to:
			case <-ctx.Done():
				return
			}
			link.InjectInbound(ipv4.ProtocolNumber, stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: buffer.MakeWithData(pkt),
			}))
		}
	})
	t.Cleanup(func() {
		cancel()
		pumped.Wait()
	})
	return &siteDevice{stack: s}
}

// echoStream dials the lab's echo in plain IPv4, with no exit named, and
// returns the name of the service that answered beside the payload's echo.
// The read runs beside the write, so a stream longer than either side's
// buffers crosses without either waiting on the other.
func (d *siteDevice) echoStream(ctx context.Context, payload string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, exitAttempt)
	defer cancel()
	conn, err := gonet.DialContextTCP(ctx, d.stack, tcpip.FullAddress{
		NIC: 1, Addr: tcpip.AddrFrom4(labEcho.Addr().As4()), Port: labEcho.Port(),
	}, ipv4.ProtocolNumber)
	if err != nil {
		return "", err
	}
	defer func() { _ = conn.Close() }()
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	r := bufio.NewReader(conn)
	name, err := r.ReadString('\n')
	if err != nil {
		return "", fmt.Errorf("reading the answering service's name: %w", err)
	}
	written := make(chan error, 1)
	go func() {
		_, err := io.WriteString(conn, payload)
		written <- err
	}()
	echo := make([]byte, len(payload))
	_, readErr := io.ReadFull(r, echo)
	if writeErr := <-written; readErr == nil {
		readErr = writeErr
	}
	if readErr != nil {
		return "", fmt.Errorf("reading the echo: %w", readErr)
	}
	if string(echo) != payload {
		return "", fmt.Errorf("the echo returned %d altered bytes, want %d", len(echo), len(payload))
	}
	return strings.TrimSuffix(name, "\n"), nil
}

// echoDatagram sends the payload to the lab's echo over UDP in plain IPv4
// and returns the name the answering service prefixed to its reply.
func (d *siteDevice) echoDatagram(ctx context.Context, payload string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, exitAttempt)
	defer cancel()
	dst := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(labEcho.Addr().As4()), Port: labEcho.Port()}
	conn, err := gonet.DialUDP(d.stack, nil, &dst, ipv4.ProtocolNumber)
	if err != nil {
		return "", err
	}
	defer func() { _ = conn.Close() }()
	deadline, _ := ctx.Deadline()
	_ = conn.SetReadDeadline(deadline)
	if _, err := io.WriteString(conn, payload); err != nil {
		return "", err
	}
	buf := make([]byte, 1500)
	n, err := conn.Read(buf)
	if err != nil {
		return "", fmt.Errorf("reading the reply: %w", err)
	}
	name, echo, ok := strings.Cut(string(buf[:n]), ":")
	if !ok || echo != payload {
		return "", fmt.Errorf("the reply %q echoes no %q", buf[:n], payload)
	}
	return name, nil
}

// datagram is a UDP datagram of the payload from the device to the lab's
// echo under the IPv4 flags given, its checksum set: a packet a device's
// kernel hands over to the interface.
func datagram(flags uint8, payload []byte) []byte {
	seg := header.UDP(make([]byte, header.UDPMinimumSize+len(payload)))
	seg.Encode(&header.UDPFields{
		SrcPort: labDeviceAt.Port(), DstPort: labEcho.Port(), Length: uint16(len(seg)),
	})
	copy(seg.Payload(), payload)
	pkt := header.IPv4(make([]byte, header.IPv4MinimumSize+len(seg)))
	pkt.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(pkt)),
		Flags:       flags,
		TTL:         64,
		Protocol:    uint8(header.UDPProtocolNumber),
		SrcAddr:     tcpip.AddrFrom4(labDevice.As4()),
		DstAddr:     tcpip.AddrFrom4(labEcho.Addr().As4()),
	})
	seg.SetChecksum(^checksum.Checksum(seg, header.PseudoHeaderChecksum(
		header.UDPProtocolNumber, pkt.SourceAddress(), pkt.DestinationAddress(), uint16(len(seg)))))
	copy(pkt.Payload(), seg)
	return pkt
}

// refusal is an ICMP error the gateway wrote to a device, read apart for
// go-cmp: where it says it comes from and where it goes, its type, code,
// and MTU, and the datagram it quotes.
type refusal struct {
	From, To string
	Type     header.ICMPv4Type
	Code     header.ICMPv4Code
	MTU      uint16
	Quotes   quotation
}

// readRefusal reads the report the intake handed over, checked sound on the
// way: its IPv4 header's checksum and its message's.
func readRefusal(pkt []byte) refusal {
	ip := header.IPv4(pkt)
	msg := header.ICMPv4(ip.Payload())
	if !ip.IsChecksumValid() || header.ICMPv4Checksum(msg, 0) != msg.Checksum() {
		panic(fmt.Sprintf("the gateway's report %x carries a wrong checksum", pkt))
	}
	return refusal{
		From: netip.AddrFrom4([4]byte(ip.SourceAddressSlice())).String(),
		To:   netip.AddrFrom4([4]byte(ip.DestinationAddressSlice())).String(),
		Type: msg.Type(), Code: msg.Code(), MTU: msg.MTU(),
		Quotes: readQuotation(msg.Payload()),
	}
}

// quotation is the datagram an ICMP error quotes, read apart for go-cmp.
// The quote names the whole datagram and holds its first bytes, so the
// ports are read where they lie.
type quotation struct {
	From, To   string
	Protocol   uint8
	SourcePort uint16
}

// readQuotation reads the quoted datagram's header and its segment's first
// port.
func readQuotation(quote []byte) quotation {
	ip := header.IPv4(quote)
	return quotation{
		From:       netip.AddrFrom4([4]byte(ip.SourceAddressSlice())).String(),
		To:         netip.AddrFrom4([4]byte(ip.DestinationAddressSlice())).String(),
		Protocol:   ip.Protocol(),
		SourcePort: binary.BigEndian.Uint16(quote[header.IPv4MinimumSize:]),
	}
}

// syn is a TCP segment opening a connection from the device to the lab's
// echo, its checksum set, behind an IPv4 header.
func syn() []byte {
	seg := header.TCP(make([]byte, header.TCPMinimumSize))
	seg.Encode(&header.TCPFields{
		SrcPort: labDeviceAt.Port(), DstPort: labEcho.Port(),
		DataOffset: header.TCPMinimumSize, Flags: header.TCPFlagSyn, WindowSize: 0xffff,
	})
	pkt := header.IPv4(make([]byte, header.IPv4MinimumSize+len(seg)))
	pkt.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(pkt)),
		TTL:         64,
		Protocol:    uint8(tcp.ProtocolNumber),
		SrcAddr:     tcpip.AddrFrom4(labDevice.As4()),
		DstAddr:     tcpip.AddrFrom4(labEcho.Addr().As4()),
	})
	seg.SetChecksum(^checksum.Checksum(seg, header.PseudoHeaderChecksum(
		tcp.ProtocolNumber, pkt.SourceAddress(), pkt.DestinationAddress(), uint16(len(seg)))))
	copy(pkt.Payload(), seg)
	return pkt
}

// gatewayLab is the WireGuard topology serving a site: the core and the
// leaf, the gateway on the leaf, and a device of the site behind its
// intake.
type gatewayLab struct {
	core, leaf       *Node
	coreNet, leafNet *labInternet
	intake           *siteIntake
	device           *siteDevice
}

// startGateway boots the core and the leaf on the static builder, each an
// exit, and loads the gateway on the leaf beside the applications named,
// naming exit the exit of every flow of the site. The core loads the
// WireGuard application beside the egress alone.
func startGateway(t *testing.T, applications []string, exit addr.IA) *gatewayLab {
	t.Helper()
	l := &gatewayLab{intake: newSiteIntake()}
	nodes := bootTopology(t, webpkitest.New(t), staticTopology{
		core:  wireguardA,
		nodes: []addr.IA{wireguardA, wireguardB},
		links: [][2]addr.IA{{wireguardA, wireguardB}},
		mutate: func(cfg *services.NodeConfig) {
			host := netip.MustParseAddrPort(cfg.Control).Addr()
			cfg.AppArguments.Wireguard.HostPort = pinnedHostPort(t, host)
			if cfg.Core {
				cfg.Applications = []string{"wireguard", "egress"}
				l.coreNet = standInternet(t, host, "core", netip.MustParseAddr("192.0.2.1"))
				cfg.Internet = l.coreNet.reach
				return
			}
			cfg.Applications = applications
			l.leafNet = standInternet(t, host, "leaf", netip.MustParseAddr("192.0.2.2"))
			cfg.Internet = l.leafNet.reach
			cfg.Intake = l.intake
			cfg.AppArguments.Gateway = apps.GatewayArguments{
				Exit: exit.String(), Site: []string{labSite},
			}
		},
	})
	l.core, l.leaf = nodes[wireguardA].Node, nodes[wireguardB].Node
	t.Cleanup(func() {
		t.Logf("node A counters: %v", wireguardOf(l.core).Counters())
		t.Logf("node B counters: %v", wireguardOf(l.leaf).Counters())
		t.Logf("node B gateway counters: %v", gatewayOf(l.leaf).Counters())
	})
	l.device = newSiteDevice(t, l.intake)

	// The mesh stands in both directions before the device speaks.
	Poll(t, "the leaf reaches the core", func() bool {
		return pingFrom(t.Context(), l.leaf, l.core.app.IA(), l.core.host)
	})
	Poll(t, "the core reaches the leaf", func() bool {
		return pingFrom(t.Context(), l.core, l.leaf.app.IA(), l.leaf.host)
	})
	return l
}

// assertServedBy checks the site's internet is served by the exit via names:
// a TCP stream long enough to segment across the overlay's MTU and a UDP
// datagram leave the device in plain IPv4 and come back from the exit's own
// services. Each wait covers the mesh session forming and the first exchange
// a full queue under a loaded runner lost. The stream completing is the
// proof that its segments fit the MTU, the device's own of 1500: the exit's
// netstack names a smaller segment, and the router would drop an oversized
// packet at every retransmission.
func (l *gatewayLab) assertServedBy(t *testing.T, via string) {
	t.Helper()
	ctx := t.Context()
	PollErr(t, "the TCP echo through "+via, func() error {
		name, err := l.device.echoStream(ctx, strings.Repeat("a stream through "+via+" ", 2000))
		if err == nil && name != via {
			err = fmt.Errorf("the TCP echo answered from %s, want %s", name, via)
		}
		return err
	})
	PollErr(t, "the UDP echo through "+via, func() error {
		name, err := l.device.echoDatagram(ctx, "a datagram through "+via)
		if err == nil && name != via {
			err = fmt.Errorf("the UDP echo answered from %s, want %s", name, via)
		}
		return err
	})
	Poll(t, "the gateway having carried and answered", func() bool {
		counters := gatewayOf(l.leaf).Counters()
		return counters["gateway.carried_packets_total"] > 0 &&
			counters["gateway.answered_packets_total"] > 0
	})
}

// TestASiteRidesTheGateway is the gateway's proof on the real topology: a
// device of the site — a plain IPv4 stack at a private address, holding no
// key and no client — reaches the lab's internet through the exit the
// gateway names, with no exit in its destination: through the core when the
// gateway names the core, the TCP stream and the UDP datagram answered by
// the core's own services over the mesh; through the leaf itself when the
// gateway names its own node, answered by the leaf's services with the
// egress beside the gateway. Naming its own node with no egress beside it,
// the gateway refuses the device's connection back with an unreachable, the
// quote naming the device's datagram.
func TestASiteRidesTheGateway(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		apps   []string
		exit   addr.IA
		served string
	}{
		{
			"through the far exit",
			[]string{"wireguard", "egress", "gateway"}, wireguardA, "core",
		},
		{
			"through the node's own exit beside the egress",
			[]string{"wireguard", "egress", "gateway"}, wireguardB, "leaf",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := startGateway(t, tc.apps, tc.exit)
			l.assertServedBy(t, tc.served)
		})
	}

	t.Run("through the node's own exit with no egress beside it", func(t *testing.T) {
		l := startGateway(t, []string{"wireguard", "gateway"}, wireguardB)
		past := l.intake.written()
		l.intake.from <- syn()
		want := refusal{
			From: labEcho.Addr().String(), To: labDevice.String(),
			Type: header.ICMPv4DstUnreachable, Code: header.ICMPv4AdminProhibited,
			Quotes: quotation{
				From: labDevice.String(), To: labEcho.Addr().String(),
				Protocol: uint8(tcp.ProtocolNumber), SourcePort: labDeviceAt.Port(),
			},
		}
		if diff := cmp.Diff(want, readRefusal(l.intake.awaitReport(t, past))); diff != "" {
			t.Errorf("the report to the device (-want +got):\n%s", diff)
		}
		if got := gatewayOf(l.leaf).Counters()["gateway.carried_packets_total"]; got != 0 {
			t.Errorf("the gateway carried %d packets with no egress named, want none", got)
		}
	})
}

// TestASiteHearsWhatTheMeshCannotCarry checks the gateway answers a device
// as a router does, on the real topology: a datagram too large for the mesh
// is reported too big when it may not fragment, with the largest datagram
// the mesh carries, and refused when it may; and an answer the network
// sends to a flow the device never opened — a stranger's, arriving over the
// mesh from the far exit's range — reaches no device and drops.
func TestASiteHearsWhatTheMeshCannotCarry(t *testing.T) {
	t.Parallel()
	l := startGateway(t, []string{"wireguard", "egress", "gateway"}, wireguardA)
	l.assertServedBy(t, "core")

	// A datagram the mesh cannot carry, with the device's own segment of
	// 1240 bytes: too large whole, by either flag.
	tooBig := datagram(header.IPv4FlagDontFragment, make([]byte, 1240))
	past := l.intake.written()
	l.intake.from <- tooBig
	want := refusal{
		From: labEcho.Addr().String(), To: labDevice.String(),
		Type: header.ICMPv4DstUnreachable, Code: header.ICMPv4FragmentationNeeded, MTU: 1260,
		Quotes: quotation{
			From: labDevice.String(), To: labEcho.Addr().String(),
			Protocol: uint8(header.UDPProtocolNumber), SourcePort: labDeviceAt.Port(),
		},
	}
	if diff := cmp.Diff(want, readRefusal(l.intake.awaitReport(t, past))); diff != "" {
		t.Errorf("the report to the device (-want +got):\n%s", diff)
	}
	mayFragment := datagram(0, make([]byte, 1240))
	past = l.intake.written()
	l.intake.from <- mayFragment
	want.Code, want.MTU = header.ICMPv4AdminProhibited, 0
	if diff := cmp.Diff(want, readRefusal(l.intake.awaitReport(t, past))); diff != "" {
		t.Errorf("the report to the device for the datagram that may fragment (-want +got):\n%s", diff)
	}

	// A stranger's answer, from the far exit's range to the device at a
	// port no flow of its uses, routed over the mesh as the exit's would
	// be: the gateway drops it.
	dropped := gatewayOf(l.leaf).Counters()["gateway.dropped_packets_total"]
	seg := header.TCP(make([]byte, header.TCPMinimumSize))
	seg.Encode(&header.TCPFields{
		SrcPort: labEcho.Port(), DstPort: labDeviceAt.Port() + 1,
		DataOffset: header.TCPMinimumSize, Flags: header.TCPFlagAck,
	})
	stray := header.IPv6(make([]byte, header.IPv6MinimumSize+len(seg)))
	stray.Encode(&header.IPv6Fields{
		PayloadLength: uint16(len(seg)), TransportProtocol: tcp.ProtocolNumber, HopLimit: 64,
		SrcAddr: tcpip.AddrFrom16(wireguard.Address(wireguardA, labEcho.Addr()).As16()),
		DstAddr: tcpip.AddrFrom16(wireguard.Address(wireguardB, labDevice).As16()),
	})
	copy(stray.Payload(), seg)
	wireguardOf(l.core).Router().Route(stray)
	Poll(t, "the gateway dropping the stranger's answer", func() bool {
		return gatewayOf(l.leaf).Counters()["gateway.dropped_packets_total"] == dropped+1
	})
	if got := gatewayOf(l.leaf).Counters()["gateway.answered_packets_total"]; got == 0 {
		t.Error("the gateway answered nothing on the site's own flows")
	}
}
