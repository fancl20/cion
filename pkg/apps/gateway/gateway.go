// Package gateway is the gateway application: the way the devices of a site
// — the phones, consoles, and laptops of one LAN — reach the network with no
// client and no key of their own. A site's kernel hands the node the packets
// bound for the network through the descriptor of a virtual interface, the
// intake, which a process apart from the node creates and passes over: the
// node holds no privilege, and the descriptor is all the two share for the
// site's packets. The gateway translates each packet — the device's IPv4 in,
// the overlay's IPv6 out, the exit named in the destination by its range and
// the device's address held in the node's own range — and hands it to the
// WireGuard application's router, which carries it by range as it carries a
// host's. It ends no connection: a device's TCP and UDP run to the exit's
// netstack and its echo to the exit's relay. One row per flow keeps the exit
// the flow's first packet was given while the flow speaks, so a connection
// keeps its exit and a device receives the answers to its own flows alone.
// What the gateway cannot carry it reports to the device, the way a router
// does.
package gateway

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/scionproto/scion/pkg/addr"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"

	"github.com/fancl20/cion/pkg/apps/gateway/intake"
	"github.com/fancl20/cion/pkg/apps/wireguard"
	"github.com/fancl20/cion/pkg/libs/loops"
)

// Gateway policy: how long a flow's row stands and how many stand.
const (
	// gatewayIdle is how long a flow stays silent before the gateway forgets
	// its row.
	gatewayIdle = 5 * time.Minute
	// maxRows bounds the flows whose rows one gateway holds — TCP, UDP, and
	// echo flows counted together.
	maxRows = 16384
)

// maxDatagram is the largest IPv4 datagram the mesh carries: the overlay MTU
// less the twenty bytes an IPv6 header holds over an IPv4 one. A datagram
// rides the mesh in one piece — an exit takes no fragment.
const maxDatagram = wireguard.OverlayMTU - (header.IPv6MinimumSize - header.IPv4MinimumSize)

// unheld are the ranges no device of a site holds — the unspecified, the
// loopback, the link-local, the multicast, and the broadcast — so no
// address of them is a source the gateway admits. A site prefix overlapping
// one refuses at the assembly, rather than dropping the site's packets in
// silence.
var unheld = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("255.255.255.255/32"),
}

// counters are the gateway's own accounting: the operating system's tooling
// cannot see in-process translating, so the application counts. Every
// counter is a monotonic total since start.
type counters struct {
	// carriedPackets counts the packets a device sent that an exit's tunnel
	// or the node's own egress took.
	carriedPackets atomic.Int64
	// answeredPackets counts the answers the gateway restored to a device
	// and wrote back through the intake.
	answeredPackets atomic.Int64
	// reportedPackets counts the errors the gateway wrote to a device.
	reportedPackets atomic.Int64
	// droppedPackets counts the packets dropped in silence, as a router
	// drops: one no device of the site sent, a datagram's later fragment, a
	// protocol or ICMP message no exit carries, a destination no router
	// forwards, a packet at a claimed address that answers no flow of the
	// device's, a malformed datagram, a packet for an exit the directory
	// holds no device of, and one the intake refused to take back.
	droppedPackets atomic.Int64
}

// Config configures the application.
type Config struct {
	// IA is the node's ISD-AS: a device's address rides the mesh inside the
	// node's range of the network.
	IA addr.IA
	// Router is the overlay routing the application borrows from the
	// WireGuard application.
	Router wireguard.Router
	// Intake is the site's interface: the packets bound for the network come
	// in through it, and the answers and the reports go back out through
	// it.
	Intake intake.Device
	// Site lists the site's addresses, as IPv4 prefixes: the source a packet
	// must carry to be a device's, and the addresses the gateway claims
	// answers for. None may overlap the tailnet range, whose addresses name
	// hosts, nor a range no device of a site holds.
	Site []netip.Prefix
	// Exit is the node every flow is carried through.
	Exit addr.IA

	// Choose overrides how a flow's exit is named, for tests; nil names Exit
	// for every destination an exit serves.
	Choose func(dst netip.Addr) (addr.IA, bool)
	// Idle overrides the row's idle bound, for tests; zero means the
	// constant.
	Idle time.Duration
	// Rows overrides the row bound, for tests; zero means the constant.
	Rows int
}

// App is the gateway application: the intake's reader translating each
// device's packet into the overlay's shape, the rows holding each flow to
// its exit, the claim the router answers through, and the reports to the
// devices.
type App struct {
	ia     addr.IA
	router wireguard.Router
	intake intake.Device
	// site holds the site's prefixes, masked.
	site []netip.Prefix
	// claimed holds the site's prefixes as they lie in the node's range of
	// the network.
	claimed []netip.Prefix
	choose  func(dst netip.Addr) (addr.IA, bool)
	cnt     *counters
	idle    time.Duration
	bound   int

	wg        sync.WaitGroup
	closeOnce sync.Once

	// mtx guards the rows and the undo. The router runs the claim's delivery
	// under its own lock and it takes mtx, so no router method may run
	// while mtx is held.
	mtx  sync.Mutex
	rows map[flow]*row
	// undo uninstalls the claims Run installed.
	undo []func()
	// closed marks the gateway released. A claim installed after it, by a
	// Run starting as Close runs, uninstalls at once: the release took none.
	closed bool
}

// New assembles the application: the site's addresses checked and masked,
// the prefixes they claim inside the node's range, the exit choice, and the
// empty rows. The claim waits for Run.
func New(cfg Config) (*App, error) {
	if cfg.IA.IsZero() {
		return nil, fmt.Errorf("no ISD-AS")
	}
	if cfg.Router == nil {
		return nil, fmt.Errorf("no router")
	}
	if cfg.Intake == nil {
		return nil, fmt.Errorf("no intake")
	}
	if cfg.Exit.IsZero() {
		return nil, fmt.Errorf("no exit")
	}
	if len(cfg.Site) == 0 {
		return nil, fmt.Errorf("no site addresses")
	}
	site := make([]netip.Prefix, 0, len(cfg.Site))
	claimed := make([]netip.Prefix, 0, len(cfg.Site))
	for _, prefix := range cfg.Site {
		if !prefix.IsValid() || !prefix.Addr().Is4() {
			return nil, fmt.Errorf("the site address %s is no IPv4 prefix", prefix)
		}
		prefix = prefix.Masked()
		if wireguard.Tailnet.Overlaps(prefix) {
			return nil, fmt.Errorf("the site %s overlaps the tailnet range %s, "+
				"whose addresses name hosts", prefix, wireguard.Tailnet)
		}
		for _, band := range unheld {
			if band.Overlaps(prefix) {
				return nil, fmt.Errorf("the site %s overlaps %s, a range no device "+
					"of a site holds", prefix, band)
			}
		}
		site = append(site, prefix)
		claimed = append(claimed, netip.PrefixFrom(
			wireguard.Address(cfg.IA, prefix.Addr()), 96+prefix.Bits()))
	}
	a := &App{
		ia:      cfg.IA,
		router:  cfg.Router,
		intake:  cfg.Intake,
		site:    site,
		claimed: claimed,
		choose:  cfg.Choose,
		cnt:     &counters{},
		idle:    cfg.Idle,
		bound:   cfg.Rows,
		rows:    make(map[flow]*row),
	}
	if a.choose == nil {
		exit := cfg.Exit
		a.choose = func(dst netip.Addr) (addr.IA, bool) {
			if serves(dst) && !a.ofSite(dst) {
				return exit, true
			}
			return 0, false
		}
	}
	if a.idle == 0 {
		a.idle = gatewayIdle
	}
	if a.bound == 0 {
		a.bound = maxRows
	}
	return a, nil
}

// serves reports whether an exit serves a destination: one the internet
// holds, outside the tailnet. The site's own addresses are the site's to
// reach, on its own line, and no exit serves them.
func serves(dst netip.Addr) bool {
	return dst.IsGlobalUnicast() && !wireguard.Tailnet.Contains(dst)
}

// Run serves the gateway until the context is canceled or the intake fails.
// The site's addresses are claimed on the router as Run starts, the rows
// expire on their sweep, and the reader takes each packet the site's kernel
// directs into the intake. The context's end closes the intake, which ends
// the reader. An intake that fails ends Run with its error under the node's
// degraded posture; the claim stands until Close.
func (a *App) Run(ctx context.Context) error {
	if err := a.claim(); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = a.intake.Close() })
	defer stop()
	loops.Go(ctx, &a.wg, "gateway sweep", a.sweep)
	// The reader ends only by a failure: the intake closing is the context's
	// own end, and anything else is the intake's.
	err := a.read()
	cancel()
	a.wg.Wait()
	if errors.Is(err, os.ErrClosed) {
		return nil
	}
	return fmt.Errorf("reading the site's packets: %w", err)
}

// claim installs on the router the delivery of each site prefix, the way the
// addresses lie in the node's range; a refusal uninstalls the ones standing.
// No router method runs under the rows' lock: a claim takes packets at
// once, and their delivery takes that lock under the router's own. A
// gateway released meanwhile keeps none of the claims.
func (a *App) claim() error {
	var undo []func()
	for _, prefix := range a.claimed {
		unclaim, err := a.router.Claim(prefix, a.deliver)
		if err != nil {
			for _, unclaim := range undo {
				unclaim()
			}
			return fmt.Errorf("claiming the site's %s: %w", prefix, err)
		}
		undo = append(undo, unclaim)
	}
	a.mtx.Lock()
	defer a.mtx.Unlock()
	if a.closed {
		for _, unclaim := range undo {
			unclaim()
		}
		return errors.New("the gateway closed as its claims were installed")
	}
	a.undo = undo
	slog.Info("Serving the gateway", "ia", a.ia, "site", a.site)
	return nil
}

// Close retires the application: the claims Run installed uninstall — the
// site's addresses counting toward the default delivery again — and the
// intake closes, the interface remaining whatever its maker holds. A second
// call releases nothing.
func (a *App) Close() {
	a.closeOnce.Do(func() {
		a.mtx.Lock()
		a.closed = true
		undo := a.undo
		a.undo = nil
		a.mtx.Unlock()
		for _, unclaim := range undo {
			unclaim()
		}
		if err := a.intake.Close(); err != nil {
			slog.Debug("Closing the gateway's intake", "err", err)
		}
	})
}

// Counters snapshots the gateway's counters by the names the labs read them
// by.
func (a *App) Counters() map[string]int64 {
	return map[string]int64{
		"gateway.carried_packets_total":  a.cnt.carriedPackets.Load(),
		"gateway.answered_packets_total": a.cnt.answeredPackets.Load(),
		"gateway.reported_packets_total": a.cnt.reportedPackets.Load(),
		"gateway.dropped_packets_total":  a.cnt.droppedPackets.Load(),
	}
}

// read takes the packets the site's kernel directs into the intake until it
// closes or fails, sizing each buffer for the interface's MTU where it is
// above the overlay's — a packet past either keeps at least the header its
// report quotes.
func (a *App) read() error {
	mtu, err := a.intake.MTU()
	if err != nil {
		return err
	}
	bufs := [][]byte{make([]byte, max(mtu, wireguard.OverlayMTU))}
	sizes := make([]int, 1)
	for {
		n, err := a.intake.Read(bufs, sizes, 0)
		for i := range n {
			a.take(bufs[i][:sizes[i]])
		}
		if err != nil {
			return err
		}
	}
}

// sweep forgets the rows silent past the idle bound, twice each bound, until
// the context ends.
func (a *App) sweep(ctx context.Context) {
	tick := time.NewTicker(a.idle / 2)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			a.expire(now)
		}
	}
}

// take carries one packet a site's device sent toward the exit its flow is
// named for, or reports what keeps it from carrying it. A packet no device
// of the site sent, a later fragment, a destination a router forwards to
// none of — a loopback, a multicast, or a broadcast one — and a protocol or
// ICMP message no exit carries drop in silence, as does one for an exit the
// directory holds no device of. A first fragment, a destination no exit
// serves, a flow past the row bound, and a packet naming the node's own exit
// with no egress beside it — and a destination among the site's own
// addresses, which no exit serves — are refused to the device as ones no
// exit is named for; a datagram too large for the mesh is reported too big
// when it may not fragment, and refused when it may — a smaller fragment
// would not pass either.
func (a *App) take(pkt []byte) {
	if !sound(pkt) {
		a.cnt.droppedPackets.Add(1)
		return
	}
	ip := header.IPv4(pkt)
	src := netip.AddrFrom4([4]byte(ip.SourceAddressSlice()))
	// The site's prefixes hold global unicast addresses alone, the
	// assembly having refused any other, so the site's is the only question.
	if !a.ofSite(src) {
		a.cnt.droppedPackets.Add(1)
		return
	}
	// A later fragment is never answered: an error would restate the report
	// its first fragment earned, or invent one.
	if ip.FragmentOffset() != 0 {
		a.cnt.droppedPackets.Add(1)
		return
	}
	dst := netip.AddrFrom4([4]byte(ip.DestinationAddressSlice()))
	if !dst.IsGlobalUnicast() {
		a.cnt.droppedPackets.Add(1)
		return
	}
	// An exit takes no fragment.
	if ip.More() {
		a.prohibit(pkt)
		return
	}
	exit, ok := a.choose(dst)
	if !ok {
		a.prohibit(pkt)
		return
	}
	if int(ip.TotalLength()) > maxDatagram {
		if ip.Flags()&header.IPv4FlagDontFragment != 0 {
			a.tooBig(pkt)
		} else {
			a.prohibit(pkt)
		}
		return
	}
	payload := ip.Payload()[:int(ip.TotalLength())-int(ip.HeaderLength())]
	f, ok := flowOf(src, dst, ip.Protocol(), payload)
	if !ok {
		a.cnt.droppedPackets.Add(1)
		return
	}
	// The row holds the exit the flow's first packet was given.
	pinned, ok := a.pin(f, exit)
	if !ok {
		a.prohibit(pkt)
		return
	}
	if a.router.Carry(toNetwork(a.ia, pinned, ip, payload)) {
		a.cnt.carriedPackets.Add(1)
		return
	}
	if wireguard.Range(a.ia).Contains(wireguard.Address(pinned, dst)) {
		// The node's own range, which only the default delivery takes.
		a.prohibit(pkt)
		return
	}
	// An exit the directory holds no device of: a next hop that is down,
	// which a router drops in silence.
	a.cnt.droppedPackets.Add(1)
}

// ofSite reports whether the address lies among the site's.
func (a *App) ofSite(src netip.Addr) bool {
	for _, prefix := range a.site {
		if prefix.Contains(src) {
			return true
		}
	}
	return false
}

// flowOf reads the flow a device's datagram belongs to: what tells it from
// another — the protocol, the two addresses, and the ports its segment
// names, the device's own first — an echo holding its identifier in the
// device's port and no peer port. It reports false for a protocol or ICMP
// message no exit carries and a segment too short to read.
func flowOf(src, dst netip.Addr, protocol uint8, payload []byte) (flow, bool) {
	f := flow{device: src, peer: dst, protocol: protocol}
	if tcpip.TransportProtocolNumber(protocol) == header.ICMPv4ProtocolNumber {
		echo := header.ICMPv4(payload)
		if len(payload) < header.ICMPv4MinimumSize || echo.Type() != header.ICMPv4Echo {
			return flow{}, false
		}
		f.devicePort = echo.Ident()
		return f, true
	}
	var ok bool
	if f.devicePort, f.peerPort, ok = ports(protocol, payload); !ok {
		return flow{}, false
	}
	return f, true
}

// ports reads a TCP or UDP segment's source and destination ports, and
// reports false for another protocol and a segment too short to read.
func ports(protocol uint8, seg []byte) (source, destination uint16, ok bool) {
	switch tcpip.TransportProtocolNumber(protocol) {
	case tcp.ProtocolNumber:
		if len(seg) < header.TCPMinimumSize {
			return 0, 0, false
		}
		return header.TCP(seg).SourcePort(), header.TCP(seg).DestinationPort(), true
	case udp.ProtocolNumber:
		if len(seg) < header.UDPMinimumSize {
			return 0, 0, false
		}
		return header.UDP(seg).SourcePort(), header.UDP(seg).DestinationPort(), true
	}
	return 0, 0, false
}

// sound reports whether the datagram's header is whole and its length
// honest: no shorter than the header it declares, and the header no longer
// than the datagram nor than the bytes held. A datagram the intake cut short
// passes while its header names a length past what the mesh carries — the
// case its report quotes — and fails while it names one the mesh would have
// taken, which no sound intake hands over.
func sound(pkt []byte) bool {
	if !isIPv4(pkt) {
		return false
	}
	ip := header.IPv4(pkt)
	headerLen, total := int(ip.HeaderLength()), int(ip.TotalLength())
	if headerLen < header.IPv4MinimumSize || headerLen > total || headerLen > len(pkt) {
		return false
	}
	return total <= len(pkt) || total > maxDatagram
}

// isIPv4 reports whether the packet carries an IPv4 header.
func isIPv4(pkt []byte) bool {
	return len(pkt) >= header.IPv4MinimumSize && header.IPVersion(pkt) == header.IPv4Version
}
