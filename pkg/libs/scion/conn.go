// Package scion is the node's SCION library, the application seam: the
// socket (Conn) that carries datagrams over SCION paths and
// reverses arrival paths for replies, the address (Addr) naming a peer by
// ISD-AS and underlay address or service, and the path resolver
// (PathProvider) that composes discovered segments into end-to-end paths.
// Applications on a CION node link this package — and nothing else of the
// control plane — to become path-aware.
package scion

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/private/util"
	"github.com/scionproto/scion/pkg/scrypto"
	"github.com/scionproto/scion/pkg/slayers"
	"github.com/scionproto/scion/pkg/slayers/path"
	"github.com/scionproto/scion/pkg/slayers/path/onehop"
	spath "github.com/scionproto/scion/pkg/slayers/path/scion"

	"github.com/fancl20/cion/pkg/libs/bus"
	"github.com/fancl20/cion/pkg/libs/segment"
	"github.com/fancl20/cion/pkg/libs/underlay"
)

// Addr is the SCION network address of a peer. It doubles as the return
// route: replies leave on the IfID the peer's packet arrived on, or over the
// reversed arrival path when the peer reached us over a full SCION path.
//
// The interface ID and path are deliberately not part of String, so the
// address quic-go sees for a connection stays stable regardless of the
// interface a particular packet traveled on.
type Addr struct {
	// IA is the ISD-AS of the peer.
	IA addr.IA
	// Addr is the peer's underlay address.
	Addr netip.AddrPort
	// Service is the peer's SCION service destination. When non-zero, the
	// peer is named by ISD-AS and service instead of underlay address: the
	// destination is serialized as a service host, and the receiving AS's
	// router delivers to the registered backend — to no port the sender
	// names. Zero on every address a receive path derives, whose sources are
	// ordinary IPs.
	Service addr.SVC
	// IfID is the local egress interface toward the peer; zero means it is
	// resolved from the link table on write.
	IfID uint16
	// Path is the full data-plane path to the peer, supplied by the path
	// provider; nil sends over a one-hop path resolved from the link table.
	// The hop-field MACs come from the segment, computed by each on-path AS
	// at beacon time, not by the sender.
	Path *spath.Decoded
}

func (a *Addr) Network() string { return "scion" }

func (a *Addr) String() string {
	if a.Service != 0 {
		return fmt.Sprintf("%s,svc:%04x", a.IA, uint16(a.Service))
	}
	return fmt.Sprintf("%s,%s", a.IA, a.Addr)
}

// Conn is a net.PacketConn that carries datagrams over the SCION network on
// one-hop paths to directly connected neighbors, and over full paths to any
// peer a resolved Addr names. It implements the interface quic-go requires of
// a connection, so an HTTP/3 server or client rides the SCION data plane
// unchanged, and carries SCMP echo messages beside the UDP datagrams
// (scmp.go). Unless it is a control conn, the node's ECN state
// paces its datagrams to each destination node (ecn.go).
type Conn struct {
	localIA addr.IA
	// local is the bound underlay address of the endpoint: incoming packets
	// addressed to its port — on its host, or on the wildcard host under the
	// wildcard bind — are delivered here by the router.
	local netip.AddrPort
	// internal is the router's internal link address; raw SCION packets are
	// submitted there for forwarding.
	internal *net.UDPAddr
	// mac MACs the hop fields of outgoing one-hop paths, with the same key
	// the data plane verifies.
	mac hash.Hash
	// links holds the links one-hop writes may leave through, to resolve the
	// egress interface of fresh one-hop paths. Read live, so a topology
	// change reaches the conn without rebuilding it.
	links *bus.Topic[bus.LinkState]
	// ifDown is the node's interface-down topic, which the conn updates with
	// each signal it recognizes; nil publishes none.
	ifDown *bus.Topic[bus.InterfaceDownState]
	// wildcardHost resolves the host the conn names for itself under a
	// wildcard bind; nil names nothing, and no packet leaves the bind until a
	// host lands.
	wildcardHost func(ctx context.Context) netip.Addr
	// control marks every packet the conn sends with the control DSCP.
	control bool
	// ecn is the node's ECN state; nil paces and counts nothing.
	ecn *ECN

	conn underlay.UDPConn

	mtx    sync.Mutex // Guards the MAC hasher and the closed flag.
	closed bool
}

// ConnConfig configures a Conn.
type ConnConfig struct {
	// IA is the local ISD-AS.
	IA addr.IA
	// Bind is the underlay "host:port" address to listen on, the one the conn
	// names for itself unless its host is the wildcard. Port 0 binds an
	// ephemeral one.
	Bind string
	// InternalAddr is the router's internal underlay address.
	InternalAddr string
	// MACKey is the data-plane forwarding key, used to MAC one-hop paths.
	MACKey []byte
	// Links is the node's link state topic, whose usable links are the links
	// one-hop writes may leave through; the conn resolves one-hop egress
	// through it live, and a write to a neighbor the usable links lack fails
	// at once. A nil topic resolves nothing.
	Links *bus.Topic[bus.LinkState]
	// InterfaceDown is the node's interface-down topic: the conn's receive
	// paths recognize each SCMP External Interface Down signal and update
	// the topic with its arrival. Nil publishes none.
	InterfaceDown *bus.Topic[bus.InterfaceDownState]
	// WildcardHost resolves the host the conn names for itself where a
	// wildcard bind names none: the packets' source host, which the peer's
	// replies are addressed to and the local router delivers them by, and the
	// service-resolution replies' answer alike. Nil names nothing under the
	// wildcard, and no packet leaves one until a host lands.
	WildcardHost func(ctx context.Context) netip.Addr
	// Control marks every packet the conn sends with the control DSCP in the
	// traffic class, which the node's own data plane serves before data: set
	// for the node's control-plane conns, unset for the applications'.
	Control bool
	// Sockets is the socket source the underlay bind constructs through;
	// the zero value is the kernel's.
	Sockets underlay.Sockets
	// ECN is the node's ECN state, which every conn the node opens shares:
	// a conn other than a control one counts its datagrams to each
	// destination node there and keeps to the destination's rate, and every
	// conn hands it the answers to the node's echoes. Nil paces and counts
	// nothing, and drops the answers.
	ECN *ECN
}

// NewConn binds the endpoint's underlay address. Packets it sends are
// submitted to the router's internal link; packets the router delivers to
// the bound address are received from it.
func NewConn(cfg ConnConfig) (*Conn, error) {
	local, err := underlay.ResolveAddrPort(cfg.Bind)
	if err != nil {
		return nil, fmt.Errorf("parsing bind address: %w", err)
	}
	internal, err := net.ResolveUDPAddr("udp", cfg.InternalAddr)
	if err != nil {
		return nil, fmt.Errorf("parsing internal address: %w", err)
	}
	mac, err := scrypto.InitMac(cfg.MACKey)
	if err != nil {
		return nil, fmt.Errorf("initializing MAC: %w", err)
	}
	conn, err := cfg.Sockets.NewUDP(net.UDPAddrFromAddrPort(local), netip.AddrPort{})
	if err != nil {
		return nil, fmt.Errorf("binding endpoint address: %w", err)
	}
	// A zero port is replaced by the bound one, so the address the conn names
	// for itself is the one replies can reach.
	bound := conn.LocalAddr()
	boundIP, ok := netip.AddrFromSlice(bound.IP)
	if !ok {
		return nil, fmt.Errorf("bound address %v carries no IP", bound)
	}
	local = netip.AddrPortFrom(boundIP.Unmap(), uint16(bound.Port))
	return &Conn{
		localIA:      cfg.IA,
		local:        local,
		internal:     internal,
		mac:          mac,
		links:        cfg.Links,
		ifDown:       cfg.InterfaceDown,
		wildcardHost: cfg.WildcardHost,
		control:      cfg.Control,
		ecn:          cfg.ECN,
		conn:         conn,
	}, nil
}

// recordInterfaceDown recognizes an interface-down signal in a received
// packet and, when the conn has the topic, updates it with the signal's
// arrival. Reports the signal and whether one was recognized.
func (c *Conn) recordInterfaceDown(raw []byte) (InterfaceDownSignal, bool) {
	sig, ok := parseInterfaceDownPacket(raw)
	if ok && c.ifDown != nil {
		now := time.Now()
		link := segment.LinkID{IA: sig.IA, IfID: sig.IfID}
		c.ifDown.Update(func(s bus.InterfaceDownState) bus.InterfaceDownState {
			return s.Signaled(link, now)
		})
	}
	return sig, ok
}

// LocalPort returns the bound underlay port. An SCMP echo request sent by
// this connection carries it as the identifier, so the reply is delivered
// back here.
func (c *Conn) LocalPort() uint16 { return c.local.Port() }

// LocalAddr returns the endpoint's SCION address.
func (c *Conn) LocalAddr() net.Addr {
	return &Addr{IA: c.localIA, Addr: c.local}
}

// SourceAddr returns the underlay address the conn names for itself — its
// packets' source and its service-resolution replies' answer: the bound
// address while it names a host, else — under the wildcard bind — the
// wildcard host at the bound port. False when a wildcard bind has no host to
// name yet, the reply naming nothing and the requester's retry re-asking.
func (c *Conn) SourceAddr() (netip.AddrPort, bool) {
	host, err := c.sourceHost()
	if err != nil {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(host, c.local.Port()), true
}

// errWildcardNamesNoHost is a wildcard bind's send before any host landed:
// the packet it would name carries a source no reply could deliver to.
var errWildcardNamesNoHost = errors.New("the wildcard bind names no host a reply could reach")

// sourceHost returns the host the conn's packets name as their source — the
// one the peer's replies are addressed to and this node's own router
// delivers them by: the bound address while it names a host, else the
// wildcard host, for the wildcard names none itself. A wildcard bind that
// has resolved no host sends nothing.
func (c *Conn) sourceHost() (netip.Addr, error) {
	if host := c.local.Addr(); !host.IsUnspecified() {
		return host, nil
	}
	if c.wildcardHost != nil {
		if host := c.wildcardHost(context.Background()); host.IsValid() && !host.IsUnspecified() {
			return host, nil
		}
	}
	return netip.Addr{}, errWildcardNamesNoHost
}

// Close releases the underlay socket.
func (c *Conn) Close() error {
	c.mtx.Lock()
	defer c.mtx.Unlock()
	c.closed = true
	return c.conn.Close()
}

// ReadFrom reads the next datagram, returning it with the peer's address.
// Packets that are not SCION/UDP over a one-hop path are dropped silently —
// unless they are the interface-down signal the cache recognizes — the
// drafts' error the library's receive paths once dropped silently.
func (c *Conn) ReadFrom(b []byte) (int, net.Addr, error) {
	buf := make([]byte, underlay.BufferSize)
	for {
		n, _, err := c.conn.ReadFromUDP(buf)
		if err != nil {
			return 0, nil, err
		}
		payload, from, err := parseDatagramPacket(buf[:n])
		if err != nil {
			c.recordInterfaceDown(buf[:n])
			continue
		}
		if len(payload) > len(b) {
			payload = payload[:len(b)]
		}
		return copy(b, payload), from, nil
	}
}

// WriteTo sends the datagram to the peer as a SCION packet. A peer address
// carrying a path sends over that path — serialized fresh for every packet,
// so the routers' in-flight segment-ID updates never accumulate. A one-hop
// peer address has its path created fresh for every packet instead: the
// egress interface is taken from the address if the peer set one (replies),
// and resolved from the link table otherwise (client traffic). A peer
// address carrying a service names the destination by it: the receiving AS's
// internal link delivers to the registered backend, so no destination port
// is consulted and the wire carries zero. A conn other than a control one
// keeps to the rate the node's ECN state holds for the peer's node: a write
// whose turn lies past the hold is dropped, as the network would drop it,
// and reports success; none waits.
func (c *Conn) WriteTo(b []byte, addr net.Addr) (int, error) {
	peer, ok := addr.(*Addr)
	if !ok || peer == nil {
		return 0, fmt.Errorf("unexpected address type %T", addr)
	}
	dstPort := peer.Addr.Port()
	if peer.Service != 0 {
		dstPort = 0
	}
	raw, err := c.writePacket(peer, slayers.L4UDP, func(scn *slayers.SCION) ([]byte, error) {
		return serializeUDP(scn, c.local.Port(), dstPort, b)
	})
	if err != nil {
		return 0, err
	}
	if c.ecn != nil && !c.control && !c.ecn.admit(peer.IA, len(raw), time.Now()) {
		return len(b), nil
	}
	if _, err := c.conn.WriteToUDP(raw, c.internal); err != nil {
		return 0, err
	}
	return len(b), nil
}

// writePacket serializes a full SCION packet addressing the peer — with
// nextHdr as the layer after the SCION header — through the builder; the
// mutex guards the MAC hasher one-hop paths use. The source host resolves
// before the lock, for the wildcard host's resolver may spend a lookup's time
// and no send waits on another's.
func (c *Conn) writePacket(
	peer *Addr,
	nextHdr slayers.L4ProtocolType,
	build func(*slayers.SCION) ([]byte, error),
) ([]byte, error) {

	ifID := peer.IfID
	if peer.Path == nil && ifID == 0 {
		var err error
		if ifID, err = c.resolveLink(peer.IA); err != nil {
			return nil, err
		}
	}
	srcHost, err := c.sourceHost()
	if err != nil {
		return nil, err
	}
	c.mtx.Lock()
	defer c.mtx.Unlock()
	if c.closed {
		return nil, net.ErrClosed
	}
	scn, err := c.scionHeader(peer, ifID, nextHdr, srcHost)
	if err != nil {
		return nil, err
	}
	return build(scn)
}

// SetDeadline sets the read and write deadlines of the underlay socket.
func (c *Conn) SetDeadline(t time.Time) error {
	return c.conn.SetDeadline(t)
}

// SetReadDeadline sets the read deadline of the underlay socket.
func (c *Conn) SetReadDeadline(t time.Time) error {
	return c.conn.SetReadDeadline(t)
}

// SetWriteDeadline sets the write deadline of the underlay socket.
func (c *Conn) SetWriteDeadline(t time.Time) error {
	return c.conn.SetWriteDeadline(t)
}

// ErrNoLink reports a send addressed by ISD-AS alone — no path, no
// interface — to a node no usable link reaches: nothing left the node.
var ErrNoLink = errors.New("no link to neighbor")

// resolveLink reads the usable links for the neighbor's egress interface.
func (c *Conn) resolveLink(neighborIA addr.IA) (uint16, error) {
	for ifID, neighbor := range c.links.Latest().Usable() {
		if neighbor.Equal(neighborIA) {
			return ifID, nil
		}
	}
	return 0, fmt.Errorf("%w %s", ErrNoLink, neighborIA)
}

// scionHeader returns the SCION layer addressing the peer, over the peer's
// supplied path or over a fresh one-hop path on the given interface, naming
// srcHost as the source, ECT(0) in its traffic class, beneath the control
// DSCP on a control conn. It must be called with the mutex held: the one-hop
// hop-field MAC uses the shared hasher.
func (c *Conn) scionHeader(
	peer *Addr, ifID uint16, nextHdr slayers.L4ProtocolType, srcHost netip.Addr,
) (*slayers.SCION, error) {
	scn := &slayers.SCION{
		NextHdr: nextHdr,
		SrcIA:   c.localIA,
		DstIA:   peer.IA,
		// The traffic class carries the DSCP above the two ECN bits. Every
		// packet is ECN-capable, so the nodes on its way may mark it; only
		// nodes read the bits, for no host sees a SCION header.
		TrafficClass: ecnECT0,
	}
	if c.control {
		scn.TrafficClass |= underlay.ControlDSCP << 2
	}
	if peer.Path != nil {
		scn.PathType = spath.PathType
		scn.Path = peer.Path
	} else {
		segID := make([]byte, 2)
		if _, err := rand.Read(segID); err != nil {
			return nil, err
		}
		info := path.InfoField{
			SegID:     binary.BigEndian.Uint16(segID),
			ConsDir:   true,
			Timestamp: util.TimeToSecs(time.Now()),
		}
		firstHop := path.HopField{ConsIngress: 0, ConsEgress: ifID, ExpTime: 63}
		firstHop.Mac = path.MAC(c.mac, info, firstHop, nil)
		scn.PathType = onehop.PathType
		scn.Path = &onehop.Path{Info: info, FirstHop: firstHop}
	}
	if err := scn.SetSrcAddr(addr.HostIP(srcHost)); err != nil {
		return nil, err
	}
	dstHost := addr.HostIP(peer.Addr.Addr())
	if peer.Service != 0 {
		dstHost = addr.HostSVC(peer.Service)
	}
	if err := scn.SetDstAddr(dstHost); err != nil {
		return nil, err
	}
	return scn, nil
}

// serializeUDP wraps the payload in the SCION/UDP layers after the given
// header.
func serializeUDP(scn *slayers.SCION, srcPort, dstPort uint16, payload []byte) ([]byte, error) {
	udp := &slayers.UDP{SrcPort: srcPort, DstPort: dstPort}
	buffer := gopacket.NewSerializeBuffer()
	err := gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true},
		scn, udp, gopacket.Payload(payload))
	if err != nil {
		return nil, err
	}
	return buffer.Bytes(), nil
}

// parseDatagramPacket extracts the datagram and the peer's address from a
// received SCION packet. A one-hop arrival records the interface it arrived
// on, so replies take a fresh one-hop path over that link; a full SCION path
// is reversed for the reply, generalizing the one-hop case.
func parseDatagramPacket(raw []byte) ([]byte, *Addr, error) {
	pkt := gopacket.NewPacket(raw, slayers.LayerTypeSCION, gopacket.NoCopy)
	scnL := pkt.Layer(slayers.LayerTypeSCION)
	if scnL == nil {
		return nil, nil, errors.New("no SCION layer")
	}
	scn := scnL.(*slayers.SCION)
	udpL := pkt.Layer(slayers.LayerTypeSCIONUDP)
	if udpL == nil {
		return nil, nil, errors.New("no UDP layer")
	}
	udp := udpL.(*slayers.UDP)
	from, err := peerAddr(scn)
	if err != nil {
		return nil, nil, err
	}
	from.Addr = netip.AddrPortFrom(from.Addr.Addr(), udp.SrcPort)
	return udp.LayerPayload(), from, nil
}

// peerAddr derives the reply route from a received packet's SCION layer: the
// source's IA and IP address, the reversed path on a SCION path, or the
// arrival interface for a fresh one-hop reply on a one-hop path.
func peerAddr(scn *slayers.SCION) (*Addr, error) {
	src, err := scn.SrcAddr()
	if err != nil || src.Type() != addr.HostTypeIP {
		return nil, errors.New("no source host a reply could address")
	}
	srcAddr := src.IP()
	if !srcAddr.IsValid() || srcAddr.IsUnspecified() {
		return nil, errors.New("no source host a reply could address")
	}
	if scn.SrcIA.IsWildcard() {
		return nil, errors.New("wildcard source IA")
	}
	from := &Addr{IA: scn.SrcIA, Addr: netip.AddrPortFrom(srcAddr, 0)}
	switch p := scn.Path.(type) {
	case *onehop.Path:
		// Rather than reversing the completed OneHopPath into a two-hop
		// SCIONPath (Sections 2.4.3–2.4.4), replies leave on a fresh
		// OneHopPath out of SecondHop.ConsIngress: SCIONPath egress drops
		// packets while BFD is down and targets the persisted locator, whereas
		// OneHopPath serves candidate/confirmation RPCs and echoes while BFD
		// is down and aims at the peer's observed source address.
		from.IfID = p.SecondHop.ConsIngress
	case *spath.Raw:
		// Replies reverse the arrival path. The routers updated the path's
		// segment IDs in flight, so the reversed path starts with the IDs
		// this end's hop MACs verify against. ToDecoded copies the values
		// out of the receive buffer, and Reverse reverses the copy.
		decoded, err := p.ToDecoded()
		if err != nil {
			return nil, err
		}
		reversed, err := decoded.Reverse()
		if err != nil {
			return nil, err
		}
		from.Path = reversed.(*spath.Decoded)
	default:
		return nil, fmt.Errorf("unsupported path type %v", scn.PathType)
	}
	return from, nil
}
