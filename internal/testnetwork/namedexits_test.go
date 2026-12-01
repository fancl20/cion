package testnetwork

import (
	"bufio"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/scionproto/scion/pkg/addr"
	wgconn "golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/tuntest"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"

	"github.com/fancl20/cion/internal/services"
	"github.com/fancl20/cion/pkg/apps/wireguard"
	"github.com/fancl20/cion/pkg/core/webpki/webpkitest"
)

// The named-exit suite rides the WireGuard topology — the core and the
// leaf, each an exit beside its WireGuard application — with a client that
// speaks the overlay's IPv6 alone and names its exit in each destination:
// the exit's range of the network around the lab internet's address, so
// that the service which answers names the exit that carried the flow.

// namedExits is the suite's two exits beside the share of the lab's internet
// each stands on its own loopback host.
type namedExits struct {
	core, leaf       *Node
	coreNet, leafNet *labInternet
}

// startNamedExits boots the core and the leaf of the WireGuard topology on
// the static builder, each loading the WireGuard application beside the
// egress, with a share of the lab's internet on its own loopback host,
// answering in its own name.
func startNamedExits(t *testing.T) namedExits {
	t.Helper()
	var l namedExits
	nodes := bootTopology(t, webpkitest.New(t), staticTopology{
		core:  wireguardA,
		nodes: []addr.IA{wireguardA, wireguardB},
		links: [][2]addr.IA{{wireguardA, wireguardB}},
		mutate: func(cfg *services.NodeConfig) {
			cfg.Applications = []string{"wireguard", "egress"}
			host := netip.MustParseAddrPort(cfg.Control).Addr()
			cfg.AppArguments.Wireguard.HostPort = pinnedHostPort(t, host)
			if cfg.Core {
				l.coreNet = standInternet(t, host, "core", netip.MustParseAddr("192.0.2.1"))
				cfg.Internet = l.coreNet.reach
			} else {
				l.leafNet = standInternet(t, host, "leaf", netip.MustParseAddr("192.0.2.2"))
				cfg.Internet = l.leafNet.reach
			}
		},
	})
	l.core, l.leaf = nodes[wireguardA].Node, nodes[wireguardB].Node
	return l
}

// nativeHost is a client of the overlay's IPv6 alone: a WireGuard device
// holding its entry's key — the only key it holds, an exit being an address
// rather than a peer — whose packets a netstack writes and reads through a
// channel TUN. Its address is a host's address of the network and its route
// the network's whole range.
type nativeHost struct {
	stack *stack.Stack
}

// newNativeHost builds the client at addr, entering through the node whose
// key and host-facing endpoint it is given.
func newNativeHost(t *testing.T, key wireguard.PrivateKey, entry wireguard.PublicKey,
	endpoint netip.AddrPort, addr netip.Addr) *nativeHost {

	t.Helper()
	tun := tuntest.NewChannelTUN()
	dev := device.NewDevice(tun.TUN(), wgconn.NewDefaultBind(),
		device.NewLogger(device.LogLevelSilent, "cion-host-test"))
	lines := []string{
		"private_key=" + hex.EncodeToString(key[:]),
		"public_key=" + entry.String(),
		"endpoint=" + endpoint.String(),
		"allowed_ip=" + wireguard.Network.String(),
		"persistent_keepalive_interval=1",
	}
	if err := dev.IpcSet(strings.Join(lines, "\n")); err != nil {
		dev.Close()
		t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		t.Fatal(err)
	}
	t.Cleanup(dev.Close)

	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	t.Cleanup(s.Destroy)
	link := channel.New(512, uint32(wireguard.OverlayMTU), "")
	if err := s.CreateNIC(1, link); err != nil {
		t.Fatal(err)
	}
	if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol: ipv6.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   tcpip.AddrFromSlice(addr.AsSlice()),
			PrefixLen: 128,
		},
	}, stack.AddressProperties{}); err != nil {
		t.Fatal(err)
	}
	network := tcpip.AddressWithPrefix{
		Address:   tcpip.AddrFromSlice(wireguard.Network.Masked().Addr().AsSlice()),
		PrefixLen: wireguard.Network.Bits(),
	}
	s.SetRouteTable([]tcpip.Route{{Destination: network.Subnet(), NIC: 1}})

	// The netstack's packets go to the device for encrypting, and the
	// device's decrypted packets return to the netstack, until the test
	// ends; the device's close unblocks a packet left at the channel.
	ctx, cancel := context.WithCancel(t.Context())
	var pumped sync.WaitGroup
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
			case tun.Outbound <- raw:
			case <-ctx.Done():
				return
			}
		}
	})
	pumped.Go(func() {
		for {
			var raw []byte
			select {
			case raw = <-tun.Inbound:
			case <-ctx.Done():
				return
			}
			link.InjectInbound(ipv6.ProtocolNumber, stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: buffer.MakeWithData(raw),
			}))
		}
	})
	t.Cleanup(func() {
		cancel()
		pumped.Wait()
	})
	return &nativeHost{stack: s}
}

// named returns the lab internet's address as the client reaches it through
// the exit: the exit's range of the network around the address.
func named(exit addr.IA, dst netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(wireguard.Address(exit, dst.Addr()), dst.Port())
}

// fullAddressOf converts an address for the client stack's NIC.
func fullAddressOf(addr netip.AddrPort) tcpip.FullAddress {
	return tcpip.FullAddress{
		NIC: 1, Addr: tcpip.AddrFromSlice(addr.Addr().AsSlice()), Port: addr.Port(),
	}
}

// echoStream dials the lab's echo through the exit, writes the payload while
// reading its echo, and returns the name of the service that answered. The
// read runs beside the write, so a stream longer than either side's buffers
// crosses without either waiting on the other.
func (h *nativeHost) echoStream(ctx context.Context, exit addr.IA, payload string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, exitAttempt)
	defer cancel()
	conn, err := gonet.DialContextTCP(ctx, h.stack, fullAddressOf(named(exit, labEcho)), ipv6.ProtocolNumber)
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

// echoDatagram sends the payload to the lab's echo over UDP through the
// exit and returns the name the answering service prefixed to its reply.
func (h *nativeHost) echoDatagram(ctx context.Context, exit addr.IA, payload string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, exitAttempt)
	defer cancel()
	dst := fullAddressOf(named(exit, labEcho))
	conn, err := gonet.DialUDP(h.stack, nil, &dst, ipv6.ProtocolNumber)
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

// assertNamed checks the client's internet leaves through the exit it names:
// the TCP stream — long enough to segment across the overlay's MTU — and
// the UDP datagram come back from the exit's own services. Each wait covers
// the session with the entry forming and the first exchange a full queue
// under a loaded runner lost: an overlay drops rather than stalls, and the
// counters say so beside an oversized packet's drop. The stream completing
// is the proof that its segments fit the MTU — the router drops an oversized
// inner packet at every retransmission, which would leave it unfinished.
func assertNamed(t *testing.T, client *nativeHost, exit addr.IA, via *labInternet) {
	t.Helper()
	ctx := t.Context()
	PollErr(t, "the TCP echo through "+via.name, func() error {
		name, err := client.echoStream(ctx, exit, strings.Repeat("a stream through "+via.name+" ", 2000))
		if err == nil && name != via.name {
			err = fmt.Errorf("the TCP echo answered from %s, want %s", name, via.name)
		}
		return err
	})
	PollErr(t, "the UDP echo through "+via.name, func() error {
		name, err := client.echoDatagram(ctx, exit, "a datagram through "+via.name)
		if err == nil && name != via.name {
			err = fmt.Errorf("the UDP echo answered from %s, want %s", name, via.name)
		}
		return err
	})
}

// TestExitsNamedInTheAddress is the proof of exits named in the address: a
// client holding one session — with its entry alone, the only key it holds —
// reaches the internet through whichever exit it names in the destination,
// the exit's range of the network around the internet address. The client
// sits on the leaf, registered there; its TCP stream and its UDP datagram
// leave through the core when it names the core and through the leaf when it
// names the leaf, each answered by the exit it named, the replies returning
// over the mesh to the client's address of the network and so through its
// entry's host device to the client; and naming the core again answers from
// the core again. The entry reads these flows: its mesh carries every
// packet, its relay none, and the exit's host port never hears of the
// client — no session and no handshake with any exit.
func TestExitsNamedInTheAddress(t *testing.T) {
	t.Parallel()
	l := startNamedExits(t)
	a, b := l.core, l.leaf
	t.Cleanup(func() {
		t.Logf("node A counters: %v", wireguardOf(a).Counters())
		t.Logf("node B counters: %v", wireguardOf(b).Counters())
	})

	// The mesh stands in both directions before the client joins.
	Poll(t, "the leaf reaches the core", func() bool {
		return pingFrom(t.Context(), b, a.app.IA(), a.host)
	})
	Poll(t, "the core reaches the leaf", func() bool {
		return pingFrom(t.Context(), a, b.app.IA(), b.host)
	})

	// One client, on the leaf: registered there, so both nodes hold it — the
	// entry's host device admitting its packets under its address of the
	// network.
	hostKey, hostPub := newHostKey(t)
	hostAddr := sliceHostAddr(assignedSlice(t, b), 10)
	registerHost(t, a, wireguard.HostEntry{
		PublicKey: hostPub, Addr: hostAddr, IA: wireguardB, Note: "test"})
	Poll(t, "both nodes holding the client", func() bool {
		return tailnetHolds(a, hostAddr) && tailnetHolds(b, hostAddr)
	})
	client := newNativeHost(t, hostKey, wireguardOf(b).PublicKey(), nodeHostPort(b),
		wireguard.Address(wireguardB, hostAddr))

	counters := func() (core, leaf map[string]int64) {
		return wireguardOf(a).Counters(), wireguardOf(b).Counters()
	}
	coreBefore, leafBefore := counters()
	assertNamed(t, client, wireguardA, l.coreNet)
	assertNamed(t, client, wireguardB, l.leafNet)
	assertNamed(t, client, wireguardA, l.coreNet)
	coreAfter, leafAfter := counters()
	if got := leafAfter["wireguard.relayed_datagrams_total"] - leafBefore["wireguard.relayed_datagrams_total"]; got != 0 {
		t.Errorf("the leaf relayed %d datagrams, want none: the client's session ends at its entry", got)
	}
	if got := coreAfter["wireguard.host_datagrams_total"] - coreBefore["wireguard.host_datagrams_total"]; got != 0 {
		t.Errorf("the core's host port received %d datagrams, want none: the client holds no session with the core", got)
	}
	if got := leafAfter["wireguard.sent_datagrams_total"]; got <= leafBefore["wireguard.sent_datagrams_total"] {
		t.Errorf("the leaf's mesh socket sent %d datagrams, want above %d: it read the client's flows and carried them",
			got, leafBefore["wireguard.sent_datagrams_total"])
	}
}
