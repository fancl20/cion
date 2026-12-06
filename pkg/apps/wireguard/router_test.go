package wireguard

import (
	"net/netip"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/scionproto/scion/pkg/addr"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// testIA is the node the router tests route for.
var testIA = addr.MustIAFrom(20, 0xff0000000001)

// netipToAddress converts an overlay address for a netstack header.
func netipToAddress(ip netip.Addr) tcpip.Address {
	return tcpip.AddrFromSlice(ip.AsSlice())
}

// ip6Packet builds a minimal IPv6 packet between two addresses of the
// network, a host's beside a destination a client names an exit by.
func ip6Packet(t *testing.T, src, dst netip.Addr, payload []byte) []byte {
	t.Helper()
	pkt := make([]byte, header.IPv6MinimumSize+len(payload))
	ipHdr := header.IPv6(pkt)
	ipHdr.Encode(&header.IPv6Fields{
		PayloadLength: uint16(len(payload)),
		HopLimit:      64,
		SrcAddr:       netipToAddress(src),
		DstAddr:       netipToAddress(dst),
	})
	copy(pkt[header.IPv6MinimumSize:], payload)
	return pkt
}

// ipPacket builds a minimal IPv4 packet between two overlay addresses; proto
// 1 (ICMP) keeps the payload trivial.
func ipPacket(t *testing.T, src, dst netip.Addr, payload []byte) []byte {
	t.Helper()
	pkt := make([]byte, header.IPv4MinimumSize+len(payload))
	ipHdr := header.IPv4(pkt)
	ipHdr.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(pkt)),
		TTL:         64,
		Protocol:    1,
		SrcAddr:     netipToAddress(src),
		DstAddr:     netipToAddress(dst),
	})
	copy(pkt[header.IPv4MinimumSize:], payload)
	return pkt
}

// take reads the next packet a pipe delivered.
func take(t *testing.T, p *pipe) []byte {
	t.Helper()
	select {
	case pkt := <-p.inbound:
		return pkt
	case <-time.After(2 * time.Second):
		t.Fatal("no packet was delivered")
		return nil
	}
}

func assertNothing(t *testing.T, p *pipe) {
	t.Helper()
	select {
	case pkt := <-p.inbound:
		t.Fatalf("packet %x arrived uninvited", pkt)
	case <-time.After(50 * time.Millisecond):
	}
}

// landed names the pipe the router's last delivery went to — the router
// delivers before it returns — and "" when none of the pipes holds one.
func landed(pipes ...*pipe) string {
	for _, p := range pipes {
		select {
		case <-p.inbound:
			return p.name
		default:
		}
	}
	return ""
}

// TestRouterRoutesByDestination checks the table's lookups: owned host /32s
// to the host device, mesh slices longest-prefix first — and no default for
// a mesh device's packets, a destination no slice claims counting
// unroutable.
func TestRouterRoutesByDestination(t *testing.T) {
	cnt := &counters{}
	r := newRouter(OverlayMTU, testIA, cnt)
	hostDev := newPipe("host", OverlayMTU, cnt)
	meshA := newPipe("mesh-a", OverlayMTU, cnt)
	meshB := newPipe("mesh-b", OverlayMTU, cnt)

	host := netip.MustParseAddr("100.64.1.10")
	netA := netip.MustParsePrefix("100.64.1.0/24")
	netWide := netip.MustParsePrefix("100.64.0.0/16")
	r.rebuild(hostDev,
		[]hostRoute{{addr: host, owned: true}},
		[]route{{prefix: netWide, dst: meshA}, {prefix: netA, dst: meshB}},
	)

	// An owned host's /32 goes to the host device — from anywhere.
	fromMesh := func(pkt []byte) { r.route(pkt) }
	fromMesh(ipPacket(t, netip.MustParseAddr("100.64.2.10"), host, nil))
	if pkt := take(t, hostDev); pkt == nil {
		t.Fatal("host /32 did not route")
	}

	// Longest prefix wins: the /24's slice routes to its device over the
	// covering /16.
	r.route(ipPacket(t, host, netip.MustParseAddr("100.64.1.20"), nil))
	if pkt := take(t, meshB); pkt == nil {
		t.Fatal("the longest slice did not route to its device")
	}
	r.route(ipPacket(t, host, netip.MustParseAddr("100.64.9.20"), nil))
	if pkt := take(t, meshA); pkt == nil {
		t.Fatal("the covering slice did not route to its device")
	}

	// A mesh device's packet takes no default: a destination no slice
	// claims counts unroutable.
	before := cnt.unroutablePackets.Load()
	r.route(ipPacket(t, host, netip.MustParseAddr("192.0.2.53"), nil))
	if unroutable := cnt.unroutablePackets.Load(); unroutable != before+1 {
		t.Errorf("unroutable count = %d after an internet-bound packet, want %d",
			unroutable, before)
	}

	// A reply a service produces still routes to its host, never a default.
	r.Route(ipPacket(t, netip.MustParseAddr("192.0.2.53"), host, nil))
	if pkt := take(t, hostDev); pkt == nil {
		t.Fatal("service reply did not route to the host")
	}
}

// TestRouterDeliversServedAddress checks the delivery a resident service
// installs: with one standing, packets reach it by destination exactly — from
// any arrival — while an address of the node's own slice that is neither a
// host's nor the served one stays unroutable, and the undo leaves the address
// unroutable again, the service's assembly the only thing that routes it.
func TestRouterDeliversServedAddress(t *testing.T) {
	cnt := &counters{}
	r := newRouter(OverlayMTU, testIA, cnt)
	hostDev := newPipe("host", OverlayMTU, cnt)
	mesh := newPipe("mesh", OverlayMTU, cnt)
	host := netip.MustParseAddr("100.64.1.10")
	own := netip.MustParseAddr("100.64.1.1")
	r.rebuild(hostDev,
		[]hostRoute{{addr: host, owned: true}},
		[]route{{prefix: netip.MustParsePrefix("100.64.2.0/24"), dst: mesh}},
	)

	// Without the application the node's own address stays unroutable.
	before := cnt.unroutablePackets.Load()
	r.route(ipPacket(t, host, own, nil))
	if unroutable := cnt.unroutablePackets.Load(); unroutable != before+1 {
		t.Fatalf("the unserved own address counted %d unroutable, want %d",
			unroutable, before+1)
	}

	// delivery is one packet the served address received, by destination
	// and payload — strings for go-cmp's eyes, netip being unexported
	// fields all the way down.
	type delivery struct {
		Dst  string
		Data string
	}
	var got []delivery
	undo := r.Deliver(own, func(pkt []byte) {
		got = append(got, delivery{
			Dst:  addressToNetip(header.IPv4(pkt).DestinationAddress()).String(),
			Data: string(pkt[header.IPv4MinimumSize:]),
		})
	})

	// The host's leg and a far peer's leg alike: delivery is by
	// destination, never by arrival.
	r.routeFromHost(ipPacket(t, host, own, []byte("near")))
	r.route(ipPacket(t, netip.MustParseAddr("100.64.2.10"), own, []byte("far")))
	want := []delivery{
		{Dst: own.String(), Data: "near"},
		{Dst: own.String(), Data: "far"},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("the served address's deliveries (-want +got):\n%s", diff)
	}

	// An address of the node's own slice that is neither a host's nor the
	// node's own stays unroutable.
	before = cnt.unroutablePackets.Load()
	r.route(ipPacket(t, host, netip.MustParseAddr("100.64.1.99"), nil))
	if unroutable := cnt.unroutablePackets.Load(); unroutable != before+1 {
		t.Errorf("an unallocated address of the own slice routed, want unroutable")
	}

	undo()
	r.route(ipPacket(t, host, own, []byte("gone")))
	if unroutable := cnt.unroutablePackets.Load(); unroutable != before+2 {
		t.Error("the served address routed after the delivery's undo")
	}
}

// TestRouterDeliversTheDefault checks the default delivery: a destination
// outside the tailnet that the host device decrypted reaches it while it
// stands and counts unroutable before and after; the same destination from
// a mesh device, or from the node's own services, counts unroutable even
// while it stands; and a tailnet destination from the host device routes as
// it always has.
func TestRouterDeliversTheDefault(t *testing.T) {
	cnt := &counters{}
	r := newRouter(OverlayMTU, testIA, cnt)
	hostDev := newPipe("host", OverlayMTU, cnt)
	mesh := newPipe("mesh", OverlayMTU, cnt)
	host := netip.MustParseAddr("100.64.1.10")
	far := netip.MustParseAddr("100.64.2.10")
	internet := netip.MustParseAddr("192.0.2.53")
	r.rebuild(hostDev,
		[]hostRoute{{addr: host, owned: true}},
		[]route{{prefix: netip.MustParsePrefix("100.64.2.0/24"), dst: mesh}},
	)
	unroutable := func() int64 { return cnt.unroutablePackets.Load() }

	r.routeFromHost(ipPacket(t, host, internet, []byte("before")))
	if got := unroutable(); got != 1 {
		t.Fatalf("with no default the host's internet-bound packet counted %d unroutable, want 1", got)
	}

	var got []string
	undo := r.DeliverDefault(func(pkt []byte) {
		got = append(got, string(pkt[header.IPv4MinimumSize:]))
	})
	r.routeFromHost(ipPacket(t, host, internet, []byte("from the host")))
	r.route(ipPacket(t, far, internet, []byte("from the mesh")))
	r.Route(ipPacket(t, netip.MustParseAddr("100.64.1.1"), internet, []byte("from the node")))
	r.routeFromHost(ipPacket(t, host, far, []byte("to the tailnet")))
	if diff := cmp.Diff([]string{"from the host"}, got); diff != "" {
		t.Errorf("the default's deliveries (-want +got):\n%s", diff)
	}
	if got := unroutable(); got != 3 {
		t.Errorf("unroutable = %d, want 3: the mesh's and the node's internet-bound packets", got)
	}
	if pkt := take(t, mesh); string(pkt[header.IPv4MinimumSize:]) != "to the tailnet" {
		t.Errorf("the host's tailnet packet reached the mesh as %q", pkt[header.IPv4MinimumSize:])
	}

	undo()
	r.routeFromHost(ipPacket(t, host, internet, []byte("after")))
	if len(got) != 1 {
		t.Errorf("the default delivered %q after its undo", got[1:])
	}
	if got := unroutable(); got != 4 {
		t.Errorf("unroutable = %d after the undo, want 4", got)
	}
}

// TestRouterRoutesOwnPacketsToEveryHost checks the rule for the packets the
// node's own services produce: any directory host's address enters the host
// device, whoever owns the host, and a tailnet destination no host holds
// routes by slice; a packet forwarded from a device reaches the owned hosts
// alone, a foreign host's going to the slice that holds it. The rule follows
// the directory: a host the rebuild drops routes by slice again.
func TestRouterRoutesOwnPacketsToEveryHost(t *testing.T) {
	cnt := &counters{}
	r := newRouter(OverlayMTU, testIA, cnt)
	hostDev := newPipe("host", OverlayMTU, cnt)
	mesh := newPipe("mesh", OverlayMTU, cnt)
	own := netip.MustParseAddr("100.64.1.1")
	owned := netip.MustParseAddr("100.64.1.10")
	foreign := netip.MustParseAddr("100.64.2.10")
	farNode := netip.MustParseAddr("100.64.2.1")
	nets := []route{{prefix: netip.MustParsePrefix("100.64.2.0/24"), dst: mesh}}
	r.rebuild(hostDev, []hostRoute{{addr: owned, owned: true}, {addr: foreign}}, nets)

	var trace []string
	for _, send := range []func(){
		func() { r.Route(ipPacket(t, own, owned, nil)) },
		func() { r.Route(ipPacket(t, own, foreign, nil)) },
		func() { r.Route(ipPacket(t, own, farNode, nil)) },
		func() { r.route(ipPacket(t, netip.MustParseAddr("100.64.3.10"), foreign, nil)) },
		func() { r.routeFromHost(ipPacket(t, owned, foreign, nil)) },
		func() { r.route(ipPacket(t, foreign, owned, nil)) },
		func() {
			r.rebuild(hostDev, []hostRoute{{addr: owned, owned: true}}, nets)
			r.Route(ipPacket(t, own, foreign, nil))
		},
	} {
		send()
		trace = append(trace, landed(hostDev, mesh))
	}
	want := []string{
		"host", // the node's own packet for the owned host
		"host", // the node's own packet for the foreign host
		"mesh", // the node's own packet for a far node's address
		"mesh", // a forwarded packet for the foreign host
		"mesh", // the owned host's packet for the foreign host
		"host", // a forwarded packet for the owned host
		"mesh", // the node's own packet for the foreign host, dropped
	}
	if diff := cmp.Diff(want, trace); diff != "" {
		t.Errorf("where the packets landed (-want +got):\n%s", diff)
	}
}

// TestRouterDropsOversized checks the overlay MTU: an inner packet larger
// than the constant is dropped, never sent.
func TestRouterDropsOversized(t *testing.T) {
	cnt := &counters{}
	r := newRouter(OverlayMTU, testIA, cnt)
	dst := newPipe("dst", OverlayMTU, cnt)
	host := netip.MustParseAddr("100.64.1.10")
	r.rebuild(dst, []hostRoute{{addr: host, owned: true}}, nil)

	oversized := ipPacket(t, netip.MustParseAddr("100.64.2.1"), host,
		make([]byte, OverlayMTU))
	r.route(oversized)
	if dropped := cnt.droppedPackets.Load(); dropped == 0 {
		t.Error("an oversized inner packet was not dropped")
	}
	assertNothing(t, dst)

	// A packet too short for the IPv6 header it declares drops as well.
	r.route([]byte{0x60, 0, 0, 0, 0, 0, 0, 0})
	if dropped := cnt.droppedPackets.Load(); dropped < 2 {
		t.Error("a packet too short for its IPv6 header was not dropped")
	}
	assertNothing(t, dst)
}

// TestRouterCarriesTheNetworksPackets checks the overlay's IPv6 side, where
// a destination names a node by its range: a host's packet rides the mesh
// device of the node whose range holds the destination, the node's own range
// excepted — those the default delivery takes, from a host and from the mesh
// alike — while a reply to one of the node's own hosts at its address of the
// network reaches the host device, a served address of the network its
// delivery, and a reply to another node's host rides back to that node by
// range: a client that named the node its exit holds no session here. A
// range no device holds and a destination outside the network count
// unroutable from a mesh device; a host's IPv6 destination outside the
// network takes the default as an IPv4 one outside the tailnet does; and the
// node's own packets never take it. Without the default the node's own range
// counts unroutable.
func TestRouterCarriesTheNetworksPackets(t *testing.T) {
	cnt := &counters{}
	r := newRouter(OverlayMTU, testIA, cnt)
	hostDev := newPipe("host", OverlayMTU, cnt)
	meshA := newPipe("mesh-a", OverlayMTU, cnt)
	meshB := newPipe("mesh-b", OverlayMTU, cnt)
	peerA := addr.MustIAFrom(20, 0xff0000000002)
	peerB := addr.MustIAFrom(20, 0xff0000000003)
	stranger := addr.MustIAFrom(20, 0xff0000000009)
	site := netip.MustParseAddr("192.168.1.5")
	internet := netip.MustParseAddr("198.51.100.7")
	owned := netip.MustParseAddr("100.64.1.10")
	ownedOfNetwork := Address(testIA, owned)
	foreignOfNetwork := Address(peerA, netip.MustParseAddr("100.64.2.10"))
	served := Address(testIA, netip.MustParseAddr("192.0.2.9"))
	r.rebuild(hostDev,
		[]hostRoute{
			{addr: owned, owned: true}, {addr: ownedOfNetwork, owned: true},
			{addr: foreignOfNetwork},
		},
		[]route{{prefix: Range(peerA), dst: meshA}, {prefix: Range(peerB), dst: meshB}})

	var at string
	undoDefault := r.DeliverDefault(func([]byte) { at = "default" })
	undoServed := r.Deliver(served, func([]byte) { at = "served" })
	// where sends a packet and names where it landed: a delivery, a pipe,
	// or nowhere.
	where := func(send func()) string {
		at = ""
		send()
		if at != "" {
			return at
		}
		return landed(hostDev, meshA, meshB)
	}
	for _, step := range []struct {
		name string
		send func()
		want string
	}{
		{"a host naming a far exit",
			func() { r.routeFromHost(ip6Packet(t, ownedOfNetwork, Address(peerA, internet), nil)) },
			"mesh-a"},
		{"a host naming another far exit",
			func() { r.routeFromHost(ip6Packet(t, ownedOfNetwork, Address(peerB, internet), nil)) },
			"mesh-b"},
		{"a reply the exit wrote toward a site's device",
			func() { r.Route(ip6Packet(t, Address(testIA, internet), Address(peerA, site), nil)) },
			"mesh-a"},
		{"the mesh handing the node a packet its range names",
			func() { r.route(ip6Packet(t, Address(peerA, site), Address(testIA, internet), nil)) },
			"default"},
		{"a host naming the node its own exit",
			func() { r.routeFromHost(ip6Packet(t, ownedOfNetwork, Address(testIA, internet), nil)) },
			"default"},
		{"a reply to a host's address of the network",
			func() { r.route(ip6Packet(t, Address(testIA, internet), ownedOfNetwork, nil)) },
			"host"},
		{"the node's own packet for its own host's address of the network",
			func() { r.Route(ip6Packet(t, Address(peerA, site), ownedOfNetwork, nil)) },
			"host"},
		{"the exit's answer to a client of another node, by range",
			func() { r.Route(ip6Packet(t, Address(testIA, internet), foreignOfNetwork, nil)) },
			"mesh-a"},
		{"a served address of the network, over its range's exit",
			func() { r.route(ip6Packet(t, Address(peerA, site), served, nil)) },
			"served"},
		{"a range no device holds",
			func() { r.route(ip6Packet(t, Address(peerA, site), Address(stranger, internet), nil)) },
			""},
		{"a destination outside the network, from the mesh",
			func() { r.route(ip6Packet(t, Address(peerA, site), netip.MustParseAddr("2001:db8::1"), nil)) },
			""},
		{"a destination outside the network, from a host",
			func() { r.routeFromHost(ip6Packet(t, ownedOfNetwork, netip.MustParseAddr("2001:db8::1"), nil)) },
			"default"},
		{"the node's own packet for its own range",
			func() { r.Route(ip6Packet(t, Address(peerA, site), Address(testIA, internet), nil)) },
			""},
	} {
		if got := where(step.send); got != step.want {
			t.Errorf("%s landed at %q, want %q", step.name, got, step.want)
		}
	}
	if got := cnt.unroutablePackets.Load(); got != 3 {
		t.Errorf("unroutable = %d, want the three no route claims", got)
	}

	// Without the default the node's own range counts unroutable: the mesh's
	// packet and the host's.
	undoDefault()
	r.route(ip6Packet(t, Address(peerA, site), Address(testIA, internet), nil))
	r.routeFromHost(ip6Packet(t, ownedOfNetwork, Address(testIA, internet), nil))
	if got := cnt.unroutablePackets.Load(); got != 5 {
		t.Errorf("unroutable = %d without the default, want 5", got)
	}
	undoServed()
	r.route(ip6Packet(t, Address(peerA, site), served, nil))
	if got := cnt.unroutablePackets.Load(); got != 6 {
		t.Errorf("unroutable = %d once the served address's delivery undid, want 6", got)
	}
}

// TestRouterClaimsASitesAddresses checks the claim: a packet for an address
// of the node's own range that a claim covers reaches the claim in place of
// the default delivery, from the mesh, from the host, and from the node's
// own egress alike; an address of the range no claim covers goes to the
// default delivery, counts unroutable without one, and stays short of it
// for the node's own packets; a directory host's address outranks a claim
// covering it; each undo leaves its addresses as they were; and a prefix
// outside the node's range — of another family, or of another node —
// refuses.
func TestRouterClaimsASitesAddresses(t *testing.T) {
	cnt := &counters{}
	r := newRouter(OverlayMTU, testIA, cnt)
	hostDev := newPipe("host", OverlayMTU, cnt)
	mesh := newPipe("mesh", OverlayMTU, cnt)
	peerA := addr.MustIAFrom(20, 0xff0000000002)
	owned := netip.MustParseAddr("100.64.1.10")
	ownedOfNetwork := Address(testIA, owned)
	site := netip.MustParseAddr("192.168.1.5")
	other := netip.MustParseAddr("192.168.2.5")
	internet := netip.MustParseAddr("198.51.100.7")
	r.rebuild(hostDev,
		[]hostRoute{{addr: owned, owned: true}, {addr: ownedOfNetwork, owned: true}},
		[]route{{prefix: Range(peerA), dst: mesh}})

	var got []string
	claim := func(prefix netip.Prefix, name string) func() {
		t.Helper()
		undo, err := r.Claim(prefix, func(pkt []byte) {
			got = append(got, name+":"+string(pkt[header.IPv6MinimumSize:]))
		})
		if err != nil {
			t.Fatal(err)
		}
		return undo
	}
	siteRange := netip.PrefixFrom(Address(testIA, netip.MustParseAddr("192.168.1.0")), 120)
	undoSite := claim(netip.MustParsePrefix(
		Address(testIA, site).String()+"/120"), "site")
	undoOther := claim(netip.PrefixFrom(Address(testIA, netip.MustParseAddr("192.168.2.0")), 120), "other")
	if got := r.claims[0].prefix; got != siteRange {
		t.Errorf("the site's claim stands as %s, want %s", got, siteRange)
	}
	unroutable := func() int64 { return cnt.unroutablePackets.Load() }

	// Without the default delivery, the claims take their addresses from
	// whichever tunnel carried the packet; the rest of the range counts
	// unroutable.
	r.route(ip6Packet(t, Address(peerA, site), Address(testIA, site), []byte("from the mesh")))
	r.routeFromHost(ip6Packet(t, ownedOfNetwork, Address(testIA, other), []byte("from the host")))
	if diff := cmp.Diff([]string{"site:from the mesh", "other:from the host"}, got); diff != "" {
		t.Errorf("the claims' deliveries (-want +got):\n%s", diff)
	}
	r.route(ip6Packet(t, Address(peerA, site), Address(testIA, internet), nil))
	if got := unroutable(); got != 1 {
		t.Errorf("unroutable = %d without the default, want the range's unclaimed address", got)
	}

	// A directory host's address outranks the claim covering it.
	undoHost := claim(netip.PrefixFrom(ownedOfNetwork, 128), "host")
	r.route(ip6Packet(t, Address(peerA, site), ownedOfNetwork, nil))
	if pkt := take(t, hostDev); pkt == nil {
		t.Fatal("a host's address under a claim did not reach the host device")
	}
	// The node's own egress answers a site's device through its claim, and
	// the rest of the range stays short of the default for its packets.
	got = nil
	r.Route(ip6Packet(t, Address(testIA, internet), Address(testIA, site), []byte("the egress's answer")))
	r.Route(ip6Packet(t, Address(testIA, internet), Address(testIA, internet), nil))
	if diff := cmp.Diff([]string{"site:the egress's answer"}, got); diff != "" {
		t.Errorf("the node's own packets (-want +got):\n%s", diff)
	}
	if got := unroutable(); got != 2 {
		t.Errorf("unroutable = %d after the node's own packet for an unclaimed address, want it counted", got)
	}

	// With the default delivery, the unclaimed addresses take it and the
	// claimed ones keep their claims; an undone claim hands its addresses to
	// the default.
	undoDefault := r.DeliverDefault(func([]byte) { got = append(got, "default") })
	got = nil
	r.route(ip6Packet(t, Address(peerA, site), Address(testIA, internet), nil))
	r.route(ip6Packet(t, Address(peerA, site), Address(testIA, site), []byte("kept")))
	undoSite()
	r.route(ip6Packet(t, Address(peerA, site), Address(testIA, site), nil))
	if diff := cmp.Diff([]string{"default", "site:kept", "default"}, got); diff != "" {
		t.Errorf("the deliveries around the undone claim (-want +got):\n%s", diff)
	}

	undoDefault()
	undoOther()
	undoHost()
	got = nil
	for _, send := range []func(){
		func() { r.route(ip6Packet(t, Address(peerA, site), Address(testIA, site), nil)) },
		func() { r.route(ip6Packet(t, Address(peerA, site), Address(testIA, other), nil)) },
	} {
		send()
	}
	if diff := cmp.Diff([]string(nil), got); diff != "" {
		t.Errorf("the claims delivered after their undos (-want +got):\n%s", diff)
	}
	if got, want := unroutable(), int64(4); got != want {
		t.Errorf("unroutable = %d once every claim and the default undid, want %d", got, want)
	}
	if len(r.claims) != 0 {
		t.Errorf("%d claims stand after their undos", len(r.claims))
	}

	for _, tc := range []struct {
		name   string
		prefix netip.Prefix
	}{
		{"the zero prefix", netip.Prefix{}},
		{"an IPv4 prefix", netip.MustParsePrefix("100.64.1.0/24")},
		{"a v4-mapped prefix", netip.MustParsePrefix("::ffff:100.64.1.0/120")},
		{"another node's range", Range(peerA)},
		{"the whole network", Network},
	} {
		if undo, err := r.Claim(tc.prefix, func([]byte) {}); err == nil {
			undo()
			t.Errorf("%s: the claim stood, want it refused", tc.name)
		}
	}
	if got := len(r.claims); got != 0 {
		t.Errorf("%d claims stand after the refusals", got)
	}
}

// TestRouterCarriesAGatewaysPackets checks Carry: a gateway's packet takes
// the way a device's decrypted packet does — to the mesh tunnel of the node
// whose range its destination names, to the claim for an address of the
// node's own range a gateway claims, and to the default delivery for the
// node's own range — where the node's own packets by Route still refuse it.
// A range no device holds, and the node's own range with no default
// delivery, are not taken and count unroutable; an oversized packet is not
// taken and counts dropped.
func TestRouterCarriesAGatewaysPackets(t *testing.T) {
	cnt := &counters{}
	r := newRouter(OverlayMTU, testIA, cnt)
	hostDev := newPipe("host", OverlayMTU, cnt)
	meshA := newPipe("mesh-a", OverlayMTU, cnt)
	meshB := newPipe("mesh-b", OverlayMTU, cnt)
	peerA := addr.MustIAFrom(20, 0xff0000000002)
	peerB := addr.MustIAFrom(20, 0xff0000000003)
	stranger := addr.MustIAFrom(20, 0xff0000000009)
	device := Address(testIA, netip.MustParseAddr("192.168.1.10"))
	site := netip.MustParseAddr("192.168.1.5")
	internet := netip.MustParseAddr("198.51.100.7")
	r.rebuild(hostDev,
		[]hostRoute{{addr: netip.MustParseAddr("100.64.1.10"), owned: true}, {addr: device, owned: true}},
		[]route{{prefix: Range(peerA), dst: meshA}, {prefix: Range(peerB), dst: meshB}})

	var at string
	undoDefault := r.DeliverDefault(func([]byte) { at = "default" })
	undoSite, err := r.Claim(netip.PrefixFrom(Address(testIA, netip.MustParseAddr("192.168.1.0")), 120),
		func([]byte) { at = "site" })
	if err != nil {
		t.Fatal(err)
	}
	defer undoSite()
	// where sends a packet and names where it landed: a delivery, a pipe,
	// or nowhere.
	where := func(send func() bool) (string, bool) {
		at = ""
		took := send()
		if at != "" {
			return at, took
		}
		return landed(hostDev, meshA, meshB), took
	}
	for _, step := range []struct {
		name string
		send func() bool
		want string
		took bool
	}{
		{"a gateway's packet for a far exit",
			func() bool { return r.Carry(ip6Packet(t, device, Address(peerA, internet), nil)) },
			"mesh-a", true},
		{"a gateway's packet for another far exit",
			func() bool { return r.Carry(ip6Packet(t, device, Address(peerB, internet), nil)) },
			"mesh-b", true},
		{"a gateway's packet for the node's own range",
			func() bool { return r.Carry(ip6Packet(t, device, Address(testIA, internet), nil)) },
			"default", true},
		{"a gateway's packet for a claimed address of the node's own range",
			func() bool { return r.Carry(ip6Packet(t, device, Address(testIA, site), nil)) },
			"site", true},
		{"the node's own packet for the node's own range, still short of the default",
			func() bool {
				r.Route(ip6Packet(t, device, Address(testIA, internet), nil))
				return false
			},
			"", false},
		{"a range no device holds",
			func() bool { return r.Carry(ip6Packet(t, device, Address(stranger, internet), nil)) },
			"", false},
		{"an oversized packet",
			func() bool { return r.Carry(ip6Packet(t, device, Address(peerA, internet), make([]byte, OverlayMTU))) },
			"", false},
	} {
		got, took := where(step.send)
		if got != step.want || took != step.took {
			t.Errorf("%s landed at %q, taken %v; want %q, taken %v", step.name, got, took, step.want, step.took)
		}
	}
	if got := cnt.unroutablePackets.Load(); got != 2 {
		t.Errorf("unroutable = %d, want the range no device holds and the node's own packet", got)
	}

	// Without the default delivery the node's own range takes nothing.
	undoDefault()
	if took := r.Carry(ip6Packet(t, device, Address(testIA, internet), nil)); took {
		t.Error("the node's own range took a packet with no default delivery")
	}
	if got := cnt.unroutablePackets.Load(); got != 3 {
		t.Errorf("unroutable = %d without the default, want the gateway's packet for the node's own range counted", got)
	}
}
