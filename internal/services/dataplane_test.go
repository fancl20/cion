package services

import (
	"context"
	"net"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/scionproto/scion/pkg/addr"

	"github.com/fancl20/cion/pkg/modules/links"
)

// TestGenerationSwapKeepsObservations checks which observations outlive the
// generation swap: an established link's, while it keeps its addresses,
// reads the same in the swap's gap, while no generation serves, and once
// the next generation serves the link; a candidate's, and an established
// link's whose remote or local address changed, start afresh.
func TestGenerationSwapKeepsObservations(t *testing.T) {
	n := setupFounderNode(t, func(*NodeConfig) {})
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 124)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = peer.Close() })
	seen := peer.LocalAddr().(*net.UDPAddr).AddrPort()

	entry := func(neighbor uint64, local, remote string, state links.State) *links.Link {
		l := &links.Link{
			NeighborIA: addr.MustIAFrom(n.ident.ia.ISD(), addr.AS(neighbor)),
			Local:      netip.MustParseAddrPort(local),
			Remote:     netip.MustParseAddrPort(remote),
			State:      state,
		}
		if err := n.linkStore.Insert(t.Context(), l); err != nil {
			t.Fatal(err)
		}
		return l
	}
	kept := entry(0xfd0000000097, "127.0.0.124:30046", "127.0.0.124:30047", links.StateEstablished)
	reaimed := entry(0xfd0000000098, "127.0.0.124:30048", "127.0.0.124:30049", links.StateEstablished)
	candidate := entry(0xfd0000000099, "127.0.0.124:30050", "127.0.0.124:30051", links.StateCandidate)
	all := []*links.Link{kept, reaimed, candidate}

	gen, err := n.startGeneration(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	n.setGeneration(gen)
	for _, l := range all {
		if _, err := peer.WriteToUDP([]byte("from the peer"), net.UDPAddrFromAddrPort(l.Local)); err != nil {
			t.Fatal(err)
		}
	}
	// Each arrival records its observation before it nudges the link state.
	deadline := time.After(10 * time.Second)
	for _, l := range all {
		for n.observedSource(l.IfID) != seen {
			select {
			case <-n.linkNudges:
			case <-deadline:
				t.Fatalf("interface %d observed %v, want the peer's %v", l.IfID, n.observedSource(l.IfID), seen)
			}
		}
	}

	// swap retires the serving generation, checks the observations read in
	// the gap, and serves the next generation built from the store.
	swap := func(want map[*links.Link]netip.AddrPort) {
		t.Helper()
		gen.stop()
		n.setGeneration(nil)
		for l, w := range want {
			if got := n.observedSource(l.IfID); got != w {
				t.Errorf("interface %d in the swap's gap observed %v, want %v", l.IfID, got, w)
			}
		}
		next, err := n.startGeneration(t.Context(), gen)
		if err != nil {
			t.Fatal(err)
		}
		n.setGeneration(next)
		gen = next
	}
	moved := *reaimed
	moved.Remote = netip.MustParseAddrPort("127.0.0.124:30052")
	if err := n.linkStore.CompareAndSwap(t.Context(), reaimed, &moved); err != nil {
		t.Fatal(err)
	}
	swap(map[*links.Link]netip.AddrPort{kept: seen, reaimed: seen, candidate: seen})
	for l, want := range map[*links.Link]netip.AddrPort{kept: seen, reaimed: {}, candidate: {}} {
		if got := n.observedSource(l.IfID); got != want {
			t.Errorf("interface %d in the next generation observed %v, want %v", l.IfID, got, want)
		}
	}

	relocated := *kept
	relocated.Local = netip.MustParseAddrPort("127.0.0.124:30053")
	if err := n.linkStore.CompareAndSwap(t.Context(), kept, &relocated); err != nil {
		t.Fatal(err)
	}
	swap(map[*links.Link]netip.AddrPort{kept: seen})
	defer gen.stop()
	if got := n.observedSource(kept.IfID); got.IsValid() {
		t.Errorf("interface %d on a new local address observed %v, want none", kept.IfID, got)
	}
}

// servedInputs scrapes the metrics mount for the input packets it serves of
// the node's interfaces, summed over the size classes, by interface label.
func servedInputs(t *testing.T, n *node) map[string]int64 {
	t.Helper()
	mount, err := metricsMount()
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	mount.Handler.ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	local := `local_as="` + n.ident.ia.String() + `"`
	inputs := make(map[string]int64)
	for line := range strings.Lines(rec.Body.String()) {
		series, ok := strings.CutPrefix(line, "dataplane_input_packets_total{")
		if !ok || !strings.Contains(series, local) {
			continue
		}
		labels, value, _ := strings.Cut(strings.TrimSpace(series), "} ")
		_, ifc, _ := strings.Cut(labels, `interface="`)
		ifc, _, _ = strings.Cut(ifc, `"`)
		count, err := strconv.ParseFloat(value, 64)
		if err != nil {
			t.Fatalf("scraped %q: %v", line, err)
		}
		inputs[ifc] += int64(count)
	}
	return inputs
}

// insertLink inserts one established entry of the node's ISD on the given
// addresses and returns it.
func insertLink(t *testing.T, n *node, neighbor uint64, local, remote string) *links.Link {
	t.Helper()
	l := &links.Link{
		NeighborIA: addr.MustIAFrom(n.ident.ia.ISD(), addr.AS(neighbor)),
		Local:      netip.MustParseAddrPort(local),
		Remote:     netip.MustParseAddrPort(remote),
		State:      links.StateEstablished,
	}
	if err := n.linkStore.Insert(t.Context(), l); err != nil {
		t.Fatal(err)
	}
	return l
}

// sendInputs writes count datagrams of the peer's to the link's local
// address, each an arrival the serving generation counts.
func sendInputs(t *testing.T, peer *net.UDPConn, l *links.Link, datagrams int) {
	t.Helper()
	for range datagrams {
		if _, err := peer.WriteToUDP([]byte("from the peer"), net.UDPAddrFromAddrPort(l.Local)); err != nil {
			t.Fatal(err)
		}
	}
}

// awaitInputs scrapes the metrics mount until each named interface serves its
// input count, a negative count standing for no series at all.
func awaitInputs(t *testing.T, n *node, want map[string]int64) {
	t.Helper()
	served := func() bool {
		inputs := servedInputs(t, n)
		for ifc, w := range want {
			got, ok := inputs[ifc]
			if w < 0 && ok || w >= 0 && (!ok || got != w) {
				return false
			}
		}
		return true
	}
	deadline := time.After(10 * time.Second)
	for !served() {
		select {
		case <-n.linkNudges:
		case <-time.After(10 * time.Millisecond):
		case <-deadline:
			t.Fatalf("served inputs %v, want %v", servedInputs(t, n), want)
		}
	}
}

// TestGenerationSwapCarriesCounters checks the counters across the swap,
// through the metrics mount: a link that keeps serving counts on from what
// the previous generation counted, and a retired link's series leave the
// scrape, as every series of the node does once the node stops.
func TestGenerationSwapCarriesCounters(t *testing.T) {
	if err := installMeterProvider(); err != nil {
		t.Fatal(err)
	}
	n := setupFounderNode(t, func(*NodeConfig) {})
	kept := insertLink(t, n, 0xfd00000000b1, "127.0.0.124:30070", "127.0.0.124:30071")
	retired := insertLink(t, n, 0xfd00000000b2, "127.0.0.124:30072", "127.0.0.124:30073")
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 124)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = peer.Close() })
	keptID, retiredID := strconv.Itoa(int(kept.IfID)), strconv.Itoa(int(retired.IfID))

	gen, err := n.startGeneration(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	sendInputs(t, peer, kept, 2)
	sendInputs(t, peer, retired, 3)
	awaitInputs(t, n, map[string]int64{keptID: 2, retiredID: 3})

	gone := *retired
	gone.State = links.StateRetired
	gone.Retired = time.Now()
	if err := n.linkStore.CompareAndSwap(t.Context(), retired, &gone); err != nil {
		t.Fatal(err)
	}
	gen.stop()
	next, err := n.startGeneration(t.Context(), gen)
	if err != nil {
		t.Fatal(err)
	}
	defer next.stop()
	sendInputs(t, peer, kept, 1)
	awaitInputs(t, n, map[string]int64{keptID: 3, retiredID: -1})

	if err := n.group.Stop(); err != nil {
		t.Fatal(err)
	}
	if inputs := servedInputs(t, n); len(inputs) != 0 {
		t.Errorf("the stopped node serves inputs %v, want none", inputs)
	}
}

// TestGenerationEndsAnUnboundLinksSeries checks the counters across a swap
// that leaves a link unbound, through the metrics mount: the link counted in
// the generation before, and the generation built while another socket holds
// its address serves without it — the scrape without its series — while the
// link that bound counts on; once a later generation binds the link again, it
// counts from zero.
func TestGenerationEndsAnUnboundLinksSeries(t *testing.T) {
	if err := installMeterProvider(); err != nil {
		t.Fatal(err)
	}
	n := setupFounderNode(t, func(*NodeConfig) {})
	kept := insertLink(t, n, 0xfd00000000c1, "127.0.0.124:30080", "127.0.0.124:30081")
	unbound := insertLink(t, n, 0xfd00000000c2, "127.0.0.124:30082", "127.0.0.124:30083")
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 124)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = peer.Close() })
	keptID, unboundID := strconv.Itoa(int(kept.IfID)), strconv.Itoa(int(unbound.IfID))

	gen, err := n.startGeneration(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	sendInputs(t, peer, kept, 2)
	sendInputs(t, peer, unbound, 3)
	awaitInputs(t, n, map[string]int64{keptID: 2, unboundID: 3})

	gen.stop()
	holder, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(unbound.Local))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = holder.Close() })
	next, err := n.startGeneration(t.Context(), gen)
	if err != nil {
		t.Fatal(err)
	}
	defer next.stop()
	if diff := cmp.Diff([]uint16{unbound.IfID}, next.unbound); diff != "" {
		t.Errorf("unbound interfaces (-want +got):\n%s", diff)
	}
	if got, served := servedInputs(t, n)[unboundID]; served {
		t.Errorf("interface %s left unbound still serves %d inputs", unboundID, got)
	}
	sendInputs(t, peer, kept, 1)
	awaitInputs(t, n, map[string]int64{keptID: 3, unboundID: -1})

	if err := holder.Close(); err != nil {
		t.Fatal(err)
	}
	next.stop()
	last, err := n.startGeneration(t.Context(), next)
	if err != nil {
		t.Fatal(err)
	}
	defer last.stop()
	if len(last.unbound) != 0 {
		t.Errorf("unbound interfaces once the socket let go = %v, want none", last.unbound)
	}
	// The link serves again with no count: its series wait for a first arrival.
	if got, served := servedInputs(t, n)[unboundID]; served {
		t.Errorf("interface %s bound again serves %d inputs, want no series yet", unboundID, got)
	}
	sendInputs(t, peer, unbound, 1)
	awaitInputs(t, n, map[string]int64{keptID: 3, unboundID: 1})
}

// holdLinkAddrs inserts two established entries, holds the second one's link
// address with a socket of the test's own, and returns the entries and the
// release of the held socket.
func holdLinkAddrs(t *testing.T, n *node) (free, held *links.Link, release func()) {
	t.Helper()
	free = insertLink(t, n, 0xfd00000000a1, "127.0.0.124:30060", "127.0.0.124:30061")
	held = insertLink(t, n, 0xfd00000000a2, "127.0.0.124:30062", "127.0.0.124:30063")
	holder, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(held.Local))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = holder.Close() })
	return free, held, func() { _ = holder.Close() }
}

// TestGenerationLeavesAHeldLinkUnbound checks a generation built while
// another socket holds a link's address: it serves the other links and
// leaves that one unbound, and the next generation, built once the socket
// let go, binds it.
func TestGenerationLeavesAHeldLinkUnbound(t *testing.T) {
	n := setupFounderNode(t, func(*NodeConfig) {})
	free, held, release := holdLinkAddrs(t, n)
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 124)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = peer.Close() })

	gen, err := n.startGeneration(t.Context(), nil)
	if err != nil {
		t.Fatalf("building a generation while a link's address is held: %v", err)
	}
	n.setGeneration(gen)
	if diff := cmp.Diff([]uint16{held.IfID}, gen.unbound); diff != "" {
		t.Errorf("unbound interfaces (-want +got):\n%s", diff)
	}
	// The free link serves: its arrival records the peer's source.
	if _, err := peer.WriteToUDP([]byte("from the peer"), net.UDPAddrFromAddrPort(free.Local)); err != nil {
		t.Fatal(err)
	}
	seen := peer.LocalAddr().(*net.UDPAddr).AddrPort()
	deadline := time.After(10 * time.Second)
	for n.observedSource(free.IfID) != seen {
		select {
		case <-n.linkNudges:
		case <-deadline:
			t.Fatalf("interface %d observed %v, want the peer's %v", free.IfID, n.observedSource(free.IfID), seen)
		}
	}

	release()
	gen.stop()
	next, err := n.startGeneration(t.Context(), gen)
	if err != nil {
		t.Fatal(err)
	}
	defer next.stop()
	if len(next.unbound) != 0 {
		t.Errorf("unbound interfaces once the socket let go = %v, want none", next.unbound)
	}
}

// TestDataPlaneLoopBindsAHeldLinkOnceReleased checks the loop's retry: the
// loop serving a generation that left a link unbound rebuilds it on the
// retry schedule, with no link-store change, and the link binds once the
// socket that held its address let go.
func TestDataPlaneLoopBindsAHeldLinkOnceReleased(t *testing.T) {
	n := setupFounderNode(t, func(*NodeConfig) {})
	_, held, release := holdLinkAddrs(t, n)
	gen, err := n.startGeneration(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	n.setGeneration(gen)
	if len(gen.unbound) != 1 {
		t.Fatalf("unbound interfaces = %v, want interface %d", gen.unbound, held.IfID)
	}

	ctx, cancel := context.WithCancel(t.Context())
	loop := make(chan error, 1)
	go func() { loop <- n.serveGenerations(ctx, gen) }()
	release()
	unbound := func() []uint16 {
		n.backendsMtx.Lock()
		defer n.backendsMtx.Unlock()
		if n.gen == nil {
			return []uint16{held.IfID}
		}
		return n.gen.unbound
	}
	deadline := time.After(10 * time.Second)
	for len(unbound()) != 0 {
		select {
		case <-n.linkNudges:
		case <-deadline:
			t.Fatalf("unbound interfaces after the release = %v, want none", unbound())
		}
	}
	cancel()
	if err := <-loop; err != nil {
		t.Errorf("the data plane loop returned %v, want nil", err)
	}
}
