package testnetwork

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/fancl20/cion/internal/services"
	"github.com/fancl20/cion/internal/testnetwork/fabric"
	"github.com/fancl20/cion/pkg/core/webpki/webpkitest"
	"github.com/fancl20/cion/pkg/libs/scion"
	"github.com/fancl20/cion/pkg/modules/topology/impl/measured"
)

// The flow lab's line: the sender's uplink rate and queue, the pair's
// one-way delay, and the port the receiver reads.
const (
	flowLabRate   = 2_000_000
	flowLabQueue  = 100 * time.Millisecond
	flowLabOneWay = 10 * time.Millisecond
	flowLabPort   = 15000
	flowLabSize   = 1000
	// flowLabSpan is how long each of the lab's loads runs, and how long a
	// benchmark reads a braked link's line.
	flowLabSpan = 30 * time.Second
	// flowLabSettle bounds how long a link takes to brake once a flow past
	// its line starts, and how long the braked link's rate takes to settle:
	// how long the joiner's echoes may go unanswered once it brakes, and how
	// long a benchmark lets the rate settle before it reads the line.
	flowLabSettle = 30 * time.Second
)

// thinUplink is the flow lab: two nodes 10ms apart, the joiner on a 2
// Mbit/s uplink queuing 100ms, its one link the core's, and a flow of a
// third of the line from the joiner to the core that has begun to arrive.
type thinUplink struct {
	core, joiner *Node
	up           *fabric.Uplink
	fits         *Flow
}

// startThinUplink boots the flow lab and starts its flow that fits.
func startThinUplink(t *testing.T, fab *fabric.Fabric, wpki *webpkitest.CA) thinUplink {
	t.Helper()
	core, joiner := HostSlot(t), HostSlot(t)
	fab.Delay(core, joiner, flowLabOneWay)
	a := BootInBubble(t, fab, core, func(cfg *services.NodeConfig) {
		cfg.Core = true
		cfg.CertFile = wpki.CertFile
		cfg.KeyFile = wpki.KeyFile
	})
	b := BootInBubble(t, fab, joiner, func(cfg *services.NodeConfig) {
		cfg.Neighbors = []string{netip.AddrPortFrom(a.Host(), measured.RendezvousPort).String()}
		cfg.RootCAs = wpki.Pool
	})
	lab := thinUplink{
		core:   a,
		joiner: b,
		up:     fab.Uplink(flowLabRate, flowLabQueue, joiner),
		fits:   StartFlow(t, b, a, flowLabPort, flowLabRate/3, flowLabSize),
	}
	if !pollUntil(5*time.Minute, func() bool { return lab.fits.Window().Received() > 0 }) {
		t.Fatal("the flow that fits delivered nothing within five minutes")
	}
	return lab
}

// braked reports whether one of the node's usable links holds a rate.
func braked(n *Node) bool {
	for ifID := range n.App().Bus().Links().Latest().Usable() {
		if n.App().Congestion().Rate(ifID) > 0 {
			return true
		}
	}
	return false
}

// TestFlowCrossesAThinUplink checks the flows, the uplinks, and the brake
// together on the flow lab. The flow that fits arrives nearly whole, its
// random arrivals' rare bursts past the queue aside, each datagram within
// its one-way delay and a wait short of the queue's bound. Beside a flow
// twice the line, the joiner's link brakes, and the joiner's control traffic
// reaches the core within the time the brake's rate takes to settle.
func TestFlowCrossesAThinUplink(t *testing.T) {
	InBubble(t, func(t *testing.T, fab *fabric.Fabric, wpki *webpkitest.CA) {
		lab := startThinUplink(t, fab, wpki)

		// A flow that fits: once its first datagram arrives, every one does,
		// each within the line's one-way delay and serialization, beside a
		// wait behind the node's own control traffic.
		_ = lab.up.Window()
		time.Sleep(flowLabSpan)
		w := lab.fits.Window()
		if !slices.IsSorted(w.Delays) {
			t.Error("the flow's window holds its delays out of order")
		}
		if w.DeliveredShare() < 0.97 {
			t.Errorf("the flow that fits delivered %d of %d datagrams", w.Received(), w.Offered)
		}
		if p95, most := w.Quantile(0.95), flowLabOneWay+flowLabQueue; p95 > most {
			t.Errorf("the flow that fits arrived within %v at its 95th percentile, want within %v", p95, most)
		}
		if w := lab.up.Window(); w.DropShare() > 0.02 {
			t.Errorf("the uplink dropped %d of %d packets under a flow that fits", w.Dropped, w.Sent+w.Dropped)
		}

		// A flow twice the line brakes the joiner's link, and the joiner's
		// echoes to the core come back within the time the brake's rate
		// takes to settle, while the line beyond the node drops part of what
		// the rate lets through.
		StartFlow(t, lab.joiner, lab.core, flowLabPort+1, 2*flowLabRate, flowLabSize)
		if !pollUntil(flowLabSettle, func() bool { return braked(lab.joiner) }) {
			t.Errorf("the joiner's link never braked within %v of a flow twice its line", flowLabSettle)
		}
		if !pollUntil(flowLabSettle, func() bool {
			return pingFrom(t.Context(), lab.joiner, lab.core.App().IA(), lab.core.Host())
		}) {
			t.Errorf("the joiner's echoes to the core went unanswered within %v of the brake", flowLabSettle)
		}
	})
}

// TestLoadedLinkDeclaresItsUnloadedDelay checks that a braked link keeps
// declaring its unloaded delay on the flow lab. Beside the flow that fits, the
// joiner declares its link's unloaded delay — the line's own, within a quarter
// of the band — where the reading alone stands higher on the queue the fitting
// flow's packets raise, the trough holding it down. Once the joiner's link has
// declared it for two reading spans, a flow twice the line brakes it and the
// joiner's bus reads it throttled, and through a reading span and a half the
// delay the joiner declares for the link stays within the band of what it
// declared before, or one packet of the line beyond it where that is longer:
// an echo that reaches the line as a packet leaves waits that packet out, and
// a second queued behind it is a queue the brake was to drain.
func TestLoadedLinkDeclaresItsUnloadedDelay(t *testing.T) {
	InBubble(t, func(t *testing.T, fab *fabric.Fabric, wpki *webpkitest.CA) {
		lab := startThinUplink(t, fab, wpki)
		var ifID uint16
		for id, ia := range lab.joiner.App().Bus().Links().Latest().Usable() {
			if ia.Equal(lab.core.App().IA()) {
				ifID = id
			}
		}
		if ifID == 0 {
			t.Fatal("the joiner holds no usable link to the core")
		}
		declared := func() time.Duration { return lab.joiner.App().Bus().Latencies().Latest().Of(ifID) }
		time.Sleep(2 * scion.ReadingSpan)
		unloaded := declared()
		if unloaded == 0 {
			t.Fatal("the joiner declares no delay for its link to the core")
		}
		if unloaded < flowLabOneWay ||
			unloaded > flowLabOneWay+scion.Band(flowLabOneWay, unloaded)/4 {
			t.Errorf("beside the flow that fits the joiner declared %v for its link, "+
				"want the line's %v and no more than a quarter of the band over it",
				unloaded, flowLabOneWay)
		}
		StartFlow(t, lab.joiner, lab.core, flowLabPort+1, 2*flowLabRate, flowLabSize)
		if !pollUntil(flowLabSettle, func() bool { return braked(lab.joiner) }) {
			t.Fatalf("the joiner's link never braked within %v of a flow twice its line", flowLabSettle)
		}
		throttled := func() bool { return lab.joiner.App().Bus().Throttles().Latest().Throttled(ifID, time.Now()) }
		if !pollUntil(flowLabSettle, throttled) {
			t.Fatalf("the joiner's braked link never read throttled within %v", flowLabSettle)
		}
		worst := unloaded
		for end := time.Now().Add(3 * scion.ReadingSpan / 2); time.Now().Before(end); {
			time.Sleep(measured.SelectionInterval)
			worst = max(worst, declared())
		}
		onePacket := lab.up.Window().MaxHeld / 2
		if most := unloaded + max(scion.Band(unloaded, worst), onePacket); worst > most {
			t.Errorf("the joiner declared up to %v for its braked link, against %v unloaded "+
				"and at most %v", worst, unloaded, most)
		}
	})
}

// TestFullLineBuysNoLink checks that load buys a node no link across its own
// full line. A joiner on the flow lab's line holds links to the core and to
// B, near it, and reaches C directly slower than over any route, so C stays
// a candidate. A flow twice the line from the joiner to C fills the line,
// which every probe the joiner sends waits in. Through two reading spans of
// the load, and two after it, no priced case turns a link between the joiner
// and C active: a promotion may propose one, but each echo of its pairs
// waits in the line beside an echo over the route, so the pairs confirm
// none. Should the load take down one of the joiner's links, the floor turns
// C's link active for reachability alone, which the lab leaves to the floor.
func TestFullLineBuysNoLink(t *testing.T) {
	skipUnderRace(t)
	InBubble(t, func(t *testing.T, fab *fabric.Fabric, wpki *webpkitest.CA) {
		coreHost, joinerHost, bHost, cHost := HostSlot(t), HostSlot(t), HostSlot(t), HostSlot(t)
		// One way, B lies 5ms from the joiner, its nearest node, and C 50ms,
		// slower than any route to it: 20ms through the core, 30ms through
		// the core and B. Until the joiner has read its routes to C, it
		// reaches C by none of its own sockets, so C is no candidate it could
		// take for a tier no route reaches.
		fab.Delay(coreHost, joinerHost, flowLabOneWay)
		fab.Delay(coreHost, bHost, 10*time.Millisecond)
		fab.Delay(coreHost, cHost, 10*time.Millisecond)
		fab.Delay(joinerHost, bHost, 5*time.Millisecond)
		fab.Delay(bHost, cHost, 10*time.Millisecond)
		fab.Delay(joinerHost, cHost, 50*time.Millisecond)
		restore := fab.Cut(joinerHost, cHost)
		core := BootInBubble(t, fab, coreHost, func(cfg *services.NodeConfig) {
			cfg.Core = true
			cfg.CertFile = wpki.CertFile
			cfg.KeyFile = wpki.KeyFile
		})
		join := func(host netip.Addr) *Node {
			return BootInBubble(t, fab, host, func(cfg *services.NodeConfig) {
				cfg.Neighbors = []string{netip.AddrPortFrom(core.Host(), measured.RendezvousPort).String()}
				cfg.RootCAs = wpki.Pool
			})
		}
		joiner, _, c := join(joinerHost), join(bHost), join(cHost)
		fab.Uplink(flowLabRate, flowLabQueue, joinerHost)
		time.Sleep(2 * scion.ReadingSpan)
		restore()
		time.Sleep(scion.ReadingSpan)
		if activeTo(joiner, c.App().IA()) {
			t.Fatal("the joiner turned a link to C active before any load")
		}
		markJ, markC := joiner.App().Bus().Changes().Next(), c.App().Bus().Changes().Next()
		flow := StartFlow(t, joiner, c, flowLabPort, 2*flowLabRate, flowLabSize)
		if !pollUntil(flowLabSettle, func() bool { return braked(joiner) }) {
			t.Fatalf("the joiner's link never braked within %v of a flow twice its line", flowLabSettle)
		}
		time.Sleep(2 * scion.ReadingSpan)
		flow.Stop()
		time.Sleep(2 * scion.ReadingSpan)
		for _, r := range pairRecords(joiner, c, markJ, markC) {
			reached := r.Why == "the redundancy floor" || r.Why == "its stranded tier"
			if r.Change == measured.LinkPromoted && !reached {
				t.Errorf("across the joiner's full line, the link between it and C promoted: %s", r.Why)
			}
		}
	})
}

// TestBenchBrakeThinUplink benchmarks the flow lab under a flow twice the
// line beside the flow that fits, once the joiner's rate settles: what the
// uplink dropped and carried and how long it waited, and what the flows
// delivered.
func TestBenchBrakeThinUplink(t *testing.T) {
	requireBench(t)
	InBubble(t, func(t *testing.T, fab *fabric.Fabric, wpki *webpkitest.CA) {
		lab := startThinUplink(t, fab, wpki)
		over := StartFlow(t, lab.joiner, lab.core, flowLabPort+1, 2*flowLabRate, flowLabSize)
		time.Sleep(flowLabSettle)
		_, _, _ = over.Window(), lab.fits.Window(), lab.up.Window()
		time.Sleep(flowLabSpan)
		reportValues(t, "BrakeThinUplink", slices.Concat(
			lineValues("uplink", lab.up.Window(), flowLabRate, flowLabSpan),
			flowValues("flows", over.Window().Add(lab.fits.Window())),
		)...)
	})
}
