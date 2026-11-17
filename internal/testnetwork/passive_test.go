package testnetwork

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/scionproto/scion/pkg/addr"

	"github.com/fancl20/cion/internal/services"
	"github.com/fancl20/cion/internal/testnetwork/fabric"
	"github.com/fancl20/cion/pkg/core/webpki/webpkitest"
	"github.com/fancl20/cion/pkg/libs/evidence"
	"github.com/fancl20/cion/pkg/libs/scion"
	"github.com/fancl20/cion/pkg/modules/links"
	"github.com/fancl20/cion/pkg/modules/topology/impl/measured"
)

// The passive-link labs' bounds, in virtual time.
const (
	// promotionBudget bounds how long a candidate whose link beats its
	// routes takes to turn its link active on its pairs once its line
	// opens: the promotion's hold on the binding requests and the window
	// that proposes the link, whose pairs confirm it, or else the link's
	// later pairs and their verdict's hold, beside the windows' jitter and
	// the establishment.
	promotionBudget = 10 * measured.SelectionInterval
	// drainBudget bounds how long a link whose delay rose past its routes
	// takes to drain: the direct side's bounds rising past the routes', and
	// the useless hold's windows.
	drainBudget = 20 * measured.SelectionInterval
	// closeBudget bounds how long a drained link takes to close at both
	// ends: the drainer's passive span, counted from its first window that
	// finds the link passive, then the far end's down verdict, held for
	// measured.DemoteWindows windows, beside the windows' jitter.
	closeBudget = scion.StaleAfter + (5+measured.DemoteWindows)*measured.SelectionInterval
)

// skipUnderRace skips a passive-link lab under the race detector: its
// flows' packets, minutes of them in the bubble's time, crawl under the
// detector past the suite's budget, and the unit tests run its paths under
// the detector.
func skipUnderRace(t *testing.T) {
	t.Helper()
	if raceEnabled {
		t.Skip("the passive-link labs run without the race detector")
	}
}

// activeTo reports whether the node holds an up active link to the peer.
func activeTo(n *Node, ia addr.IA) bool {
	state := n.App().Bus().Links().Latest()
	for ifID, peer := range state.Usable() {
		if peer.Equal(ia) && state.Active(ifID) {
			return true
		}
	}
	return false
}

// recordsOf returns the records the node's journal appended of the subject
// since the mark.
func recordsOf(n *Node, mark uint64, subject addr.IA) []evidence.Record {
	changes, _ := n.App().Bus().Changes().Since(mark)
	var out []evidence.Record
	for _, c := range changes {
		if r, ok := c.(evidence.Record); ok && r.Subject == subject.String() {
			out = append(out, r)
		}
	}
	return out
}

// pairRecords returns the records two nodes' journals appended of each
// other since their marks, ordered by when each was made.
func pairRecords(a, b *Node, markA, markB uint64) []evidence.Record {
	out := append(recordsOf(a, markA, b.App().IA()), recordsOf(b, markB, a.App().IA())...)
	slices.SortStableFunc(out, func(x, y evidence.Record) int { return x.At.Compare(y.At) })
	return out
}

// TestPairsPromoteWhatTheyProve checks a priced promotion on its pairs. A
// joiner holds links to the core and to B, and reaches C directly at a tenth
// of what any route takes. Once its line to C opens, one of the two proposes
// a link to the other, and the link is promoted once its pairs, each an echo
// over the link back to back with one over the route, prove it: the link
// was proposed before it was promoted, for its beaten price, and stands
// active at both ends.
func TestPairsPromoteWhatTheyProve(t *testing.T) {
	skipUnderRace(t)
	InBubble(t, func(t *testing.T, fab *fabric.Fabric, wpki *webpkitest.CA) {
		coreHost, joinerHost, bHost, cHost := HostSlot(t), HostSlot(t), HostSlot(t), HostSlot(t)
		// One way, C lies 2ms from the joiner, and 10ms from the core and
		// from B, which lies 5ms from the joiner: 15ms or more over any
		// route. Until the joiner has read its routes to C, neither reaches
		// the other by its own sockets, so neither is a candidate the other
		// could take for a tier no route reaches.
		fab.Delay(coreHost, joinerHost, 10*time.Millisecond)
		fab.Delay(coreHost, bHost, 10*time.Millisecond)
		fab.Delay(coreHost, cHost, 10*time.Millisecond)
		fab.Delay(joinerHost, bHost, 5*time.Millisecond)
		fab.Delay(bHost, cHost, 10*time.Millisecond)
		fab.Delay(joinerHost, cHost, 2*time.Millisecond)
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
		time.Sleep(2 * scion.ReadingSpan)
		if activeTo(joiner, c.App().IA()) {
			t.Fatal("the joiner turned a link to C active across the cut")
		}
		markJ, markC := joiner.App().Bus().Changes().Next(), c.App().Bus().Changes().Next()
		restore()
		PollVirtual(t, promotionBudget, "the link between the joiner and C to turn active at both ends", func() bool {
			return activeTo(joiner, c.App().IA()) && activeTo(c, joiner.App().IA())
		})
		records := pairRecords(joiner, c, markJ, markC)
		proposed := slices.IndexFunc(records, func(r evidence.Record) bool { return r.Change == measured.LinkProposed })
		promoted := slices.IndexFunc(records, func(r evidence.Record) bool { return r.Change == measured.LinkPromoted })
		if proposed < 0 || promoted < proposed {
			t.Fatalf("recorded %+v, want the link proposed before it was promoted", records)
		}
		if why := records[promoted].Why; why != "its direct link beats its own price" {
			t.Errorf("the link turned active for %q, want its beaten price", why)
		}
	})
}

// TestDrainKeepsTheFlow checks a drain on a flow that crosses the link. The
// joiner and X each dial the core and B, 4ms and 4.5ms from B, and once
// their line opens hold a link 1ms long, which a flow from the joiner to X
// rides. The line's delay then rises to 12ms, past the 8.5ms through B, and
// the link drains as useless, though the flow's lease stays on it, within
// the band of the route through B. The flow keeps arriving while the paths
// across the link go stale and its lease moves off them, and the link
// closes at both ends after.
func TestDrainKeepsTheFlow(t *testing.T) {
	skipUnderRace(t)
	InBubble(t, func(t *testing.T, fab *fabric.Fabric, wpki *webpkitest.CA) {
		coreHost, bHost, joinerHost, xHost := HostSlot(t), HostSlot(t), HostSlot(t), HostSlot(t)
		fab.Delay(coreHost, bHost, 10*time.Millisecond)
		fab.Delay(coreHost, joinerHost, 10*time.Millisecond)
		fab.Delay(coreHost, xHost, 10*time.Millisecond)
		fab.Delay(joinerHost, bHost, 4*time.Millisecond)
		fab.Delay(bHost, xHost, 4500*time.Microsecond)
		short := fab.Delay(joinerHost, xHost, time.Millisecond)
		restore := fab.Cut(joinerHost, xHost)
		core := BootInBubble(t, fab, coreHost, func(cfg *services.NodeConfig) {
			cfg.Core = true
			cfg.CertFile = wpki.CertFile
			cfg.KeyFile = wpki.KeyFile
		})
		rendezvous := func(n *Node) string { return netip.AddrPortFrom(n.Host(), measured.RendezvousPort).String() }
		b := BootInBubble(t, fab, bHost, func(cfg *services.NodeConfig) {
			cfg.Neighbors = []string{rendezvous(core)}
			cfg.RootCAs = wpki.Pool
		})
		join := func(host netip.Addr) *Node {
			return BootInBubble(t, fab, host, func(cfg *services.NodeConfig) {
				cfg.Neighbors = []string{rendezvous(core), rendezvous(b)}
				cfg.RootCAs = wpki.Pool
			})
		}
		joiner, x := join(joinerHost), join(xHost)
		time.Sleep(2 * scion.ReadingSpan)
		restore()
		PollVirtual(t, promotionBudget, "the link between the joiner and X to turn active at both ends", func() bool {
			return activeTo(joiner, x.App().IA()) && activeTo(x, joiner.App().IA())
		})
		flow := StartFlow(t, joiner, x, flowLabPort, 100_000, 500)
		PollVirtual(t, scion.StaleAfter, "the flow to ride the joiner's link to X", func() bool {
			w := flow.Window()
			return w.Received() > 0 && w.Quantile(0.5) < 2*time.Millisecond
		})

		markJ, markX := joiner.App().Bus().Changes().Next(), x.App().Bus().Changes().Next()
		short()
		fab.Delay(joinerHost, xHost, 12*time.Millisecond)
		_ = flow.Window()
		drained := func() bool {
			return slices.ContainsFunc(pairRecords(joiner, x, markJ, markX), func(r evidence.Record) bool {
				return r.Change == measured.LinkDrained
			})
		}
		PollVirtual(t, drainBudget, "the link between the joiner and X to drain", drained)
		closed := func() bool {
			for _, n := range []struct{ node, peer *Node }{{joiner, x}, {x, joiner}} {
				if l := entryOf(t.Context(), n.node, n.peer.App().IA()); l != nil && l.State != links.StateRetired {
					return false
				}
			}
			return true
		}
		PollVirtual(t, closeBudget, "the drained link to close at both ends", closed)
		if w := flow.Window(); w.DeliveredShare() < 0.97 {
			t.Errorf("the flow delivered %d of %d datagrams through the drain", w.Received(), w.Offered)
		}
		for _, r := range pairRecords(joiner, x, markJ, markX) {
			if r.Change == measured.LinkDrained && r.Why != "its tier served no worse without it" {
				t.Errorf("the link drained for %q, want its tier served no worse without it", r.Why)
			}
		}
	})
}
