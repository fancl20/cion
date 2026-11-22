package testnetwork

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/scionproto/scion/pkg/addr"

	"github.com/fancl20/cion/internal/services"
	"github.com/fancl20/cion/internal/testnetwork/fabric"
	"github.com/fancl20/cion/pkg/core/webpki/webpkitest"
	"github.com/fancl20/cion/pkg/libs/scion"
	"github.com/fancl20/cion/pkg/libs/segment"
	"github.com/fancl20/cion/pkg/modules/topology/impl/measured"
)

// The queued link lab's delays, one way: the joiner's direct link to X, the
// legs of the route around it through B, which prices X at 108ms with its
// transit, and the core's legs, long enough that no route through the core
// competes.
const (
	queuedLinkOneWay = 40 * time.Millisecond
	queuedLinkLeg    = 26 * time.Millisecond
	queuedLinkCore   = 80 * time.Millisecond
	// queuedLinkLoad is how long the lab's Reno flow runs, and
	// queuedLinkAfter how long the lab watches the link once it stops.
	queuedLinkLoad  = 15 * time.Minute
	queuedLinkAfter = 15 * time.Minute
)

// bootQueuedLink boots the queued link lab: TestDrainKeepsTheFlow's network
// at the lab's delays, with a line of flowLabRate queuing up to queue on the
// path from the joiner to X alone. It returns once the link between the
// joiner and X stands active at both ends and a light flow has kept the
// joiner's lease to X, and its probes, for two reading spans.
func bootQueuedLink(t *testing.T, fab *fabric.Fabric, wpki *webpkitest.CA,
	queue time.Duration,
) (joiner, x *Node, line *fabric.PathLine) {
	t.Helper()
	coreHost, bHost, joinerHost, xHost := HostSlot(t), HostSlot(t), HostSlot(t), HostSlot(t)
	for _, h := range []netip.Addr{bHost, joinerHost, xHost} {
		fab.Delay(coreHost, h, queuedLinkCore)
	}
	fab.Delay(joinerHost, bHost, queuedLinkLeg)
	fab.Delay(bHost, xHost, queuedLinkLeg)
	fab.Delay(joinerHost, xHost, queuedLinkOneWay)
	line = fab.PathLine(flowLabRate, queue, joinerHost, xHost)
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
	joiner, x = join(joinerHost), join(xHost)
	time.Sleep(2 * scion.ReadingSpan)
	restore()
	PollVirtual(t, promotionBudget, "the link between the joiner and X to turn active at both ends", func() bool {
		return activeTo(joiner, x.App().IA()) && activeTo(x, joiner.App().IA())
	})
	StartFlow(t, joiner, x, flowLabPort+1, 64_000, flowLabSize)
	time.Sleep(2 * scion.ReadingSpan)
	return joiner, x, line
}

// linkTo returns the interface of the node's usable link to the peer; zero
// for none.
func linkTo(n *Node, peer addr.IA) uint16 {
	for ifID, ia := range n.App().Bus().Links().Latest().Usable() {
		if ia.Equal(peer) {
			return ifID
		}
	}
	return 0
}

// boundsAcross returns the value of the bounds of the node's route to the
// peer across its link of the interface; zero for no such route.
func boundsAcross(t *testing.T, n *Node, peer addr.IA, ifID uint16) time.Duration {
	t.Helper()
	cs, _ := n.App().Provider().Enumerate(t.Context(), peer)
	link := segment.LinkID{IA: n.App().IA(), IfID: ifID}
	for _, c := range cs {
		if slices.Contains(c.Links, link) {
			return c.BoundsEvidence.Value
		}
	}
	return 0
}

// TestBenchRenoQueuesItsLink benchmarks a link whose own traffic queues it.
// The joiner and X hold a direct link of 80ms round trip, beside the route
// through B, and one Reno flow from the joiner to X crosses the line on the
// link's path for queuedLinkLoad, then stops. A queue of 50ms, under the
// path's bandwidth-delay product, drains after each loss, so the brake marks
// nothing while most echoes wait in it; one of 100ms stands through each
// loss, and the brake brakes and marks it. For each queue, it reports the
// link's retirements announced, drains, and promotions, and the moves of the
// joiner's lease to X, from the load's start to queuedLinkAfter past its end;
// under the load, the seconds the joiner's link to X was throttled, the
// highest bounds of the joiner's route to X across the link and the mean and
// highest delay the joiner declared for the link, read every half minute,
// and the line's window; and what the flow carried and lost.
func TestBenchRenoQueuesItsLink(t *testing.T) {
	requireBench(t)
	skipUnderRace(t)
	for _, queue := range []time.Duration{50 * time.Millisecond, 100 * time.Millisecond} {
		t.Run(fmt.Sprintf("queue=%v", queue), func(t *testing.T) {
			InBubble(t, func(t *testing.T, fab *fabric.Fabric, wpki *webpkitest.CA) {
				joiner, x, line := bootQueuedLink(t, fab, wpki, queue)
				xIA := x.App().IA()
				markJ, markX := joiner.App().Bus().Changes().Next(), x.App().Bus().Changes().Next()
				fl := StartElasticFlow(t, joiner, x, flowLabPort, Reno, flowLabSize)
				line.Window()
				var throttled int
				var bounds, declared, declaredSum time.Duration
				var readings int
				for s := 1; s <= int(queuedLinkLoad/time.Second); s++ {
					time.Sleep(time.Second)
					ifID := linkTo(joiner, xIA)
					if ifID == 0 {
						continue
					}
					if joiner.App().Bus().Throttles().Latest().Throttled(ifID, time.Now()) {
						throttled++
					}
					if s%30 == 0 {
						bounds = max(bounds, boundsAcross(t, joiner, xIA, ifID))
						d := joiner.App().Bus().Latencies().Latest().Of(ifID)
						declared = max(declared, d)
						if d > 0 {
							declaredSum, readings = declaredSum+d, readings+1
						}
					}
				}
				lw, w := line.Window(), fl.Window()
				fl.Stop()
				time.Sleep(queuedLinkAfter)
				var announced, drained, promoted, moves int
				for _, r := range pairRecords(joiner, x, markJ, markX) {
					switch {
					case r.Change == measured.RetirementAnnounced:
						announced++
					case r.Change == measured.LinkDrained:
						drained++
					case r.Change == measured.LinkPromoted:
						promoted++
					case r.Change == scion.LeaseMoved && r.From != "":
						moves++
					}
				}
				reportValues(t, fmt.Sprintf("RenoQueuesItsLink/queue=%v", queue), append([]benchValue{
					{float64(announced), "announced"},
					{float64(drained), "drained"},
					{float64(promoted), "promoted"},
					{float64(moves), "lease-moves"},
					{float64(throttled), "throttled-s"},
					{ms(bounds), "bounds-ms-max"},
					{ms(declaredSum / time.Duration(max(readings, 1))), "declared-ms-mean"},
					{ms(declared), "declared-ms-max"},
					{w.Rate(), "carried-bps"},
					{w.LossShare(), "lost-share"},
				}, lineValues("line", lw, flowLabRate, queuedLinkLoad)...)...)
			})
		})
	}
}
