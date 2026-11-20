package testnetwork

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fancl20/cion/internal/testnetwork/fabric"
	"github.com/fancl20/cion/pkg/core/webpki/webpkitest"
	"github.com/fancl20/cion/pkg/libs/bus"
	"github.com/fancl20/cion/pkg/libs/evidence"
	"github.com/fancl20/cion/pkg/libs/scion"
	"github.com/fancl20/cion/pkg/libs/segment"
)

// The elastic labs' bounds.
const (
	// elasticWatch is how long the benchmark watches a load once it
	// settled, twelve of the spans the held test reads, and how long the
	// overflowing flows' lab waits on the lease once its load is whole.
	elasticWatch = 2 * time.Minute
	// elasticLabWatch is how long the Reno lab watches its flow once it
	// settled: six of the spans the held test reads.
	elasticLabWatch = time.Minute
	// elasticFirst, elasticRamp, and elasticStep grow the overflowing flows'
	// lab's load: elasticFirst flows of a quarter of B's uplink at once,
	// under it, then one more every elasticStep, to elasticRamp of them,
	// twice the uplink. A load that starts past its path reads hot by its
	// marks while A's rate makes its first cuts; grown a step at a time, it
	// mostly reads hot only by what A's rate holds back.
	elasticFirst = 3
	elasticRamp  = 8
	elasticStep  = 30 * time.Second
	// whyHot is why a lease moves off a path its source holds the traffic
	// back on, as the lease records it.
	whyHot = "the leased path runs hot"
)

// elasticLab is the lab of a load on the two branches between the core A
// and D, A's lease to D taking the path through B first.
type elasticLab struct{ twoBranches }

// startElasticLab boots the two branches, each leg's one-way delay through B
// and through C as given, and puts B and C each behind an uplink of
// flowLabRate, so that a load fills whichever path A's lease takes.
func startElasticLab(t *testing.T, f *fabric.Fabric, wpki *webpkitest.CA, legB, legC time.Duration) elasticLab {
	t.Helper()
	lab := elasticLab{bootTwoBranches(t, f, wpki, legB, legC)}
	f.Uplink(flowLabRate, flowLabQueue, lab.b.Host())
	f.Uplink(flowLabRate, flowLabQueue, lab.c.Host())
	return lab
}

// leasedVia reports whether A's lease to D crosses the link.
func (lab elasticLab) leasedVia(link segment.LinkID) bool {
	leased, err := lab.a.App().Provider().Lease(brakeD).Path()
	return err == nil && slices.Contains(strings.Fields(string(leased.ID)), string(bus.PathIDOf([]segment.LinkID{link})))
}

// moves counts the moves of A's lease to D A's journal took from the mark
// on, and those off a path for running hot among them.
func (lab elasticLab) moves(mark uint64) (moves, hot int) {
	changes, _ := lab.a.App().Bus().Changes().Since(mark)
	for _, c := range changes {
		if r, ok := c.(evidence.Record); ok && r.Change == scion.LeaseMoved && r.Subject == brakeD.String() && r.From != "" {
			moves++
			if r.Why == whyHot {
				hot++
			}
		}
	}
	return moves, hot
}

// elasticSeen is what a lab saw of A's lease to D and of A's traffic to it:
// once a second, the seconds the lease crossed C's link and the seconds A's
// rate held the traffic back; and the lease's moves, those off a path for
// running hot among them.
type elasticSeen struct {
	viaC, held      int
	moves, hotMoves int
}

// watch polls A's lease to D and A's rate toward D once a second for span,
// and counts the lease's moves within it.
func (lab elasticLab) watch(span time.Duration) elasticSeen {
	var seen elasticSeen
	mark := lab.a.App().Bus().Changes().Next()
	for end := time.Now().Add(span); time.Now().Before(end); {
		time.Sleep(time.Second)
		if lab.leasedVia(lab.viaC) {
			seen.viaC++
		}
		if lab.a.App().Provider().Holds(brakeD, time.Now()) {
			seen.held++
		}
	}
	seen.moves, seen.hotMoves = lab.moves(mark)
	return seen
}

// TestOverflowingFlowsLeaveTheirPath checks a load its path cannot carry,
// grown past it: flows that ignore loss, each a quarter of B's uplink, join
// to twice the uplink, while C has no line. Once A's rate holds back more
// than a quarter of the traffic, the lease leaves B for running hot, and the
// load stops growing.
func TestOverflowingFlowsLeaveTheirPath(t *testing.T) {
	InBubble(t, func(t *testing.T, f *fabric.Fabric, wpki *webpkitest.CA) {
		lab := elasticLab{bootTwoBranches(t, f, wpki, 5*time.Millisecond, 20*time.Millisecond)}
		f.Uplink(flowLabRate, flowLabQueue, lab.b.Host())
		mark := lab.a.App().Bus().Changes().Next()
		left := func() bool {
			_, hot := lab.moves(mark)
			return hot > 0
		}
		flows := 0
		join := func() {
			StartFlow(t, lab.a, lab.d, flowLabPort+uint16(flows), flowLabRate/4, flowLabSize)
			flows++
		}
		for range elasticFirst {
			join()
		}
		for flows < elasticRamp && !pollUntil(elasticStep, left) {
			join()
		}
		PollVirtual(t, elasticWatch, "A's lease to D to leave B's path for running hot", left)
	})
}

// TestElasticFlowIsNotHeldBack checks a flow that backs off on loss, filling
// the uplink of whichever path A's lease takes: Reno's window halves at each
// loss, so A's rate never holds its traffic back, and the flow carries more
// than half an uplink's rate.
func TestElasticFlowIsNotHeldBack(t *testing.T) {
	InBubble(t, func(t *testing.T, f *fabric.Fabric, wpki *webpkitest.CA) {
		lab := startElasticLab(t, f, wpki, 5*time.Millisecond, 20*time.Millisecond)
		fl := StartElasticFlow(t, lab.a, lab.d, flowLabPort, Reno, flowLabSize)
		time.Sleep(flowLabSettle)
		fl.Window()
		seen := lab.watch(elasticLabWatch)
		w := fl.Window()
		if seen.held > 0 || seen.hotMoves > 0 {
			t.Errorf("A's rate held the flow's traffic back %ds of %v, and its lease left a path for running hot %d times, want never",
				seen.held, elasticLabWatch, seen.hotMoves)
		}
		if w.Rate() < flowLabRate/2 {
			t.Errorf("the flow carried %.0f bit/s, want more than half an uplink, %d", w.Rate(), flowLabRate)
		}
		t.Logf("the flow carried %.0f bit/s, losing %.2f%% of its datagrams; A's lease moved %d times",
			w.Rate(), 100*w.LossShare(), seen.moves)
	})
}

// TestBenchElasticFlows benchmarks flows that react to loss on the two
// branches, each behind an uplink: for each load, what the flows carried and
// lost, and what A's lease to D and A's rate toward D did once the load
// settled. One Reno flow backs off on its own; sixteen squeeze each other
// into windows of a datagram or two; one and four BBR flows ignore loss up
// to a policer's, at the lab's round trip and at a long one.
func TestBenchElasticFlows(t *testing.T) {
	requireBench(t)
	for _, load := range []struct {
		name       string
		cc         Congestion
		flows      int
		legB, legC time.Duration
	}{
		{"reno", Reno, 1, 5 * time.Millisecond, 20 * time.Millisecond},
		{"reno-16", Reno, 16, 5 * time.Millisecond, 20 * time.Millisecond},
		{"bbr", BBRv1, 1, 5 * time.Millisecond, 20 * time.Millisecond},
		{"bbr-4", BBRv1, 4, 5 * time.Millisecond, 20 * time.Millisecond},
		{"bbr-long", BBRv1, 1, 50 * time.Millisecond, 100 * time.Millisecond},
	} {
		t.Run(load.name, func(t *testing.T) {
			InBubble(t, func(t *testing.T, f *fabric.Fabric, wpki *webpkitest.CA) {
				lab := startElasticLab(t, f, wpki, load.legB, load.legC)
				flows := make([]*ElasticFlow, load.flows)
				for i := range flows {
					flows[i] = StartElasticFlow(t, lab.a, lab.d, flowLabPort+uint16(i), load.cc, flowLabSize)
				}
				time.Sleep(flowLabSettle)
				for _, fl := range flows {
					fl.Window()
				}
				seen := lab.watch(elasticWatch)
				var total ElasticWindow
				for _, fl := range flows {
					w := fl.Window()
					total.Sent, total.Acked, total.Lost = total.Sent+w.Sent, total.Acked+w.Acked, total.Lost+w.Lost
					total.Bytes, total.Span = total.Bytes+w.Bytes, max(total.Span, w.Span)
				}
				reportValues(t, fmt.Sprintf("ElasticFlows/load=%s", load.name),
					benchValue{total.Rate(), "carried-bps"},
					benchValue{total.LossShare(), "lost-share"},
					benchValue{float64(seen.held), "held-s"},
					benchValue{float64(seen.viaC), "via-c-s"},
					benchValue{float64(seen.moves), "moves"},
					benchValue{float64(seen.hotMoves), "hot-moves"},
				)
			})
		})
	}
}
