package behavior

import (
	"fmt"
	"testing"
	"time"

	"github.com/fancl20/cion/internal/testnetwork"
	"github.com/fancl20/cion/internal/testnetwork/fabric"
	"github.com/fancl20/cion/pkg/core/webpki/webpkitest"
	"github.com/fancl20/cion/pkg/libs/bus"
)

// The memory benchmark's phases and flows, in virtual time.
const (
	// memoryMesh is how long a flow runs between every ordered pair before
	// the mesh reading.
	memoryMesh = 10 * time.Minute
	// memoryLapse is how long after the flows stop the lapsed reading
	// waits: seven of the spans after which the provider drops a lease
	// nothing read, when next asked for a lease.
	memoryLapse = 7 * bus.RequestLapse
	// memoryWatch spaces the watch's readings of the live heap.
	memoryWatch = 30 * time.Second
	// memoryFlowRate and memoryFlowSize shape each pair's flow, and
	// memoryFlowPort is the port the first node's flows arrive on, each
	// later node's the next.
	memoryFlowRate = 32_000
	memoryFlowSize = 500
	memoryFlowPort = 16000
)

// reportMemory reports a phase of a network's memory: the reading and the
// watch's window, per node, beside the extra values.
func reportMemory(t *testing.T, network, phase string, nodes int,
	m testnetwork.Memory, w testnetwork.LiveWindow, extra ...benchValue,
) {
	t.Helper()
	var values []benchValue
	for _, v := range append(m.PerNode(nodes), w.PerNode(nodes)...) {
		values = append(values, benchValue{v.Value, v.Unit})
	}
	reportValues(t, fmt.Sprintf("Memory/network=%s/phase=%s", network, phase), append(values, extra...)...)
}

// candidatesPerDestination returns the mean of the candidates each node's
// path library composes to each other node.
func candidatesPerDestination(t *testing.T, n *network) float64 {
	t.Helper()
	var candidates, pairs int
	for i, from := range n.nodes {
		for j, to := range n.nodes {
			if i == j {
				continue
			}
			cs, err := from.App().Provider().Enumerate(t.Context(), to.App().IA())
			if err != nil {
				t.Fatalf("enumerating node %d's candidates to node %d: %v", i, j, err)
			}
			candidates, pairs = candidates+len(cs), pairs+1
		}
	}
	return float64(candidates) / float64(pairs)
}

// TestBenchMemory benchmarks each network's memory per node, read after two
// collections against a reading before the network boots, in three phases:
// settled; after memoryMesh of a light flow between every ordered pair, each
// node then leasing a path to every other; and memoryLapse after the flows
// stop. Beside the heap, its parts, and the goroutines, each phase reports
// the live heap the collections marked over it, read every memoryWatch: its
// mean and its peak. The mesh phase's goroutines count the flows' own, and
// it adds the candidates the path library composes per destination and the
// share of the flows' datagrams delivered.
func TestBenchMemory(t *testing.T) {
	requireBench(t)
	testnetwork.ProfileMemory(t)
	for _, tc := range []struct {
		name   string
		boot   func(*testing.T, *fabric.Fabric, *webpkitest.CA) *network
		budget time.Duration
	}{
		{"stranded", healStranded, strandedBudget},
		{"metros", bootMetros, metrosBudget},
		{"regions", bootRegions, regionsBudget},
		{"ring", bootRing, ringBudget},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := testnetwork.ReadMemory()
			testnetwork.InBubble(t, func(t *testing.T, fab *fabric.Fabric, wpki *webpkitest.CA) {
				watch := testnetwork.WatchHeap(t, base, memoryWatch)
				n := tc.boot(t, fab, wpki)
				nodes := len(n.nodes)
				awaitSettled(t, n, settleQuiet, tc.budget)
				w := watch.Window()
				reportMemory(t, tc.name, "settled", nodes, testnetwork.ReadMemory().Less(base), w)

				var flows []*testnetwork.Flow
				for i, from := range n.nodes {
					for j, to := range n.nodes {
						if i != j {
							flows = append(flows, testnetwork.StartFlow(t, from, to,
								memoryFlowPort+uint16(i), memoryFlowRate, memoryFlowSize))
						}
					}
				}
				var received, offered int
				for range int(memoryMesh / time.Minute) {
					time.Sleep(time.Minute)
					for _, f := range flows {
						fw := f.Window()
						received, offered = received+fw.Received(), offered+fw.Offered
					}
				}
				w = watch.Window()
				mesh := testnetwork.ReadMemory().Less(base)
				reportMemory(t, tc.name, "mesh", nodes, mesh, w,
					benchValue{candidatesPerDestination(t, n), "candidates-per-destination"},
					benchValue{float64(received) / float64(offered), "delivered"})

				for _, f := range flows {
					f.Stop()
				}
				time.Sleep(memoryLapse)
				w = watch.Window()
				reportMemory(t, tc.name, "lapsed", nodes, testnetwork.ReadMemory().Less(base), w)
			})
		})
	}
}
