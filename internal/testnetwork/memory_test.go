package testnetwork

import (
	"fmt"
	"net/netip"
	"runtime"
	"testing"
	"testing/synctest"
	"time"

	"github.com/fancl20/cion/internal/services"
	"github.com/fancl20/cion/internal/testnetwork/fabric"
	"github.com/fancl20/cion/pkg/core/webpki/webpkitest"
	"github.com/fancl20/cion/pkg/libs/scion"
	"github.com/fancl20/cion/pkg/modules/topology/impl/measured"
)

// The memory loads' spans and shapes, in virtual time.
const (
	// memoryLoad is how long each load runs before its reading.
	memoryLoad = 2 * time.Minute
	// memoryRest is how long the thin uplink rests between its loads, for
	// the joiner's brake to let go.
	memoryRest = 5 * time.Minute
	// memoryFastRate and memoryFastSize shape the fast flow, the core's to
	// the joiner, a direction no line paces.
	memoryFastRate = 50_000_000
	memoryFastSize = 1200
	// memoryReplacements is how many times the churn lab replaces its link.
	memoryReplacements = 12
)

// TestMemoryPartOf checks the part of stacks given as their functions'
// names, innermost first.
func TestMemoryPartOf(t *testing.T) {
	for _, tc := range []struct {
		name  string
		funcs []string
		want  string
	}{
		{"the SDK inside the data plane", []string{
			"runtime.mallocgc",
			"go.opentelemetry.io/otel/sdk/metric/exemplar.newStorage",
			"go.opentelemetry.io/otel/sdk/metric/internal/aggregate.(*sumValueMap[go.shape.int64]).measure.func1",
			"github.com/fancl20/cion/pkg/core/dataplane.labeledCounter.Add",
		}, PartMetrics},
		{"the data plane called back from the SDK", []string{
			"runtime.mallocgc",
			"github.com/fancl20/cion/pkg/core/dataplane.(*Metrics).observe",
			"go.opentelemetry.io/otel/sdk/metric.(*meter).RegisterCallback.func1",
		}, PartDataPlane},
		{"a dependency inside the RPC library", []string{
			"runtime.mallocgc",
			"compress/flate.NewWriter",
			"connectrpc.com/connect.(*compressionPool).Compress",
			"github.com/fancl20/cion/pkg/libs/scionrpc.withholdUnverified.func1",
		}, PartRPC},
		{"the RPC library, which the path library's prefix begins", []string{
			"github.com/fancl20/cion/pkg/libs/scionrpc.NewSCIONClient",
		}, PartRPC},
		{"a generic helper inside the path library", []string{
			"slices.Insert[go.shape.[]github.com/fancl20/cion/pkg/core/dataplane.observed,go.shape.struct { At time.Time }]",
			"github.com/fancl20/cion/pkg/libs/scion.(*PathProvider).enumerate.func1",
		}, PartPaths},
		{"a generic helper inside QUIC", []string{
			"slices.Insert[go.shape.[]github.com/quic-go/quic-go.frame,go.shape.int]",
			"github.com/quic-go/quic-go.(*framer).Append",
		}, PartRPC},
		{"congestion, before the other modules", []string{
			"github.com/fancl20/cion/pkg/modules/congestion/impl/brake.(*link).add",
		}, PartDataPlane},
		{"another module", []string{
			"github.com/fancl20/cion/pkg/modules/pathdb/impl/bbolt.unmarshalStored",
		}, PartControl},
		{"the lab", []string{
			"github.com/fancl20/cion/internal/testnetwork.(*Flow).receive",
		}, PartLab},
		{"a package of the module no part names", []string{
			"github.com/fancl20/cion/internal/services.(*node).startGeneration",
		}, PartOther},
		{"QUIC alone, past helpers", []string{
			"runtime.newobject",
			"bytes.growSlice",
			"github.com/quic-go/quic-go/internal/utils/ringbuffer.(*RingBuffer[go.shape.struct { github.com/quic-go/quic-go.buffer *github.com/fancl20/cion/pkg/libs/scion.Conn }]).Init",
			"github.com/quic-go/quic-go.(*Conn).run",
		}, PartRPC},
		{"gVisor alone", []string{
			"gvisor.dev/gvisor/pkg/buffer.init.1.func1",
			"sync.(*Pool).Get",
		}, PartLab},
		{"the innermost dependency", []string{
			"gvisor.dev/gvisor/pkg/buffer.NewView",
			"github.com/quic-go/quic-go.(*Transport).listen",
		}, PartLab},
		{"the WireGuard application", []string{
			"github.com/fancl20/cion/pkg/apps/wireguard.(*App).applyHostEntries",
		}, PartWireGuard},
		{"its generated services, ahead of the RPC's", []string{
			"github.com/fancl20/cion/proto/wireguard/v1.file_wireguard_v1_wireguard_proto_init",
		}, PartWireGuard},
		{"another generated service", []string{
			"github.com/fancl20/cion/proto/node/v1.file_node_v1_directory_proto_init",
		}, PartRPC},
		{"a wireguard-go device's goroutine", []string{
			"runtime.mallocgc",
			"golang.zx2c4.com/wireguard/device.(*Device).GetMessageBuffer",
			"golang.zx2c4.com/wireguard/device.(*Device).RoutineReceiveIncoming",
		}, PartWireGuard},
		{"Tailscale's WireGuard fork", []string{
			"github.com/tailscale/wireguard-go/device.(*Device).RoutineReceiveIncoming",
		}, PartLab},
		{"a TLS write under Tailscale's control client", []string{
			"crypto/tls.(*Conn).Write",
			"tailscale.com/control/controlhttp.(*Dialer).dial",
		}, PartLab},
		{"the DERP server's goroutine, past Tailscale's helpers", []string{
			"tailscale.com/syncs.(*Map[go.shape.string,go.shape.int]).Store",
			"tailscale.com/derp/derpserver.(*sclient).run",
		}, PartOther},
		{"the standard library's cryptography alone", []string{
			"crypto/internal/fips140/aes/gcm.New",
		}, PartRPC},
		{"helpers alone", []string{"runtime.malg", "time.goFunc", ""}, PartOther},
	} {
		if got := partOfFuncs(tc.funcs); got != tc.want {
			t.Errorf("%s: partOfFuncs(%q) = %q, want %q", tc.name, tc.funcs, got, tc.want)
		}
	}
}

// TestWatchHeapWindows checks a heap watch's windows in a bubble: a reading
// every interval, their peak the highest even when it comes last, and the
// next window empty until its first reading.
func TestWatchHeapWindows(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		runtime.GC()
		w := WatchHeap(t, Memory{}, time.Second)
		time.Sleep(1500 * time.Millisecond)
		held := make([]byte, 16<<20)
		runtime.GC()
		time.Sleep(2600 * time.Millisecond)
		got := w.Window()
		runtime.KeepAlive(held)
		if got.Readings != 4 {
			t.Errorf("the window held %d readings over 4 intervals, want 4", got.Readings)
		}
		if got.Peak-got.Mean < 2<<20 {
			t.Errorf("the window's peak %.0f lies within 2 MiB of its mean %.0f, want the readings after the 16 MiB",
				got.Peak, got.Mean)
		}
		if next := w.Window(); next != (LiveWindow{}) {
			t.Errorf("the next window read %+v before its first interval, want none", next)
		}
		time.Sleep(2 * time.Second)
		if got := w.Window(); got.Readings != 2 {
			t.Errorf("the next window held %d readings over 2 intervals, want 2", got.Readings)
		}
	})
}

// reportMemory reports a reading per node of a lab's nodes under the
// benchmark's name, beside the extra values.
func reportMemory(t *testing.T, name string, nodes int, m Memory, extra ...benchValue) {
	t.Helper()
	var values []benchValue
	for _, v := range m.PerNode(nodes) {
		values = append(values, benchValue{v.Value, v.Unit})
	}
	reportValues(t, name, append(values, extra...)...)
}

// loadName names a phase of the loads' benchmark.
func loadName(load, phase string) string {
	return fmt.Sprintf("MemoryLoads/load=%s/phase=%s", load, phase)
}

// carried renders what a flow's window carried over span, in datagrams of
// size bytes, as a benchmark's value in Mbit/s.
func carried(w FlowWindow, size int, span time.Duration) benchValue {
	return benchValue{float64(w.Received()*size*8) / span.Seconds() / 1e6, "carried-Mbps"}
}

// bootChurnLab boots TestDrainKeepsTheFlow's network, the direct path
// between the joiner and X cut, and lets it settle for two reading spans. It
// returns the joiner, X, and the path's restore.
func bootChurnLab(t *testing.T, fab *fabric.Fabric, wpki *webpkitest.CA) (joiner, x *Node, restore func()) {
	t.Helper()
	coreHost, bHost, joinerHost, xHost := HostSlot(t), HostSlot(t), HostSlot(t), HostSlot(t)
	fab.Delay(coreHost, bHost, 10*time.Millisecond)
	fab.Delay(coreHost, joinerHost, 10*time.Millisecond)
	fab.Delay(coreHost, xHost, 10*time.Millisecond)
	fab.Delay(joinerHost, bHost, 4*time.Millisecond)
	fab.Delay(bHost, xHost, 4500*time.Microsecond)
	fab.Delay(joinerHost, xHost, time.Millisecond)
	restore = fab.Cut(joinerHost, xHost)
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
	return joiner, x, restore
}

// TestBenchMemoryLoads benchmarks the nodes' memory under traffic and under
// link churn, read per node after two collections against a reading before
// each lab boots. The thin uplink's two nodes are read under its flow that
// fits, then beside a flow twice the uplink, then beside a fast flow the
// other way; the elastic lab's four, idle and then under sixteen Reno flows
// or four BBR flows. Every load runs memoryLoad, and each traffic phase
// reports what its flows carried; the goroutines count the flows' own. The
// elastic lab's nodes take fixed ISD-ASes, so a load that follows another in
// one process finds its metric series recorded already, and its metrics
// part reads low, idle and loaded. The churn lab's four nodes are read
// before and after their link between the joiner and X is replaced
// memoryReplacements times, each replacement a fresh interface at both
// ends, and report the growth per replacement of the heap and of each part.
func TestBenchMemoryLoads(t *testing.T) {
	requireBench(t)
	skipUnderRace(t)
	ProfileMemory(t)
	t.Run("thin", func(t *testing.T) {
		base := ReadMemory()
		InBubble(t, func(t *testing.T, fab *fabric.Fabric, wpki *webpkitest.CA) {
			lab := startThinUplink(t, fab, wpki)
			time.Sleep(memoryLoad)
			reportMemory(t, loadName("thin", "fits"), 2, ReadMemory().Less(base))
			over := StartFlow(t, lab.joiner, lab.core, flowLabPort+1, 2*flowLabRate, flowLabSize)
			time.Sleep(memoryLoad)
			w := over.Window()
			reportMemory(t, loadName("thin", "overload"), 2, ReadMemory().Less(base), carried(w, flowLabSize, memoryLoad))
			over.Stop()
			time.Sleep(memoryRest)
			fast := StartFlow(t, lab.core, lab.joiner, flowLabPort+2, memoryFastRate, memoryFastSize)
			time.Sleep(memoryLoad)
			w = fast.Window()
			reportMemory(t, loadName("thin", "fast"), 2, ReadMemory().Less(base), carried(w, memoryFastSize, memoryLoad))
		})
	})
	for _, load := range []struct {
		name  string
		cc    Congestion
		flows int
	}{
		{"reno-16", Reno, 16},
		{"bbr-4", BBRv1, 4},
	} {
		t.Run(load.name, func(t *testing.T) {
			base := ReadMemory()
			InBubble(t, func(t *testing.T, f *fabric.Fabric, wpki *webpkitest.CA) {
				lab := startElasticLab(t, f, wpki, 5*time.Millisecond, 20*time.Millisecond)
				time.Sleep(memoryLoad)
				reportMemory(t, loadName(load.name, "idle"), 4, ReadMemory().Less(base))
				flows := make([]*ElasticFlow, load.flows)
				for i := range flows {
					flows[i] = StartElasticFlow(t, lab.a, lab.d, flowLabPort+uint16(i), load.cc, flowLabSize)
				}
				time.Sleep(memoryLoad)
				var rate float64
				for _, fl := range flows {
					rate += fl.Window().Rate()
				}
				reportMemory(t, loadName(load.name, "loaded"), 4, ReadMemory().Less(base), benchValue{rate / 1e6, "carried-Mbps"})
			})
		})
	}
	t.Run("churn", func(t *testing.T) {
		base := ReadMemory()
		InBubble(t, func(t *testing.T, fab *fabric.Fabric, wpki *webpkitest.CA) {
			joiner, x, restore := bootChurnLab(t, fab, wpki)
			retired := func() bool {
				for _, n := range []struct{ node, peer *Node }{{joiner, x}, {x, joiner}} {
					if l := entryOf(t.Context(), n.node, n.peer.App().IA()); l != nil && l.Live() {
						return false
					}
				}
				return true
			}
			before := ReadMemory().Less(base)
			for range memoryReplacements {
				restore()
				PollVirtual(t, promotionBudget, "the link between the joiner and X to turn active at both ends", func() bool {
					return activeTo(joiner, x.App().IA()) && activeTo(x, joiner.App().IA())
				})
				time.Sleep(time.Minute)
				restore = fab.Cut(joiner.Host(), x.Host())
				PollVirtual(t, closeBudget, "the link between the joiner and X to retire at both ends", retired)
			}
			after := ReadMemory().Less(base)
			per := func(bytes float64) float64 { return bytes / memoryReplacements / 1024 }
			values := []benchValue{
				{before.Heap / 4 / mib, "before-heap-MiB-per-node"},
				{per(after.Heap - before.Heap), "heap-KiB-per-replacement"},
			}
			for _, part := range MemoryParts {
				values = append(values, benchValue{per(after.Parts[part] - before.Parts[part]), part + "-KiB-per-replacement"})
			}
			reportMemory(t, loadName("churn", "replaced"), 4, after, values...)
		})
	})
}
