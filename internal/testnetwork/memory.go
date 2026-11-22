package testnetwork

import (
	"math"
	"runtime"
	"runtime/metrics"
	"strings"
	"sync"
	"testing"
	"time"
)

// The parts a memory reading splits the heap into, by the code that
// allocated each byte.
const (
	// PartDataPlane is the data plane's: its interface table, packet pool,
	// processors, and links, with the links' liveness and brakes.
	PartDataPlane = "dataplane"
	// PartMetrics is the OpenTelemetry SDK's: the series the instruments
	// record, their attribute sets, and their exemplar reservoirs.
	PartMetrics = "metrics"
	// PartRPC is the control channels': the RPC library and the services
	// generated for it, QUIC, TLS, connect, protobuf, and compression.
	PartRPC = "rpc"
	// PartControl is the control plane's: beacons, segments, trust, the path
	// and trust databases, the topology, and the links' store.
	PartControl = "control"
	// PartPaths is the path library's and the node bus's: sockets, leases,
	// and the candidates they compose.
	PartPaths = "paths"
	// PartWireGuard is the WireGuard application's: its devices, their
	// buffers and peers, its router, and its directory.
	PartWireGuard = "wireguard"
	// PartLab is the lab's own: its packages, the fabric's gVisor, and the
	// tsnet hosts' Tailscale libraries.
	PartLab = "lab"
	// PartOther is the rest of the nodes'.
	PartOther = "other"
)

// MemoryParts lists the parts in the order reports list them.
var MemoryParts = []string{
	PartDataPlane, PartMetrics, PartRPC, PartControl, PartPaths, PartWireGuard, PartOther, PartLab,
}

// nodeModule is the import path prefix of the node's packages.
const nodeModule = "github.com/fancl20/cion/"

// prefixPart names the part of the packages under a path prefix.
type prefixPart struct{ prefix, part string }

// moduleParts names the parts of the module's packages: the first prefix
// holding a package names its part.
var moduleParts = []prefixPart{
	{"internal/testnetwork", PartLab},
	{"pkg/core/dataplane", PartDataPlane},
	{"pkg/core/liveness", PartDataPlane},
	{"pkg/core/responder", PartDataPlane},
	{"pkg/libs/underlay", PartDataPlane},
	{"pkg/modules/congestion", PartDataPlane},
	{"pkg/libs/scion", PartPaths},
	{"pkg/libs/bus", PartPaths},
	{"pkg/libs/evidence", PartPaths},
	{"pkg/apps/wireguard", PartWireGuard},
	{"proto/wireguard", PartWireGuard},
	{"pkg/libs/scionrpc", PartRPC},
	{"pkg/libs/peeria", PartRPC},
	{"pkg/core/webpki", PartRPC},
	{"proto", PartRPC},
	{"pkg/core/controlplane", PartControl},
	{"pkg/core/trust", PartControl},
	{"pkg/libs/segment", PartControl},
	{"pkg/modules", PartControl},
}

// dependencyParts names the parts of the dependencies an allocation with no
// frame of the module falls to: gVisor is the lab's fabric, wireguard-go the
// WireGuard application's devices, and the control channels' libraries the
// RPC's.
var dependencyParts = []prefixPart{
	{"gvisor.dev/gvisor", PartLab},
	{"golang.zx2c4.com/wireguard", PartWireGuard},
	{"github.com/quic-go", PartRPC},
	{"connectrpc.com", PartRPC},
	{"google.golang.org/protobuf", PartRPC},
	{"golang.org/x/net", PartRPC},
	{"golang.org/x/crypto", PartRPC},
	{"vendor/golang.org/x", PartRPC},
	{"crypto", PartRPC},
	{"compress", PartRPC},
	{"net/http", PartRPC},
}

// otelModule is the import path of the OpenTelemetry SDK and API.
const otelModule = "go.opentelemetry.io/otel"

// derpServerPackage is the DERP server the coordination endpoint runs, the
// one Tailscale library a node holds.
const derpServerPackage = "tailscale.com/derp/derpserver"

// Memory is a reading of the process's memory: the live heap and the
// goroutines, and the heap in use by part. Heap and Parts are in bytes.
type Memory struct {
	Heap       float64
	Goroutines int
	Parts      map[string]float64
}

// MemoryValue is one value of a memory reading, and its unit.
type MemoryValue struct {
	Value float64
	Unit  string
}

// mib is the bytes of a MiB.
const mib = 1 << 20

// ProfileMemory samples the heap profile once per 16 KiB allocated, on
// average, until the test ends, rather than the runtime's 512 KiB: fine
// enough to split a node's few MiB into parts.
func ProfileMemory(t *testing.T) {
	rate := runtime.MemProfileRate
	runtime.MemProfileRate = 16 << 10
	t.Cleanup(func() { runtime.MemProfileRate = rate })
}

// ReadMemory collects twice, emptying the sync.Pools so that the heap holds
// what the process keeps, and reads the process's memory. The parts are the
// heap profile's in-use bytes, scaled for its sampling as pprof scales them.
func ReadMemory() Memory {
	runtime.GC()
	runtime.GC()
	samples := []metrics.Sample{{Name: "/gc/heap/live:bytes"}, {Name: "/sched/goroutines:goroutines"}}
	metrics.Read(samples)
	m := Memory{
		Heap:       float64(samples[0].Value.Uint64()),
		Goroutines: int(samples[1].Value.Uint64()),
		Parts:      make(map[string]float64),
	}
	rate := float64(runtime.MemProfileRate)
	for _, r := range inUseRecords() {
		inUse := float64(r.InUseBytes())
		m.Parts[partOf(r.Stack())] += inUse / (1 - math.Exp(-inUse/float64(r.InUseObjects())/rate))
	}
	return m
}

// inUseRecords returns the heap profile's records of the allocation sites
// with bytes in use.
func inUseRecords() []runtime.MemProfileRecord {
	n, _ := runtime.MemProfile(nil, false)
	for {
		records := make([]runtime.MemProfileRecord, n+64)
		var ok bool
		if n, ok = runtime.MemProfile(records, false); ok {
			return records[:n]
		}
	}
}

// Less returns the reading less a baseline's: the heap, the goroutines, and
// each part.
func (m Memory) Less(base Memory) Memory {
	d := Memory{
		Heap:       m.Heap - base.Heap,
		Goroutines: m.Goroutines - base.Goroutines,
		Parts:      make(map[string]float64, len(m.Parts)),
	}
	for part, bytes := range m.Parts {
		d.Parts[part] = bytes - base.Parts[part]
	}
	return d
}

// PerNode returns the reading's values per node of a lab of the given
// nodes: the heap and each part in MiB, and the goroutines.
func (m Memory) PerNode(nodes int) []MemoryValue {
	n := float64(nodes)
	values := []MemoryValue{{m.Heap / n / mib, "heap-MiB-per-node"}}
	for _, part := range MemoryParts {
		values = append(values, MemoryValue{m.Parts[part] / n / mib, part + "-MiB-per-node"})
	}
	return append(values, MemoryValue{float64(m.Goroutines) / n, "goroutines-per-node"})
}

// partOf names the part of an allocation by its stack.
func partOf(stack []uintptr) string {
	frames := runtime.CallersFrames(stack)
	var funcs []string
	for {
		f, more := frames.Next()
		funcs = append(funcs, f.Function)
		if !more {
			return partOfFuncs(funcs)
		}
	}
}

// partOfFuncs names the part of an allocation whose stack runs the
// functions, innermost first. The innermost function of the OpenTelemetry
// SDK or of the module decides: the SDK makes the allocation the metrics',
// and a package of the module names its part. A stack with neither that
// runs through the DERP server is other's, and one through Tailscale's other
// libraries the lab's, the tsnet hosts'; any other falls to its innermost
// dependency that is no helper.
func partOfFuncs(funcs []string) string {
	dependency := ""
	derpServer, tailscale := false, false
	for _, fn := range funcs {
		pkg := funcPackage(fn)
		switch {
		case within(pkg, otelModule):
			return PartMetrics
		case strings.HasPrefix(pkg, nodeModule):
			return partWithin(moduleParts, strings.TrimPrefix(pkg, nodeModule))
		}
		derpServer = derpServer || within(pkg, derpServerPackage)
		tailscale = tailscale || within(pkg, "tailscale.com") || within(pkg, "github.com/tailscale")
		if dependency == "" && !helperPackage(pkg) {
			dependency = pkg
		}
	}
	switch {
	case derpServer:
		return PartOther
	case tailscale:
		return PartLab
	}
	return partWithin(dependencyParts, dependency)
}

// partWithin returns the part of the first prefix holding the package, and
// PartOther for none.
func partWithin(parts []prefixPart, pkg string) string {
	for _, p := range parts {
		if within(pkg, p.prefix) {
			return p.part
		}
	}
	return PartOther
}

// within reports whether the package is the prefix's or one below it.
func within(pkg, prefix string) bool {
	return pkg == prefix || strings.HasPrefix(pkg, prefix+"/")
}

// helperPackage reports whether a package only serves its callers, so that
// its frames name no dependency: the runtime, the standard library's
// internals and synchronization, and its containers, strings, formatting,
// and timers.
func helperPackage(pkg string) bool {
	switch pkg {
	case "", "bufio", "bytes", "errors", "fmt", "io", "maps", "reflect",
		"slices", "sort", "strconv", "strings", "time", "unique":
		return true
	}
	return within(pkg, "runtime") || within(pkg, "internal") || within(pkg, "sync")
}

// funcPackage returns the import path of the package of a function's full
// name.
func funcPackage(fn string) string {
	if i := strings.IndexByte(fn, '['); i >= 0 {
		fn = fn[:i]
	}
	slash := strings.LastIndexByte(fn, '/')
	if dot := strings.IndexByte(fn[slash+1:], '.'); dot >= 0 {
		return fn[:slash+1+dot]
	}
	return fn
}

// HeapWatch reads, inside a bubble, the live heap the last collection
// marked, without collecting: the heap the next collection's goal grows
// from, the sync.Pools' contents and the work in flight included.
type HeapWatch struct {
	// base is the heap each reading is less.
	base float64

	// mtx guards the window being read: its readings, their sum, and their
	// peak.
	mtx      sync.Mutex
	readings int
	sum      float64
	peak     float64
}

// LiveWindow is what a HeapWatch read over a window: its readings, and their
// mean and peak in bytes.
type LiveWindow struct {
	Readings   int
	Mean, Peak float64
}

// WatchHeap starts a watch that reads every interval of the bubble's clock,
// each reading less the baseline's heap, until the test ends.
func WatchHeap(t *testing.T, base Memory, every time.Duration) *HeapWatch {
	w := &HeapWatch{base: base.Heap}
	ctx := t.Context()
	var wg sync.WaitGroup
	wg.Go(func() {
		tick := time.NewTicker(every)
		defer tick.Stop()
		sample := []metrics.Sample{{Name: "/gc/heap/live:bytes"}}
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
			metrics.Read(sample)
			w.add(float64(sample[0].Value.Uint64()) - w.base)
		}
	})
	t.Cleanup(wg.Wait)
	return w
}

// add counts a reading in the window.
func (w *HeapWatch) add(live float64) {
	w.mtx.Lock()
	defer w.mtx.Unlock()
	if w.readings == 0 || live > w.peak {
		w.peak = live
	}
	w.readings++
	w.sum += live
}

// Window returns what the watch read since the previous Window, or since it
// started, and opens the next window.
func (w *HeapWatch) Window() LiveWindow {
	w.mtx.Lock()
	defer w.mtx.Unlock()
	out := LiveWindow{Readings: w.readings, Peak: w.peak}
	if w.readings > 0 {
		out.Mean = w.sum / float64(w.readings)
	}
	w.readings, w.sum, w.peak = 0, 0, 0
	return out
}

// PerNode returns the window's mean and peak in MiB per node of a lab of
// the given nodes.
func (lw LiveWindow) PerNode(nodes int) []MemoryValue {
	n := float64(nodes)
	return []MemoryValue{
		{lw.Mean / n / mib, "live-mean-MiB-per-node"},
		{lw.Peak / n / mib, "live-peak-MiB-per-node"},
	}
}
