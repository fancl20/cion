package testnetwork

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/scionproto/scion/pkg/addr"
	"tailscale.com/tsnet"

	"github.com/fancl20/cion/internal/services"
	"github.com/fancl20/cion/pkg/apps/wireguard"
	"github.com/fancl20/cion/pkg/core/webpki/webpkitest"
)

// The WireGuard memory benchmark's shapes and spans, in real time.
const (
	// wireguardMemoryAS is the first AS number of the benchmark's static
	// nodes; each scenario takes a block of its own.
	wireguardMemoryAS addr.AS = 0xff0000000700
	// wireguardMemoryHosts is how many host entries the hosts scenario
	// registers, half in each node's slice.
	wireguardMemoryHosts = 200
	// wireguardMemoryMesh bounds how long a mesh takes to raise every node's
	// devices: a publication retry and two directory refreshes.
	wireguardMemoryMesh = wireguard.PublishRetry + 2*wireguard.RefreshInterval
	// wireguardMemoryStream is how long the stream runs, and
	// wireguardMemoryRead when within it, and after it, the readings fall.
	wireguardMemoryStream = 20 * time.Second
	wireguardMemoryRead   = 15 * time.Second
	wireguardMemoryAfter  = 10 * time.Second
	// wireguardMemoryQuiet bounds how long a scenario's nodes take to wind
	// down once their cleanups return; wireguardMemorySteady readings
	// wireguardMemoryStep apart, none falling by more than
	// wireguardMemoryFall, find the heap settled.
	wireguardMemoryQuiet  = 30 * time.Second
	wireguardMemorySteady = 3
	wireguardMemoryStep   = 250 * time.Millisecond
	wireguardMemoryFall   = 256 << 10
)

// bootWireguardStar boots nodes on the static builder, a star around the
// first, each loading the WireGuard application alone on a pinned host port,
// their AS numbers from first on, and returns them once every node holds a
// mesh device for every other.
func bootWireguardStar(t *testing.T, first addr.AS, count int) []*Node {
	t.Helper()
	ias := make([]addr.IA, count)
	for i := range ias {
		ias[i] = addr.MustIAFrom(20, first+addr.AS(i))
	}
	var links [][2]addr.IA
	for _, ia := range ias[1:] {
		links = append(links, [2]addr.IA{ias[0], ia})
	}
	booted := bootTopology(t, webpkitest.New(t), staticTopology{
		core:  ias[0],
		nodes: ias,
		links: links,
		mutate: func(cfg *services.NodeConfig) {
			cfg.Applications = []string{"wireguard"}
			cfg.AppArguments.Wireguard.HostPort = pinnedHostPort(t, netip.MustParseAddrPort(cfg.Control).Addr())
		},
	})
	nodes := make([]*Node, count)
	for i, ia := range ias {
		nodes[i] = booted[ia].Node
	}
	PollFor(t, wireguardMemoryMesh, "every node's mesh devices", func() bool {
		for _, n := range nodes {
			if len(wireguardOf(n).MeshPeers()) != count-1 {
				return false
			}
		}
		return true
	})
	return nodes
}

// quietMemory waits for a real-time scenario's nodes to wind down once
// their cleanups return — their goroutines exit, and what timers still held
// of them goes within a quarter second — so that none of their memory counts
// against the next scenario's baseline. It waits for the process's
// goroutines to fall back to the given count and for the heap to stop
// falling over wireguardMemorySteady readings in a row, and returns the last
// reading.
func quietMemory(t *testing.T, goroutines int) Memory {
	t.Helper()
	deadline := time.Now().Add(wireguardMemoryQuiet)
	for runtime.NumGoroutine() > goroutines {
		if time.Now().After(deadline) {
			t.Fatalf("%d goroutines still run, want %d at most", runtime.NumGoroutine(), goroutines)
		}
		time.Sleep(30 * time.Millisecond)
	}
	m := ReadMemory()
	for steady := 0; steady < wireguardMemorySteady; {
		if time.Now().After(deadline) {
			t.Fatal("the heap still falls")
		}
		time.Sleep(wireguardMemoryStep)
		next := ReadMemory()
		steady++
		if m.Heap-next.Heap > wireguardMemoryFall {
			steady = 0
		}
		m = next
	}
	return m
}

// processCPU returns the CPU time the process has used, user and system.
func processCPU(t *testing.T) time.Duration {
	t.Helper()
	var usage syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &usage); err != nil {
		t.Fatal(err)
	}
	return time.Duration(usage.Utime.Nano() + usage.Stime.Nano())
}

// quietTailnetHost is tailnetHost without the client engine's log.
func quietTailnetHost(t *testing.T, name, controlURL, authKey string) *tsnet.Server {
	t.Helper()
	srv := &tsnet.Server{
		Hostname:   name,
		Dir:        filepath.Join(t.TempDir(), name),
		ControlURL: controlURL,
		AuthKey:    authKey,
		Logf:       func(string, ...any) {},
		UserLogf:   func(string, ...any) {},
	}
	t.Cleanup(func() { _ = srv.Close() })
	return srv
}

// TestBenchMemoryWireguard benchmarks the WireGuard application's memory,
// read per node after two collections against a reading before each
// scenario boots. Meshes of two, four, and eight nodes on the static builder
// are read once every node holds a device for every other, beside its host
// device. The two-node mesh is read before and after wireguardMemoryHosts
// host entries reach the core's registry and both nodes program them, and
// reports the growth per host on each node. TestCoordinationJoin's two nodes,
// with a tsnet host on each, are read idle, during a stream between the
// hosts, and after it, and report the lab's MiB per tsnet host, what the
// stream carried, and the process's CPU seconds per GiB it carried.
func TestBenchMemoryWireguard(t *testing.T) {
	requireBench(t)
	skipUnderRace(t)
	ProfileMemory(t)
	// A scenario's subtest runs on a goroutine of its own beside this one.
	idle := runtime.NumGoroutine() + 1
	for i, count := range []int{2, 4, 8} {
		t.Run(fmt.Sprintf("mesh-%d", count), func(t *testing.T) {
			base := quietMemory(t, idle)
			bootWireguardStar(t, wireguardMemoryAS+addr.AS(16*i), count)
			reportMemory(t, fmt.Sprintf("MemoryWireguard/load=mesh/nodes=%d", count), count,
				ReadMemory().Less(base), benchValue{float64(count), "devices-per-node"})
		})
	}
	t.Run("hosts", func(t *testing.T) {
		base := quietMemory(t, idle)
		nodes := bootWireguardStar(t, wireguardMemoryAS+0x40, 2)
		before := ReadMemory().Less(base)
		for _, n := range nodes {
			slice := assignedSlice(t, n)
			for i := range wireguardMemoryHosts / len(nodes) {
				var key wireguard.PublicKey
				_, _ = rand.Read(key[:])
				registerHost(t, nodes[0], wireguard.HostEntry{
					PublicKey: key, Addr: sliceHostAddr(slice, byte(10+i)), IA: n.app.IA(), Note: "bench"})
			}
		}
		PollFor(t, 2*wireguard.RefreshInterval, "both nodes' host peers", func() bool {
			for _, n := range nodes {
				if len(wireguardOf(n).HostPeers()) != wireguardMemoryHosts/len(nodes) {
					return false
				}
			}
			return true
		})
		after := ReadMemory().Less(base)
		perHost := func(v float64) float64 { return v / wireguardMemoryHosts / float64(len(nodes)) }
		reportMemory(t, "MemoryWireguard/load=hosts", len(nodes), after,
			benchValue{perHost(after.Heap-before.Heap) / 1024, "heap-KiB-per-host"},
			benchValue{perHost(after.Parts[PartWireGuard]-before.Parts[PartWireGuard]) / 1024, "wireguard-KiB-per-host"},
			benchValue{perHost(float64(after.Goroutines - before.Goroutines)), "goroutines-per-host"})
	})
	t.Run("stream", func(t *testing.T) {
		base := quietMemory(t, idle)
		place := placeCoordination(t)
		a := coordCore(t, packageWebPKI, HostSlot(t), place, nil)
		b := coordLeaf(t, packageWebPKI, HostSlot(t), a, place, nil)
		Poll(t, "the leaf reaches the core", func() bool { return pingFrom(t.Context(), b, a.app.IA(), a.host) })
		Poll(t, "the core reaches the leaf", func() bool { return pingFrom(t.Context(), a, b.app.IA(), b.host) })
		Poll(t, "the core's registry holding B's entry", func() bool { return holdsHostEndpoint(t, a, b.app.IA()) })
		hostA := quietTailnetHost(t, "host-a", place.controlURL, labKey(a.app.IA()))
		ipA := hostUp(t, hostA)[0]
		hostB := quietTailnetHost(t, "host-b", place.controlURL, labKey(b.app.IA()))
		ipB := hostUp(t, hostB)[0]
		Poll(t, "both host devices programmed", func() bool {
			return len(wireguardOf(a).HostPeers()) == 1 && len(wireguardOf(b).HostPeers()) == 1
		})
		warmSession(t, hostA, ipB)
		warmSession(t, hostB, ipA)
		perHost := func(m Memory) benchValue { return benchValue{m.Parts[PartLab] / 2 / mib, "lab-MiB-per-host"} }
		idle := ReadMemory().Less(base)
		reportMemory(t, "MemoryWireguard/load=stream/phase=idle", 2, idle, perHost(idle))

		ln, err := hostB.Listen("tcp", fmt.Sprintf("%s:0", ipB))
		if err != nil {
			t.Fatalf("the receiving host's listener: %v", err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		received := make(chan int64, 1)
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				received <- 0
				return
			}
			defer func() { _ = conn.Close() }()
			n, _ := io.Copy(io.Discard, conn)
			received <- n
		}()
		ctx, cancel := context.WithTimeout(t.Context(), TestTimeout)
		defer cancel()
		var conn net.Conn
		PollErr(t, "the sending host's dial through the tunnel", func() error {
			conn, err = hostA.Dial(ctx, "tcp", ln.Addr().String())
			return err
		})
		cpu := processCPU(t)
		start := time.Now()
		sent := make(chan struct{})
		go func() {
			defer close(sent)
			defer func() { _ = conn.Close() }()
			buf := make([]byte, 32<<10)
			for time.Since(start) < wireguardMemoryStream {
				if _, err := conn.Write(buf); err != nil {
					return
				}
			}
		}()
		time.Sleep(wireguardMemoryRead)
		streaming := ReadMemory().Less(base)
		reportMemory(t, "MemoryWireguard/load=stream/phase=streaming", 2, streaming, perHost(streaming))
		<-sent
		cpu = processCPU(t) - cpu
		elapsed := time.Since(start)
		bytes := float64(<-received)
		time.Sleep(wireguardMemoryAfter)
		after := ReadMemory().Less(base)
		reportMemory(t, "MemoryWireguard/load=stream/phase=after", 2, after, perHost(after),
			benchValue{bytes * 8 / elapsed.Seconds() / 1e6, "carried-Mbps"},
			benchValue{cpu.Seconds() / (bytes / (1 << 30)), "cpu-s-per-GiB"})
	})
}
