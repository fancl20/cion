package wireguard

import (
	"context"
	"crypto/x509"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/fancl20/cion/pkg/core/trust/trusttest"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/scionproto/scion/pkg/addr"
	"golang.zx2c4.com/wireguard/device"

	"github.com/fancl20/cion/pkg/core/trust"
	"github.com/fancl20/cion/pkg/libs/bus"
	"github.com/fancl20/cion/pkg/libs/scion"
	"github.com/fancl20/cion/pkg/modules/links"
	"github.com/fancl20/cion/pkg/modules/pathdb"
	"github.com/fancl20/cion/pkg/modules/trustdb"
	"github.com/fancl20/cion/pkg/modules/trustdb/impl/bbolt"
)

// recordingDirectory records publications and serves a directory it holds,
// assigning slices the store's way — first free /24 by address order, kept
// per ISD-AS — with answer as the override the bad-assignment test sets.
type recordingDirectory struct {
	published chan Entry
	entries   []Entry
	answer    netip.Prefix
}

func (d *recordingDirectory) Publish(_ context.Context, entry Entry) (Entry, error) {
	subnet, err := AssignSlice(entry.IA, d.entries)
	if err != nil {
		return Entry{}, err
	}
	if d.answer.IsValid() {
		subnet = d.answer
	}
	claim := entry
	entry.Overlay = subnet
	for i := range d.entries {
		if d.entries[i].IA.Equal(entry.IA) {
			d.entries[i] = entry
			d.record(claim)
			return entry, nil
		}
	}
	d.entries = append(d.entries, entry)
	d.record(claim)
	return entry, nil
}

// record hands the published claim — no slice in it — to the test.
func (d *recordingDirectory) record(entry Entry) {
	select {
	case d.published <- entry:
	default:
	}
}

func (d *recordingDirectory) PublishHost(context.Context, HostEntry) error {
	return nil
}

func (d *recordingDirectory) DeleteHost(context.Context, PublicKey) error {
	return nil
}

func (d *recordingDirectory) List(context.Context) (Directory, error) {
	return Directory{Nodes: d.entries}, nil
}

func (d *recordingDirectory) Close() error { return nil }

// stallingDirectory holds every publication until released — a
// publication in flight when the stop comes — signals the first one's
// arrival, and records its close.
type stallingDirectory struct {
	recordingDirectory
	arrived chan struct{}
	arrive  sync.Once
	release chan struct{}
	closed  atomic.Bool
}

func (d *stallingDirectory) Publish(ctx context.Context, entry Entry) (Entry, error) {
	d.arrive.Do(func() { close(d.arrived) })
	<-d.release
	return d.recordingDirectory.Publish(ctx, entry)
}

func (d *stallingDirectory) Close() error {
	d.closed.Store(true)
	return nil
}

// flippableTrustDB serves no chains until it serves one: a founded ISD's
// trust database, its TRC pinned, whose chains of the node the publish loop
// reads while the test flips them.
type flippableTrustDB struct {
	trustdb.DB
	founder *trusttest.Founder
	ia      addr.IA

	mtx   sync.Mutex
	chain [][]*x509.Certificate
}

// newFlippableTrustDB founds ia's ISD in a fresh trust database that serves
// no chain yet.
func newFlippableTrustDB(t *testing.T, ia addr.IA) *flippableTrustDB {
	t.Helper()
	db, err := bbolt.New(filepath.Join(t.TempDir(), "trust.db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	founder := trusttest.NewFounder(t, db, addr.MustIAFrom(ia.ISD(), 0xff0000000001))
	return &flippableTrustDB{DB: db, founder: founder, ia: ia}
}

func (d *flippableTrustDB) Chains(context.Context, trustdb.ChainQuery) ([][]*x509.Certificate, error) {
	d.mtx.Lock()
	defer d.mtx.Unlock()
	return d.chain, nil
}

// enroll produces the node's chain: one the founder issued.
func (d *flippableTrustDB) enroll(t *testing.T) {
	t.Helper()
	_, chain := d.founder.Enroll(t, d.ia)
	d.mtx.Lock()
	defer d.mtx.Unlock()
	d.chain = [][]*x509.Certificate{chain}
}

// recordingRegs records the service registrations the application makes.
type recordingRegs struct {
	mtx  sync.Mutex
	live map[addr.SVC]uint16
}

func (r *recordingRegs) register(svc addr.SVC, port uint16) error {
	r.mtx.Lock()
	defer r.mtx.Unlock()
	if r.live == nil {
		r.live = make(map[addr.SVC]uint16)
	}
	r.live[svc] = port
	return nil
}

func (r *recordingRegs) unregister(svc addr.SVC, port uint16) error {
	r.mtx.Lock()
	defer r.mtx.Unlock()
	if r.live[svc] == port {
		delete(r.live, svc)
	}
	return nil
}

func (r *recordingRegs) registered(svc addr.SVC) (uint16, bool) {
	r.mtx.Lock()
	defer r.mtx.Unlock()
	port, ok := r.live[svc]
	return port, ok
}

// testHost is a loopback host no other package's tests bind, for the shared
// host sockets the episodes bind.
var testHost = netip.MustParseAddr("127.0.0.128")

// hostConnOn binds the shared host-facing socket on an ephemeral port of the
// host, as the node binds it before the application assembles; the
// episode's end closes it where the application did not.
func hostConnOn(t *testing.T, host netip.Addr) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(host, 0)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// newTestWireguard assembles an application around throwaway sockets: a SCION conn
// submitting to a sink, the shared host port on an ephemeral one, and the
// core's store-side directory. The mutations edit the configuration before
// the assembly.
func newTestWireguard(
	t *testing.T, ia addr.IA, db *flippableTrustDB, mutate ...func(*Config),
) (*App, *recordingDirectory) {
	t.Helper()
	internal, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = internal.Close() })
	provider := &scion.PathProvider{IA: ia, DB: &memDB{}}
	directory := &recordingDirectory{published: make(chan Entry, 16)}
	regs := &recordingRegs{}
	linkState := new(bus.Topic[bus.LinkState])
	linkState.Publish(bus.NewLinkState(bus.Link{
		Entry: links.Link{IfID: 1, NeighborIA: addr.MustIAFrom(20, 2)},
	}))
	self := new(bus.Topic[bus.SelfState])
	self.Publish(bus.SelfState{Host: testHost})
	cfg := Config{
		IA:       ia,
		HostConn: hostConnOn(t, testHost),
		Self:     self,
		Tailnet:  new(bus.Topic[bus.TailnetState]),
		StateDir: t.TempDir(),
		Paths:    provider,
		Engine:   trust.NewEngine(ia, nil, &trust.NetworkProvider{DB: db}, trusttest.Unchecked{}),
		Store:    directory,
		NewConn: func() (*scion.Conn, error) {
			return scion.NewConn(scion.ConnConfig{
				IA:           ia,
				Bind:         "127.0.0.1:0",
				InternalAddr: internal.LocalAddr().String(),
				MACKey:       testMACKey,
				Links:        linkState,
			})
		},
		RegisterSvc:     regs.register,
		UnregisterSvc:   regs.unregister,
		PublishInterval: time.Hour,
		PublishRetry:    20 * time.Millisecond,
		RefreshInterval: time.Hour,
	}
	for _, m := range mutate {
		m(&cfg)
	}
	a, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// The deregistration check registers before Close so it runs after it.
	t.Cleanup(func() {
		if port, ok := regs.registered(SvcWireguard); ok {
			t.Errorf("the mesh service registration for port %d outlived Close", port)
		}
		if port, ok := regs.registered(SvcHostRelay); ok {
			t.Errorf("the relay service registration for port %d outlived Close", port)
		}
		if port, ok := regs.registered(SvcDirectory); ok {
			t.Errorf("the directory service registration for port %d outlived Close", port)
		}
	})
	t.Cleanup(a.Close)
	if _, ok := regs.registered(SvcWireguard); !ok {
		t.Error("the mesh socket was not registered under the wireguard service")
	}
	if port, ok := regs.registered(SvcHostRelay); !ok || port != a.relay.conn.LocalPort() {
		t.Error("the relay socket was not registered under the host relay service")
	}
	if _, ok := regs.registered(SvcDirectory); cfg.Store != nil && !ok {
		t.Error("the core's directory socket was not registered under the directory service")
	}
	return a, directory
}

// TestWireguardPublishesOnceEnrolled checks the publication cadence: the loop
// retries while enrollment has produced no chain, publishes once one exists
// — claiming no slice — and holds the answered assignment as the node's.
func TestWireguardPublishesOnceEnrolled(t *testing.T) {
	ia := addr.MustIAFrom(20, 0xff0000000211)
	db := newFlippableTrustDB(t, ia)
	a, directory := newTestWireguard(t, ia, db)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.runPublish(ctx)

	select {
	case <-directory.published:
		t.Fatal("published without a certificate chain")
	case <-time.After(100 * time.Millisecond):
	}

	// Enrollment produces the node's chain; the retrying loop publishes.
	db.enroll(t)
	select {
	case entry := <-directory.published:
		if !entry.IA.Equal(ia) {
			t.Errorf("published entry for %s, want %s", entry.IA, ia)
		}
		if entry.Overlay.IsValid() {
			t.Errorf("the publication claimed the slice %s, want none", entry.Overlay)
		}
		if entry.PublicKey == (PublicKey{}) {
			t.Error("published no public key")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("publication never happened after enrollment")
	}
	// The answer is the node's slice, and every wait returns it.
	answer, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	subnet, err := a.Subnet(answer)
	if err != nil {
		t.Fatalf("the assignment never arrived: %v", err)
	}
	if want := "100.64.0.0/24"; subnet.String() != want {
		t.Errorf("assigned slice = %s, want the first free %s", subnet, want)
	}
}

// TestWireguardEntryFollowsPublishedHost checks the entry's host-facing
// endpoint: it prefers the host of the node's own state at each publication
// — the host the node's peers see it at once one is named — falls back to
// the bind host a concrete bind names when the state names none, and holds
// the publication under a wildcard bind that names neither, the cadence
// retrying.
func TestWireguardEntryFollowsPublishedHost(t *testing.T) {
	ia := addr.MustIAFrom(20, 0xff0000000213)
	db := newFlippableTrustDB(t, ia)
	db.enroll(t)
	self := new(bus.Topic[bus.SelfState])
	store := func(host netip.Addr) { self.Publish(bus.SelfState{Host: host}) }
	store(netip.Addr{}) // no peer sees the node yet, the founding core's name unresolved

	// A concrete bind publishes itself while the state names none.
	a, directory := newTestWireguard(t, ia, db, func(c *Config) {
		c.Self = self
	})
	directory.answer = netip.MustParsePrefix("100.64.1.0/24")
	if err := a.publish(context.Background()); err != nil {
		t.Fatalf("publishing the bind host: %v", err)
	}
	select {
	case entry := <-directory.published:
		if want := netip.AddrPortFrom(testHost, a.HostPort()); entry.HostEndpoint != want {
			t.Errorf("the unresolved entry's endpoint = %v, want the bind host %v",
				entry.HostEndpoint, want)
		}
	default:
		t.Fatal("the bind host never published")
	}

	// The state's host outranks the bind at the next publication.
	seen := netip.MustParseAddr("203.0.113.7")
	store(seen)
	if err := a.publish(context.Background()); err != nil {
		t.Fatalf("publishing the state's host: %v", err)
	}
	select {
	case entry := <-directory.published:
		if want := netip.AddrPortFrom(seen, a.HostPort()); entry.HostEndpoint != want {
			t.Errorf("the entry's endpoint = %v, want the state's host at the shared port %v",
				entry.HostEndpoint, want)
		}
	default:
		t.Fatal("the state's host never published")
	}

	// A wildcard bind naming neither holds the publication.
	wild, wildDir := newTestWireguard(t, ia, db, func(c *Config) {
		c.Self = self
		c.HostConn = hostConnOn(t, netip.MustParseAddr("0.0.0.0"))
	})
	store(netip.Addr{})
	if err := wild.publish(context.Background()); err == nil {
		t.Error("a publication with neither a resolved nor a bound host succeeded")
	}
	select {
	case <-wildDir.published:
		t.Fatal("published an entry with neither a resolved nor a bound host")
	default:
	}
}

// TestWireguardPublishesOnSelfEvents checks the publication's wake: a
// change of the node's own state publishes the entry at once, the hour-long
// cadence notwithstanding, with the state's new host.
func TestWireguardPublishesOnSelfEvents(t *testing.T) {
	ia := addr.MustIAFrom(20, 0xff0000000214)
	db := newFlippableTrustDB(t, ia)
	db.enroll(t)
	a, directory := newTestWireguard(t, ia, db)
	ctx := t.Context()
	go a.runPublish(ctx)
	select {
	case <-directory.published:
	case <-time.After(5 * time.Second):
		t.Fatal("the first publication never happened")
	}

	seen := netip.MustParseAddr("203.0.113.9")
	a.cfg.Self.Publish(bus.SelfState{Host: seen})
	select {
	case entry := <-directory.published:
		if want := netip.AddrPortFrom(seen, a.HostPort()); entry.HostEndpoint != want {
			t.Errorf("the republished endpoint = %v, want %v", entry.HostEndpoint, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the state's change published nothing")
	}
}

// TestWireguardRefusesBadAssignment checks the answer's fail-fast check: an
// assignment that is not a /24 of the tailnet range never becomes the node's
// slice — the publication retries instead, the core's bug surfacing at the
// seam nearest it.
func TestWireguardRefusesBadAssignment(t *testing.T) {
	ia := addr.MustIAFrom(20, 0xff0000000212)
	db := newFlippableTrustDB(t, ia)
	a, directory := newTestWireguard(t, ia, db)
	directory.answer = netip.MustParsePrefix("10.0.0.0/24")
	db.enroll(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.runPublish(ctx)

	wait, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if _, err := a.Subnet(wait); err == nil {
		t.Error("an assignment outside the tailnet range became the node's slice")
	}
}

// TestWireguardAppliesDirectoryDiff checks the mesh device lifecycle: new peers
// gain a device, departed peers lose theirs and their router entries.
func TestWireguardAppliesDirectoryDiff(t *testing.T) {
	ia := addr.MustIAFrom(20, 0xff0000000221)
	peer1 := addr.MustIAFrom(20, 0xff0000000231)
	peer2 := addr.MustIAFrom(20, 0xff0000000232)
	a, _ := newTestWireguard(t, ia, newFlippableTrustDB(t, ia))

	entry := func(peer addr.IA, subnet string) Entry {
		return Entry{
			IA:        peer,
			PublicKey: mustPubKey(byte(peer.AS())),
			Overlay:   netip.MustParsePrefix(subnet),
		}
	}
	e1 := entry(peer1, "100.64.11.0/24")
	e2 := entry(peer2, "100.64.12.0/24")

	a.applyDirectory(t.Context(), Directory{Nodes: []Entry{e1}})
	if len(a.meshPeers) != 1 || a.meshPeers[peer1] == nil {
		t.Fatalf("peers after the first directory = %v, want %s", a.meshPeers, peer1)
	}
	a.applyDirectory(t.Context(), Directory{Nodes: []Entry{e1, e2}})
	if len(a.meshPeers) != 2 {
		t.Fatalf("peers after the second directory = %d, want 2", len(a.meshPeers))
	}
	a.applyDirectory(t.Context(), Directory{Nodes: []Entry{e2}})
	if len(a.meshPeers) != 1 || a.meshPeers[peer2] == nil {
		t.Fatalf("departed peer kept its device: %v", a.meshPeers)
	}

	// The router table follows: the surviving peer's slice and its range of
	// the network route to its device — the departed peer's gone — and its
	// device admits both. (Packet delivery itself the router tests cover; a
	// live device's reader would consume anything routed here before a test
	// could observe it.)
	survivor := a.meshPeers[peer2]
	if len(a.router.nets) != 2 {
		t.Fatalf("router holds %d mesh routes, want the survivor's two", len(a.router.nets))
	}
	for i, want := range []netip.Prefix{e2.Overlay, Range(peer2)} {
		if got := a.router.nets[i].prefix; got != want {
			t.Errorf("mesh route %d = %s, want the survivor's %s", i, got, want)
		}
		if a.router.nets[i].dst != survivor.pipe {
			t.Errorf("mesh route %d does not point at the survivor's device", i)
		}
	}
	wantIPs := []string{e2.Overlay.String(), Range(peer2).String()}
	if got := devicePeers(t, survivor.dev)[e2.PublicKey.String()].AllowedIPs; !slices.Equal(got, wantIPs) {
		t.Errorf("the survivor's allowed IPs = %v, want %v", got, wantIPs)
	}
}

// TestWireguardWarmsMeshLeases checks the warm-up of the mesh peers' leases:
// it reads each peer's lease without use, so each lookup it starts serves
// what it holds, never waiting, and nothing is requested measured.
func TestWireguardWarmsMeshLeases(t *testing.T) {
	ia := addr.MustIAFrom(20, 0xff0000000221)
	peer1 := addr.MustIAFrom(20, 0xff0000000231)
	peer2 := addr.MustIAFrom(20, 0xff0000000232)
	var asked []addr.IA
	requests := new(bus.Topic[bus.PathRequests])
	a := &App{
		cfg: Config{Paths: &scion.PathProvider{
			IA: ia,
			DB: &memDB{segs: []*pathdb.Segment{upSegmentAt(t, time.Now(), peer1, ia)}},
			Lookup: func(ctx context.Context, dst addr.IA) []*pathdb.Segment {
				if ctx.Err() == nil {
					t.Errorf("the warm-up's lookup of %s may wait", dst)
				}
				asked = append(asked, dst)
				return nil
			},
			Requests: requests,
		}},
		meshPeers: map[addr.IA]*meshPeer{peer1: nil, peer2: nil},
	}
	a.warmMeshPaths()
	slices.Sort(asked)
	if want := []addr.IA{peer1, peer2}; !slices.Equal(asked, want) {
		t.Errorf("the warm-up looked up %v, want every peer %v", asked, want)
	}
	if got := slices.Collect(requests.Latest().All()); len(got) != 0 {
		t.Errorf("the warm-up requested %d paths measured, want none", len(got))
	}
}

// devicePeer is one peer a device's configuration reads back.
type devicePeer struct {
	Endpoint   string
	Handshaken bool
	AllowedIPs []string
}

// devicePeers reads a device's peers back from its configuration, keyed by
// their public keys in hexadecimal.
func devicePeers(t *testing.T, dev *device.Device) map[string]devicePeer {
	t.Helper()
	ipc, err := dev.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	peers := make(map[string]devicePeer)
	var key string
	for line := range strings.Lines(ipc) {
		name, value, _ := strings.Cut(strings.TrimSuffix(line, "\n"), "=")
		if name == "public_key" {
			key = value
			peers[key] = devicePeer{}
			continue
		}
		if key == "" {
			continue
		}
		peer := peers[key]
		switch name {
		case "endpoint":
			peer.Endpoint = value
		case "last_handshake_time_sec":
			peer.Handshaken = value != "0"
		case "allowed_ip":
			peer.AllowedIPs = append(peer.AllowedIPs, value)
		}
		peers[key] = peer
	}
	return peers
}

// TestWireguardAppliesHostEntries checks the host device's diff: every host
// entry the directory holds gains its /32 and its address of the network on
// the one host device — a foreign-owned one too, for every node serves every
// host — and a departed key loses them, while the router forwards to the
// owned hosts alone under both addresses and the snapshot lists them.
func TestWireguardAppliesHostEntries(t *testing.T) {
	ia := addr.MustIAFrom(20, 0xff0000000221)
	other := addr.MustIAFrom(20, 0xff0000000233)
	a, _ := newTestWireguard(t, ia, newFlippableTrustDB(t, ia))

	owned := func(key byte, addr string) HostEntry {
		return HostEntry{
			PublicKey: mustPubKey(key),
			Addr:      netip.MustParseAddr(addr),
			IA:        ia,
		}
	}
	foreign := HostEntry{
		PublicKey: mustPubKey(0x99),
		Addr:      netip.MustParseAddr("100.64.33.7"),
		IA:        other,
	}
	h1 := owned(1, "100.64.1.2")
	h2 := owned(2, "100.64.1.3")

	// view is what the application holds after a directory: the host
	// device's peers by key, the addresses the router forwards to the host
	// device, and the snapshot's keys.
	type view struct {
		Device    map[string]devicePeer
		Forwarded []string
		Snapshot  []string
	}
	current := func() view {
		v := view{Device: devicePeers(t, a.hosts.dev)}
		if a.router.hostPipe != a.hosts.pipe {
			t.Error("the router's host device is not the application's")
		}
		for ip, owned := range a.router.hosts {
			if owned {
				v.Forwarded = append(v.Forwarded, ip.String())
			}
		}
		for _, host := range a.HostPeers() {
			v.Snapshot = append(v.Snapshot, host.PublicKey.String())
		}
		slices.Sort(v.Forwarded)
		slices.Sort(v.Snapshot)
		return v
	}
	// forwarded lists the addresses the router forwards for the hosts: each
	// one's tailnet address and its address of the network, sorted.
	forwarded := func(hosts ...HostEntry) []string {
		var out []string
		for _, h := range hosts {
			out = append(out, h.Addr.String(), Address(h.IA, h.Addr).String())
		}
		slices.Sort(out)
		return out
	}
	peerOf := func(h HostEntry) devicePeer {
		return devicePeer{AllowedIPs: []string{
			netip.PrefixFrom(h.Addr, 32).String(),
			netip.PrefixFrom(Address(h.IA, h.Addr), 128).String(),
		}}
	}

	for _, step := range []struct {
		name  string
		hosts []HostEntry
		want  view
	}{{
		name:  "a foreign-owned entry",
		hosts: []HostEntry{foreign},
		want: view{
			Device: map[string]devicePeer{foreign.PublicKey.String(): peerOf(foreign)},
		},
	}, {
		name:  "an owned entry beside it",
		hosts: []HostEntry{h1, foreign},
		want: view{
			Device: map[string]devicePeer{
				foreign.PublicKey.String(): peerOf(foreign),
				h1.PublicKey.String():      peerOf(h1),
			},
			Forwarded: forwarded(h1),
			Snapshot:  []string{h1.PublicKey.String()},
		},
	}, {
		name:  "a second owned entry, the foreign departed",
		hosts: []HostEntry{h1, h2},
		want: view{
			Device: map[string]devicePeer{
				h1.PublicKey.String(): peerOf(h1),
				h2.PublicKey.String(): peerOf(h2),
			},
			Forwarded: forwarded(h1, h2),
			Snapshot:  []string{h1.PublicKey.String(), h2.PublicKey.String()},
		},
	}, {
		name:  "the first owned departed",
		hosts: []HostEntry{h2},
		want: view{
			Device:    map[string]devicePeer{h2.PublicKey.String(): peerOf(h2)},
			Forwarded: forwarded(h2),
			Snapshot:  []string{h2.PublicKey.String()},
		},
	}} {
		a.applyDirectory(t.Context(), Directory{Hosts: step.hosts})
		if diff := cmp.Diff(step.want, current()); diff != "" {
			t.Errorf("after %s (-want +got):\n%s", step.name, diff)
		}
	}
}

// TestWireguardPublishesTheTailnetView checks the tailnet topic: an applied
// directory publishes its node and host entries, sorted, before any slice;
// the same entries in another order, or with a change the view does not
// carry, publish nothing; the slice's assignment publishes it beside the
// entries, and a later answer nothing; and a directory that changes an
// entry publishes the new entries with the slice kept.
func TestWireguardPublishesTheTailnetView(t *testing.T) {
	ia := addr.MustIAFrom(20, 0xff0000000261)
	peer := addr.MustIAFrom(20, 0xff0000000262)
	db := newFlippableTrustDB(t, ia)
	db.enroll(t)
	a, _ := newTestWireguard(t, ia, db)
	views := a.cfg.Tailnet.Subscribe(t.Context())
	next := func() (bus.TailnetState, bool) {
		select {
		case v := <-views:
			return v, true
		default:
			return bus.TailnetState{}, false
		}
	}
	diff := func(want, got bus.TailnetState) string {
		return cmp.Diff(want, got,
			cmpopts.EquateComparable(netip.Prefix{}, netip.Addr{}, netip.AddrPort{}))
	}

	own := Entry{IA: ia, PublicKey: a.PublicKey(), Overlay: netip.MustParsePrefix("100.64.0.0/24"),
		HostEndpoint: netip.AddrPortFrom(testHost, a.HostPort())}
	other := Entry{IA: peer, PublicKey: mustPubKey(0x62), Overlay: netip.MustParsePrefix("100.64.1.0/24"),
		HostEndpoint: netip.MustParseAddrPort("192.0.2.62:51820")}
	owned := HostEntry{PublicKey: mustPubKey(0x0a), Addr: netip.MustParseAddr("100.64.0.10"), IA: ia}
	foreign := HostEntry{PublicKey: mustPubKey(0x0b), Addr: netip.MustParseAddr("100.64.1.11"), IA: peer}
	nodeOf := func(e Entry) bus.TailnetNode {
		return bus.TailnetNode{IA: e.IA, PublicKey: e.PublicKey, Slice: e.Overlay, HostEndpoint: e.HostEndpoint}
	}
	hostOf := func(h HostEntry) bus.TailnetHost {
		return bus.TailnetHost{PublicKey: h.PublicKey, Addr: h.Addr, IA: h.IA}
	}

	a.applyDirectory(t.Context(), Directory{Nodes: []Entry{other, own}, Hosts: []HostEntry{foreign, owned}})
	want := bus.TailnetState{
		Nodes: []bus.TailnetNode{nodeOf(own), nodeOf(other)},
		Hosts: []bus.TailnetHost{hostOf(owned), hostOf(foreign)},
	}
	if got, ok := next(); !ok {
		t.Fatal("the first directory published nothing")
	} else if d := diff(want, got); d != "" {
		t.Errorf("the first directory's view (-want +got):\n%s", d)
	}

	noted := owned
	noted.Note, noted.Hostname, noted.MachineKey = "approved", "laptop", mustPubKey(0x77)
	a.applyDirectory(t.Context(), Directory{Nodes: []Entry{own, other}, Hosts: []HostEntry{noted, foreign}})
	if got, ok := next(); ok {
		t.Errorf("a directory changing nothing the view carries published %+v", got)
	}

	if err := a.publish(t.Context()); err != nil {
		t.Fatalf("publishing the node's entry: %v", err)
	}
	want.Slice = netip.MustParsePrefix("100.64.0.0/24")
	if got, ok := next(); !ok {
		t.Fatal("the slice's assignment published nothing")
	} else if d := diff(want, got); d != "" {
		t.Errorf("the assignment's view (-want +got):\n%s", d)
	}
	if err := a.publish(t.Context()); err != nil {
		t.Fatalf("republishing the node's entry: %v", err)
	}
	if got, ok := next(); ok {
		t.Errorf("a republication's answer published %+v", got)
	}

	moved := other
	moved.HostEndpoint = netip.MustParseAddrPort("192.0.2.63:51820")
	a.applyDirectory(t.Context(), Directory{Nodes: []Entry{own, moved}, Hosts: []HostEntry{owned}})
	want.Nodes = []bus.TailnetNode{nodeOf(own), nodeOf(moved)}
	want.Hosts = []bus.TailnetHost{hostOf(owned)}
	if got, ok := next(); !ok {
		t.Fatal("a directory changing the entries published nothing")
	} else if d := diff(want, got); d != "" {
		t.Errorf("the changed directory's view (-want +got):\n%s", d)
	}
	if d := diff(want, a.cfg.Tailnet.Latest()); d != "" {
		t.Errorf("the topic's last view (-want +got):\n%s", d)
	}
}

// TestWireguardRunJoinsItsLoops checks the stop: once its context is
// canceled, Run returns only after its loops have — a publication in flight
// held to its end, a mesh peer's drain, the relay presence blocked in Recv
// against a relay that sends nothing, the sockets' readers, the directory
// service — and it releases nothing New bound or took but the directory
// socket its service closed. Close then releases the rest: the store, the
// relay socket, and the host port, which binds again at once.
func TestWireguardRunJoinsItsLoops(t *testing.T) {
	ia := addr.MustIAFrom(20, 0xff0000000251)
	db := newFlippableTrustDB(t, ia)
	db.enroll(t)
	store := &stallingDirectory{arrived: make(chan struct{}), release: make(chan struct{})}
	release := sync.OnceFunc(func() { close(store.release) })
	relay := newSilentRelay(t)
	a, _ := newTestWireguard(t, ia, db, func(cfg *Config) {
		cfg.Store = store
		cfg.DERP = relay
	})
	t.Cleanup(release)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	returned := make(chan error, 1)
	go func() { returned <- a.Run(ctx) }()

	// A sync pass's diff raises the peer's device and its drain.
	a.applyDirectory(ctx, Directory{Nodes: []Entry{{
		IA:        addr.MustIAFrom(20, 0xff0000000252),
		PublicKey: mustPubKey(0x52),
		Overlay:   netip.MustParsePrefix("100.64.52.0/24"),
	}}})
	if len(a.MeshPeers()) != 1 {
		t.Fatal("the peer's mesh device did not come up")
	}
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	bound := time.After(10 * time.Second)
	for !relayConnected(a.bridge) {
		select {
		case <-tick.C:
		case <-bound:
			t.Fatal("the relay presence never connected")
		}
	}
	select {
	case <-store.arrived:
	case <-bound:
		t.Fatal("no publication reached the store")
	}

	cancel()
	select {
	case err := <-returned:
		t.Fatalf("Run returned (%v) while a publication was in flight", err)
	case <-time.After(100 * time.Millisecond):
	}
	release()
	select {
	case err := <-returned:
		if err != nil {
			t.Errorf("Run = %v, want nil", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return once its loops could")
	}
	if relayConnected(a.bridge) {
		t.Error("the relay presence held its connection after Run returned")
	}
	for name, done := range map[string]chan struct{}{
		"mesh": a.mesh.done, "host": a.host.done,
	} {
		select {
		case <-done:
		default:
			t.Errorf("the %s socket's reader outlived Run", name)
		}
	}
	assertReadsClosed(t, "the directory socket after Run", a.dirServe)
	hostAddr := net.UDPAddrFromAddrPort(netip.AddrPortFrom(testHost, a.HostPort()))
	if held, err := net.ListenUDP("udp", hostAddr); err == nil {
		_ = held.Close()
		t.Error("Run released the host port New took")
	}
	if store.closed.Load() {
		t.Error("Run closed the store its borrower serves from")
	}

	a.Close()
	held, err := net.ListenUDP("udp", hostAddr)
	if err != nil {
		t.Fatalf("binding the host port after Close: %v", err)
	}
	_ = held.Close()
	assertReadsClosed(t, "the relay socket after Close", a.relay.conn)
	if !store.closed.Load() {
		t.Error("Close left the store open")
	}
}

// TestWireguardClosesTheDirectoryClientConn checks every other node's
// directory client: Close closes the SCION conn beneath its transport, Run
// or no Run.
func TestWireguardClosesTheDirectoryClientConn(t *testing.T) {
	ia := addr.MustIAFrom(20, 0xff0000000253)
	a, _ := newTestWireguard(t, ia, newFlippableTrustDB(t, ia), func(cfg *Config) {
		cfg.Store = nil
		cfg.FounderRoute = func() *scion.Addr { return nil }
	})
	a.Close()
	assertReadsClosed(t, "the directory client's conn after Close", a.dirConn.conn)
}

// assertReadsClosed checks that a read on the conn reports it closed; the
// read deadline set first turns an open conn's wait into a timeout.
func assertReadsClosed(t *testing.T, what string, conn *scion.Conn) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now())
	if _, _, err := conn.ReadFrom(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
		t.Errorf("a read on %s = %v, want net.ErrClosed", what, err)
	}
}

// TestWireguardValidatesAssignment checks the answer's fail-fast grammar:
// only a /24 the tailnet range contains becomes the node's slice.
func TestWireguardValidatesAssignment(t *testing.T) {
	if err := validateAssignment(netip.MustParsePrefix("100.64.1.0/24")); err != nil {
		t.Fatalf("a /24 of the tailnet range was refused: %v", err)
	}
	for _, bad := range []netip.Prefix{
		{},
		netip.MustParsePrefix("10.64.1.0/24"),
		netip.MustParsePrefix("100.64.0.0/16"),
		netip.MustParsePrefix("2001:db8::/64"),
	} {
		if err := validateAssignment(bad); err == nil {
			t.Errorf("the assignment %s was accepted", bad)
		}
	}
}

// logRecord is one log record a logRecorder kept.
type logRecord struct {
	level   slog.Level
	message string
	err     string
	peer    string
}

// logRecorder is a slog handler keeping every record's level, message, and
// err and peer attributes, at whatever level.
type logRecorder struct {
	mtx     sync.Mutex
	records []logRecord
}

// recordLogs makes a logRecorder the default logger until the test ends.
func recordLogs(t *testing.T) *logRecorder {
	t.Helper()
	rec := &logRecorder{}
	previous := slog.Default()
	slog.SetDefault(slog.New(rec))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return rec
}

func (r *logRecorder) Enabled(context.Context, slog.Level) bool { return true }

func (r *logRecorder) Handle(_ context.Context, rec slog.Record) error {
	kept := logRecord{level: rec.Level, message: rec.Message}
	rec.Attrs(func(a slog.Attr) bool {
		switch a.Key {
		case "err":
			kept.err = a.Value.String()
		case "peer":
			kept.peer = a.Value.String()
		}
		return true
	})
	r.mtx.Lock()
	defer r.mtx.Unlock()
	r.records = append(r.records, kept)
	return nil
}

func (r *logRecorder) WithAttrs([]slog.Attr) slog.Handler { return r }

func (r *logRecorder) WithGroup(string) slog.Handler { return r }

// kept returns the records kept so far.
func (r *logRecorder) kept() []logRecord {
	r.mtx.Lock()
	defer r.mtx.Unlock()
	return slices.Clone(r.records)
}

// reportedAtOrAbove returns among the records those logged at the level or
// above.
func reportedAtOrAbove(records []logRecord, level slog.Level) []logRecord {
	return slices.DeleteFunc(slices.Clone(records), func(r logRecord) bool {
		return r.level < level
	})
}

// meshSendsTo returns among the records the mesh sends held to the ISD-AS.
func meshSendsTo(records []logRecord, ia addr.IA) []logRecord {
	return slices.DeleteFunc(slices.Clone(records), func(r logRecord) bool {
		return r.message != "WireGuard mesh send" || r.peer != ia.String()
	})
}

// TestDeviceLoggerReportsThroughTheNodeLog checks the devices' logger: what a
// device reports at its error level is the node's warning, and a device's
// verbose lines are discarded.
func TestDeviceLoggerReportsThroughTheNodeLog(t *testing.T) {
	rec := recordLogs(t)
	logger := deviceLogger()
	logger.Errorf("%v - Failed to send handshake initiation: %v", "peer(AAAA…BBBB)", net.ErrClosed)
	logger.Verbosef("%v - Sending handshake initiation", "peer(AAAA…BBBB)")
	want := []logRecord{{
		level:   slog.LevelWarn,
		message: "WireGuard device",
		err:     "peer(AAAA…BBBB) - Failed to send handshake initiation: use of closed network connection",
	}}
	if got := rec.kept(); !slices.Equal(got, want) {
		t.Errorf("the records kept = %+v, want %+v", got, want)
	}
}

// fillingDB is a path database a test fills while the devices read it.
type fillingDB struct {
	mtx  sync.Mutex
	segs []*pathdb.Segment
}

// fill sets the segments the database serves.
func (d *fillingDB) fill(segs ...*pathdb.Segment) {
	d.mtx.Lock()
	defer d.mtx.Unlock()
	d.segs = segs
}

func (d *fillingDB) Insert(context.Context, *pathdb.Segment) (bool, error) { return false, nil }

func (d *fillingDB) Get(ctx context.Context, q pathdb.Query) ([]*pathdb.Segment, error) {
	d.mtx.Lock()
	defer d.mtx.Unlock()
	return (&memDB{segs: d.segs}).Get(ctx, q)
}

func (d *fillingDB) DeleteExpired(context.Context, time.Time) (int, error) { return 0, nil }

func (d *fillingDB) Close() error { return nil }

// TestMeshDeviceHoldsItsHandshakesToAPeerNoPathServes checks the device the
// application raises for a mesh peer no path serves. Its handshake attempts
// are held: none reaches the device's logger, so no record stands at warn or
// above, while the node logs each at debug and the socket counts it. The
// attempts outlast the device's retransmission — a held attempt in every
// minute — and the first attempt after a path composes leaves the node.
func TestMeshDeviceHoldsItsHandshakesToAPeerNoPathServes(t *testing.T) {
	rec := recordLogs(t)
	peer := addr.MustIAFrom(20, 0xff0000000082)
	// Two key pairs: a peer carrying the device's own public key is no peer.
	key, _ := newKeyPair(t)
	_, peerKey := newKeyPair(t)
	synctest.Test(t, func(t *testing.T) {
		db := &fillingDB{}
		socket, _ := testMeshSocket(t, db)
		a := &App{key: key, cnt: socket.cnt, logger: deviceLogger(), mesh: socket}
		mesh, err := a.newMeshDevice(Entry{
			IA:        peer,
			PublicKey: peerKey,
			Overlay:   netip.MustParsePrefix("100.64.82.0/24"),
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			mesh.dev.Close()
			_ = mesh.pipe.Close()
		}()

		held := 0
		for minute := range 10 {
			time.Sleep(time.Minute)
			synctest.Wait()
			if got := len(meshSendsTo(rec.kept(), peer)); got > held {
				held = got
			} else {
				t.Errorf("no send was held in minute %d: %d by its end", minute+1, got)
			}
		}
		if got := reportedAtOrAbove(rec.kept(), slog.LevelWarn); len(got) != 0 {
			t.Errorf("records at warn or above while no path served: %+v", got)
		}
		if got := socket.cnt.sendFailures.Load(); got != int64(held) {
			t.Errorf("%d datagrams counted failed, want the %d held sends", got, held)
		}
		if got := socket.cnt.sentDatagrams.Load(); got != 0 {
			t.Errorf("%d datagrams left the node while no path served, want none", got)
		}

		// A path composes. The device waits longest between two attempts
		// for its persistent keepalive, and a lease evaluates at most a
		// LeaseEvaluation after the read before it.
		db.fill(upSegmentAt(t, time.Now(), peer, meshIA))
		bound := PersistentKeepalive + scion.LeaseEvaluation +
			time.Millisecond*time.Duration(device.RekeyTimeoutJitterMaxMs)
		step := 10 * time.Millisecond
		composed := time.Now()
		for socket.cnt.sentDatagrams.Load() == 0 && time.Since(composed) <= bound+step {
			time.Sleep(step)
		}
		if got := socket.cnt.sentDatagrams.Load(); got == 0 {
			t.Fatalf("no send left the node within %v of the path composing", bound+step)
		}
		time.Sleep(PersistentKeepalive + scion.LeaseEvaluation)
		synctest.Wait()
		if got := len(meshSendsTo(rec.kept(), peer)); got != held {
			t.Errorf("%d sends were held after the path composed, want none", got-held)
		}
		if got := reportedAtOrAbove(rec.kept(), slog.LevelWarn); len(got) != 0 {
			t.Errorf("records at warn or above: %+v", got)
		}
	})
}
