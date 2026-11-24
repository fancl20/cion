package controlplane

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"hash"
	"maps"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"connectrpc.com/connect"
	"github.com/google/go-cmp/cmp"
	"github.com/scionproto/scion/pkg/addr"
	cppb "github.com/scionproto/scion/pkg/proto/control_plane"
	"github.com/scionproto/scion/pkg/scrypto"
	"github.com/scionproto/scion/pkg/scrypto/cppki"
	spath "github.com/scionproto/scion/pkg/slayers/path/scion"

	"github.com/fancl20/cion/pkg/core/trust"
	"github.com/fancl20/cion/pkg/core/trust/trusttest"
	"github.com/fancl20/cion/pkg/libs/bus"
	"github.com/fancl20/cion/pkg/libs/scion"
	"github.com/fancl20/cion/pkg/libs/segment"
	"github.com/fancl20/cion/pkg/modules/beaconing"
	"github.com/fancl20/cion/pkg/modules/links"
	"github.com/fancl20/cion/pkg/modules/pathdb"
	pathdbbbolt "github.com/fancl20/cion/pkg/modules/pathdb/impl/bbolt"
	"github.com/fancl20/cion/pkg/modules/trustdb"
)

// macFactory builds forwarding-key MAC hashers, as the data plane does.
func macFactory() func() hash.Hash {
	return func() hash.Hash {
		mac, _ := scrypto.InitMac([]byte(testMACKey))
		return mac
	}
}

// fakeSender records the beacon and registration RPCs the beaconer sends; a
// peer in failFor answers every RPC with its error, a peer in refuse rejects
// that many of its next beacons as invalid, and an RPC to a peer in dark
// waits until the peer's channel closes or the RPC's deadline passes — a
// peer gone silent. attempts counts every RPC per peer, the waiting ones
// included. Every peer has enrolled but those in unenrolled, and probes
// records the peers probed.
type fakeSender struct {
	mtx           sync.Mutex
	beacons       []sentBeacon
	registrations []sentRegistration
	failFor       map[addr.IA]error
	refuse        map[addr.IA]int
	dark          map[addr.IA]chan struct{}
	attempts      map[addr.IA]int
	unenrolled    map[addr.IA]bool
	probes        []addr.IA
}

type sentBeacon struct {
	peer *scion.Addr
	pcb  *cppb.PathSegment
}

type sentRegistration struct {
	peer     *scion.Addr
	segments []*cppb.PathSegment
}

func (s *fakeSender) Beacon(ctx context.Context, peer *scion.Addr, pcb *cppb.PathSegment) error {
	if err := s.attempt(ctx, peer.IA); err != nil {
		return err
	}
	s.mtx.Lock()
	defer s.mtx.Unlock()
	if err := s.failFor[peer.IA]; err != nil {
		return err
	}
	if s.refuse[peer.IA] > 0 {
		s.refuse[peer.IA]--
		return connect.NewError(connect.CodeInvalidArgument, errors.New("refused"))
	}
	s.beacons = append(s.beacons, sentBeacon{peer: peer, pcb: pcb})
	return nil
}

func (s *fakeSender) RegisterSegments(
	ctx context.Context, peer *scion.Addr, segments []*cppb.PathSegment) error {

	if err := s.attempt(ctx, peer.IA); err != nil {
		return err
	}
	s.mtx.Lock()
	defer s.mtx.Unlock()
	if err := s.failFor[peer.IA]; err != nil {
		return err
	}
	s.registrations = append(s.registrations, sentRegistration{peer: peer, segments: segments})
	return nil
}

func (s *fakeSender) Enrolled(peer addr.IA) bool {
	s.mtx.Lock()
	defer s.mtx.Unlock()
	return !s.unenrolled[peer]
}

func (s *fakeSender) Probe(_ context.Context, peer *scion.Addr) error {
	s.mtx.Lock()
	defer s.mtx.Unlock()
	s.probes = append(s.probes, peer.IA)
	return nil
}

// attempt counts an RPC to the peer and, for a dark peer, waits until it
// recovers or the RPC's deadline passes.
func (s *fakeSender) attempt(ctx context.Context, ia addr.IA) error {
	s.mtx.Lock()
	if s.attempts == nil {
		s.attempts = make(map[addr.IA]int)
	}
	s.attempts[ia]++
	dark := s.dark[ia]
	s.mtx.Unlock()
	if dark == nil {
		return nil
	}
	select {
	case <-dark:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// askRecorder is the beaconer tests' beacon policy: it answers each ask with
// every candidate handed, in ingress and route order, or the reverse, and
// records the last ask of each receiver.
type askRecorder struct {
	reverse bool

	mtx  sync.Mutex
	asks map[addr.IA]policyAsk
}

// policyAsk is one ask of the policy and its answer.
type policyAsk struct {
	founder        addr.IA
	handed, answer []beaconing.Candidate
}

func (p *askRecorder) Select(receiver, founder addr.IA, cands []beaconing.Candidate) []beaconing.Candidate {
	answer := slices.Clone(cands)
	slices.SortFunc(answer, func(a, b beaconing.Candidate) int {
		if a.Ingress != b.Ingress {
			return int(a.Ingress) - int(b.Ingress)
		}
		return strings.Compare(a.PCB.RouteKey(), b.PCB.RouteKey())
	})
	if p.reverse {
		slices.Reverse(answer)
	}
	p.mtx.Lock()
	defer p.mtx.Unlock()
	if p.asks == nil {
		p.asks = make(map[addr.IA]policyAsk)
	}
	p.asks[receiver] = policyAsk{founder: founder, handed: cands, answer: answer}
	return answer
}

// recorded returns the last ask of each receiver.
func (p *askRecorder) recorded() map[addr.IA]policyAsk {
	p.mtx.Lock()
	defer p.mtx.Unlock()
	return maps.Clone(p.asks)
}

// beaconFixture is a three-AS line — the core A, the middle B under test,
// and C below — with engines anchored in one TRC and a path database.
type beaconFixture struct {
	founder  *trusttest.Founder
	db       trustdb.DB
	pathDB   pathdb.DB
	engines  map[addr.IA]*trust.Engine
	store    *BeaconStore
	sender   *fakeSender
	policy   *askRecorder
	beaconer *Beaconer
	// links is B's link state, which the beaconer reads on every pass.
	links *bus.Topic[bus.LinkState]
}

var (
	iaLineC = addr.MustIAFrom(20, 0xff0000000003)
	iaLineD = addr.MustIAFrom(20, 0xff0000000004)
	// iaCore2Test is the fellow core the fixture's genesis TRC names beside
	// the founder: the second origin whose beacons the store keys apart.
	iaCore2Test = addr.MustIAFrom(20, 0xff0000000005)
)

func newBeaconFixture(t *testing.T) *beaconFixture {
	t.Helper()
	founder := newFounderOf(t, coreIATest, iaCore2Test)
	pathDB, err := pathdbbbolt.New(filepath.Join(founder.Dir, "path.db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pathDB.Close() })
	engines := make(map[addr.IA]*trust.Engine)
	for _, ia := range []addr.IA{coreIATest, iaCore2Test, nodeIATest, iaLineC, iaLineD} {
		engines[ia] = founder.Engine(t, ia)
	}

	// B's three links: interface 1 to the core A, interface 2 to C,
	// interface 3 to the fellow core A2.
	links := tableTopic(map[uint16]addr.IA{1: coreIATest, 2: iaLineC, 3: iaCore2Test})
	store := NewBeaconStore()
	sender := &fakeSender{}
	policy := &askRecorder{}
	beaconer, err := NewBeaconer(BeaconerConfig{
		IA:     nodeIATest,
		Engine: engines[nodeIATest],
		MACKey: []byte(testMACKey),
		Store:  store,
		DB:     pathDB,
		Links:  links,
		Policy: policy,
		Sender: sender,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &beaconFixture{
		founder: founder, db: founder.DB, pathDB: pathDB, engines: engines, store: store,
		sender: sender, policy: policy, beaconer: beaconer, links: links,
	}
}

// lineBeacon builds the beacon the core A sends to B: [A] with next B.
func lineBeacon(t *testing.T, f *beaconFixture, now time.Time) *segment.PCB {
	t.Helper()
	pcb, err := segment.NewPCB(now)
	if err != nil {
		t.Fatal(err)
	}
	if err := pcb.AppendEntry(context.Background(), coreIATest, segment.EntryOptions{
		Next:       nodeIATest,
		EgressIfID: 1,
	}, macFactory(), f.engines[coreIATest]); err != nil {
		t.Fatal(err)
	}
	return pcb
}

// core2Beacon builds the beacon the fellow core A2 sends to B: [A2] with
// next B, arriving over B's link 3.
func core2Beacon(t *testing.T, f *beaconFixture, now time.Time) *segment.PCB {
	t.Helper()
	pcb, err := segment.NewPCB(now)
	if err != nil {
		t.Fatal(err)
	}
	if err := pcb.AppendEntry(context.Background(), iaCore2Test, segment.EntryOptions{
		Next:       nodeIATest,
		EgressIfID: 1,
	}, macFactory(), f.engines[iaCore2Test]); err != nil {
		t.Fatal(err)
	}
	return pcb
}

// extendedBeacon builds the beacon B would forward to C: [A, B].
func extendedBeacon(t *testing.T, f *beaconFixture, now time.Time) *segment.PCB {
	t.Helper()
	pcb := lineBeacon(t, f, now)
	if err := pcb.AppendEntry(context.Background(), nodeIATest, segment.EntryOptions{
		Next:        iaLineC,
		IngressIfID: 1,
		EgressIfID:  2,
	}, macFactory(), f.engines[nodeIATest]); err != nil {
		t.Fatal(err)
	}
	return pcb
}

func TestHandleBeaconAccepts(t *testing.T) {
	f := newBeaconFixture(t)
	pcb := lineBeacon(t, f, time.Now())

	if err := f.beaconer.HandleBeacon(context.Background(), pcb, 1); err != nil {
		t.Fatalf("handle beacon: %v", err)
	}
	if got := f.store.Len(); got != 1 {
		t.Errorf("store length = %d, want 1", got)
	}
}

// dbFetcher serves trust material from a trust database, the way a
// neighbor's trust service answers from its own.
type dbFetcher struct{ db trustdb.DB }

func (s dbFetcher) TRC(ctx context.Context, id cppki.TRCID) (cppki.SignedTRC, error) {
	return s.db.SignedTRC(ctx, id)
}

func (s dbFetcher) Chains(ctx context.Context, q trustdb.ChainQuery) ([][]*x509.Certificate, error) {
	return s.db.Chains(ctx, q)
}

// TestHandleBeaconAsksTheSender checks where a beacon's missing trust material
// comes from: B holds the TRC and none of the signers' chains, so without a
// sender to ask it refuses the core's beacon; with one, it verifies the
// beacon with the chain its sender serves — the neighbor at the arrival
// interface, named by its ISD-AS as the control service — and keeps the
// chain.
func TestHandleBeaconAsksTheSender(t *testing.T) {
	f := newBeaconFixture(t)
	ctx := context.Background()
	trc, err := f.db.SignedTRC(ctx, cppki.TRCID{ISD: coreIATest.ISD(), Base: 1, Serial: 1})
	if err != nil {
		t.Fatal(err)
	}
	beaconerOf := func(provider *trust.NetworkProvider) *Beaconer {
		t.Helper()
		if _, err := provider.DB.InsertTRC(ctx, trc); err != nil {
			t.Fatal(err)
		}
		engine := trust.NewEngine(nodeIATest, f.engines[nodeIATest].Key, provider, trusttest.Unchecked{})
		b, err := NewBeaconer(BeaconerConfig{
			IA:     nodeIATest,
			Engine: engine,
			MACKey: []byte(testMACKey),
			Store:  NewBeaconStore(),
			DB:     f.pathDB,
			Links:  tableTopic(map[uint16]addr.IA{1: coreIATest}),
			Sender: &fakeSender{},
		})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	alone := beaconerOf(&trust.NetworkProvider{DB: openTrustDB(t, t.TempDir())})
	if err := alone.HandleBeacon(ctx, lineBeacon(t, f, time.Now()), 1); err == nil {
		t.Fatal("a node without the signer's chain and no one to ask accepted the beacon")
	}

	db := openTrustDB(t, t.TempDir())
	var asked []net.Addr
	asking := beaconerOf(&trust.NetworkProvider{DB: db, Peer: func(server net.Addr) trust.Fetcher {
		asked = append(asked, server)
		return dbFetcher{db: f.db}
	}})
	if err := asking.HandleBeacon(ctx, lineBeacon(t, f, time.Now()), 1); err != nil {
		t.Fatalf("handle beacon: %v", err)
	}
	if len(asked) == 0 {
		t.Fatal("the beaconer asked no sender for the missing chain")
	}
	for _, server := range asked {
		peer, ok := server.(*scion.Addr)
		if !ok || !peer.IA.Equal(coreIATest) || peer.Service != addr.SvcCS || peer.Path != nil {
			t.Errorf("asked %v, want the sender's control service %s,svc:%04x on the one-hop path",
				server, coreIATest, uint16(addr.SvcCS))
		}
	}
	if chains, err := db.Chains(ctx, trustdb.ChainQuery{IA: coreIATest}); err != nil || len(chains) == 0 {
		t.Errorf("stored chains of the sender = %d (%v), want the fetched chain kept", len(chains), err)
	}
}

// originatedRoute builds a one-entry beacon of the given origin leaving by
// the given interface: one route per origin and interface, each call a
// fresh origination of it.
func originatedRoute(
	t *testing.T, f *beaconFixture, origin addr.IA, egress uint16, now time.Time) *segment.PCB {

	t.Helper()
	pcb, err := segment.NewPCB(now)
	if err != nil {
		t.Fatal(err)
	}
	if err := pcb.AppendEntry(context.Background(), origin, segment.EntryOptions{
		Next:       nodeIATest,
		EgressIfID: egress,
	}, macFactory(), f.engines[origin]); err != nil {
		t.Fatal(err)
	}
	return pcb
}

// keepAll admits every candidate.
func keepAll(beaconing.Candidate) bool { return true }

// storedRoutes returns the timestamps of the qualifying candidates, by
// ingress interface and origin.
func storedRoutes(s *BeaconStore) map[uint16]map[addr.IA]time.Time {
	out := make(map[uint16]map[addr.IA]time.Time)
	for _, cand := range s.Qualifying(time.Hour, keepAll) {
		if out[cand.Ingress] == nil {
			out[cand.Ingress] = make(map[addr.IA]time.Time)
		}
		out[cand.Ingress][cand.PCB.FirstIA()] = cand.PCB.Timestamp()
	}
	return out
}

// TestBeaconStoreKeysByRoute checks the store's key: the originations of one
// route over one interface share a candidate, the fresher kept whatever
// order they arrive in, while another route, or the same route over another
// interface, is a candidate of its own.
func TestBeaconStoreKeysByRoute(t *testing.T) {
	f := newBeaconFixture(t)
	now := time.Now()

	f.store.Insert(1, originatedRoute(t, f, coreIATest, 1, now))
	fresher := originatedRoute(t, f, coreIATest, 1, now.Add(time.Second))
	f.store.Insert(1, fresher)
	f.store.Insert(1, originatedRoute(t, f, coreIATest, 1, now))
	want := map[uint16]map[addr.IA]time.Time{1: {coreIATest: fresher.Timestamp()}}
	if diff := cmp.Diff(want, storedRoutes(f.store)); diff != "" {
		t.Fatalf("one route's originations (-want +got):\n%s", diff)
	}

	other := originatedRoute(t, f, iaCore2Test, 1, now)
	f.store.Insert(1, other)
	f.store.Insert(3, fresher)
	want = map[uint16]map[addr.IA]time.Time{
		1: {coreIATest: fresher.Timestamp(), iaCore2Test: other.Timestamp()},
		3: {coreIATest: fresher.Timestamp()},
	}
	if diff := cmp.Diff(want, storedRoutes(f.store)); diff != "" {
		t.Errorf("distinct routes and interfaces (-want +got):\n%s", diff)
	}
	if got := f.store.Len(); got != 3 {
		t.Errorf("store length = %d, want 3", got)
	}
}

// TestBeaconStoreBoundCountsRoutes checks the per-interface bound: it counts
// the distinct routes over one interface, the stalest leaving first.
func TestBeaconStoreBoundCountsRoutes(t *testing.T) {
	f := newBeaconFixture(t)
	now := time.Now()
	for i := range storePerInterface + 2 {
		f.store.Insert(1, originatedRoute(t, f, coreIATest, uint16(i+1),
			now.Add(time.Duration(i)*time.Second)))
	}
	if got := f.store.Len(); got != storePerInterface {
		t.Fatalf("store length = %d, want the per-interface bound %d", got, storePerInterface)
	}
	for _, cand := range f.store.Qualifying(time.Hour, keepAll) {
		if egress := cand.PCB.Entries[0].Hop.ConsEgress; egress <= 2 {
			t.Errorf("the stalest route, leaving by interface %d, survived the bound", egress)
		}
	}
}

// TestBeaconStoreQualifiesWhileBeaconsArrive checks the window: a route
// qualifies until the window passes without a fresher origination, a copy of
// the origination it holds renews nothing, and a fresher origination
// qualifies it again. A route whose hops expire inside the window stops
// qualifying then.
func TestBeaconStoreQualifiesWhileBeaconsArrive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newBeaconFixture(t)
		const window = 15 * time.Second
		qualifying := func() int {
			return len(f.store.Qualifying(window, keepAll))
		}
		first := originatedRoute(t, f, coreIATest, 1, time.Now())
		f.store.Insert(1, first)
		time.Sleep(window)
		if got := qualifying(); got != 1 {
			t.Fatalf("qualifying at the window's end = %d, want 1", got)
		}
		f.store.Insert(1, first)
		time.Sleep(time.Second)
		if got := qualifying(); got != 0 {
			t.Fatalf("qualifying past the window = %d, want 0: a copy renews nothing", got)
		}
		f.store.Insert(1, originatedRoute(t, f, coreIATest, 1, time.Now()))
		if got := qualifying(); got != 1 {
			t.Errorf("qualifying after a fresher origination = %d, want 1", got)
		}

		probe := originatedRoute(t, f, coreIATest, 2, time.Now())
		lifetime := probe.Expiration().Sub(probe.Timestamp())
		late := NewBeaconStore()
		late.Insert(1, originatedRoute(t, f, coreIATest, 2,
			time.Now().Add(-lifetime+5*time.Second)))
		if got := len(late.Qualifying(window, keepAll)); got != 1 {
			t.Fatalf("qualifying before the hops expire = %d, want 1", got)
		}
		time.Sleep(6 * time.Second)
		if got := len(late.Qualifying(window, keepAll)); got != 0 {
			t.Errorf("qualifying once the hops expired = %d, want 0", got)
		}
	})
}

// fabricatedBeacon builds the beacon of a fabricating neighbor: the entry
// claims the core's name but C's key signs it — a signature valid against
// C's TRC-anchored chain, a claim it has no right to make — followed by an
// honest entry of the fabricator itself, so every check but the binding
// passes: the last entry names the arrival link's neighbor, the origin
// names a core, and the entries chain.
func fabricatedBeacon(t *testing.T, f *beaconFixture, now time.Time) *segment.PCB {
	t.Helper()
	pcb, err := segment.NewPCB(now)
	if err != nil {
		t.Fatal(err)
	}
	if err := pcb.AppendEntry(context.Background(), coreIATest, segment.EntryOptions{
		Next:       nodeIATest,
		EgressIfID: 1,
	}, macFactory(), f.engines[iaLineC]); err != nil {
		t.Fatal(err)
	}
	if err := pcb.AppendEntry(context.Background(), nodeIATest, segment.EntryOptions{
		Next:        iaLineC,
		IngressIfID: 1,
		EgressIfID:  2,
	}, macFactory(), f.engines[nodeIATest]); err != nil {
		t.Fatal(err)
	}
	return pcb
}

// TestHandleBeaconFabricatedIdentity checks the identity binding at
// reception: an entry signed by a chain naming another ISD-AS than the
// entry claims fails verification with both identities in the error, and
// the beacon never reaches the store.
func TestHandleBeaconFabricatedIdentity(t *testing.T) {
	f := newBeaconFixture(t)
	pcb := fabricatedBeacon(t, f, time.Now())

	// The fabricated [A, B] is delivered as C sees propagation from B: on
	// C's link to B, whose neighbor the honest last entry names. B itself
	// would refuse it at the arrival check — the last entry names B, not
	// B's neighbor A — before the binding is reached.
	reparsed, err := segment.ParsePCB(pcb.PB)
	if err != nil {
		t.Fatal(err)
	}
	underC, err := NewBeaconer(BeaconerConfig{
		IA:     iaLineC,
		Engine: f.engines[iaLineC],
		MACKey: []byte(testMACKey),
		Store:  f.store,
		DB:     f.pathDB,
		Links:  tableTopic(map[uint16]addr.IA{2: nodeIATest}),
	})
	if err != nil {
		t.Fatal(err)
	}
	err = underC.HandleBeacon(context.Background(), reparsed, 2)
	if err == nil {
		t.Fatal("fabricated beacon accepted")
	}
	if msg := err.Error(); !strings.Contains(msg, coreIATest.String()) ||
		!strings.Contains(msg, iaLineC.String()) {

		t.Errorf("error = %q, want the claimed and the signing identity both named", msg)
	}
	if got := f.store.Len(); got != 0 {
		t.Errorf("store length = %d, want 0", got)
	}
}

// TestHandleBeaconNonCoreOrigin checks the origin rule at
// reception: a beacon whose first entry names a non-core — C originating on
// its link to B — is dropped with the origin named, before signature
// verification spends work on it.
func TestHandleBeaconNonCoreOrigin(t *testing.T) {
	f := newBeaconFixture(t)

	pcb, err := segment.NewPCB(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := pcb.AppendEntry(context.Background(), iaLineC, segment.EntryOptions{
		Next:       nodeIATest,
		EgressIfID: 2,
	}, macFactory(), f.engines[iaLineC]); err != nil {
		t.Fatal(err)
	}
	reparsed, err := segment.ParsePCB(pcb.PB)
	if err != nil {
		t.Fatal(err)
	}
	err = f.beaconer.HandleBeacon(context.Background(), reparsed, 2)
	if err == nil || !strings.Contains(err.Error(), iaLineC.String()) {
		t.Fatalf("error = %v, want the non-core origin named", err)
	}
	if got := f.store.Len(); got != 0 {
		t.Errorf("store length = %d, want 0", got)
	}

	// The refusal is the whole of it: a stored nothing terminates into
	// nothing, and no up segment ever reaches the path database.
	f.beaconer.registerOnce(context.Background())
	f.beaconer.sends.Wait()
	ups, err := f.pathDB.Get(context.Background(), pathdb.Query{Type: pathdb.SegmentTypeUp})
	if err != nil {
		t.Fatal(err)
	}
	if len(ups) != 0 {
		t.Errorf("up segments = %d, want 0", len(ups))
	}
}

// TestHandleBeaconNonCoreOriginWaivedWithoutTRC checks the bootstrap
// tolerance the origin rule carries: a node that has not pinned the TRC
// accepts a non-core's beacon as its route candidate exactly as today — the
// check the pinned TRC arms.
func TestHandleBeaconNonCoreOriginWaivedWithoutTRC(t *testing.T) {
	f := newBeaconFixture(t)
	ctx := context.Background()

	freshDB := openTrustDB(t, t.TempDir())
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fresh := trust.NewEngine(nodeIATest, key, &trust.NetworkProvider{DB: freshDB},
		trusttest.Unchecked{})
	beaconer, err := NewBeaconer(BeaconerConfig{
		IA:     nodeIATest,
		Engine: fresh,
		MACKey: []byte(testMACKey),
		Store:  f.store,
		DB:     f.pathDB,
		Links:  tableTopic(map[uint16]addr.IA{2: iaLineC}),
	})
	if err != nil {
		t.Fatal(err)
	}

	pcb, err := segment.NewPCB(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := pcb.AppendEntry(ctx, iaLineC, segment.EntryOptions{
		Next:       nodeIATest,
		EgressIfID: 2,
	}, macFactory(), f.engines[iaLineC]); err != nil {
		t.Fatal(err)
	}
	if err := beaconer.HandleBeacon(ctx, pcb, 2); err != nil {
		t.Fatalf("non-core beacon refused without a pinned TRC: %v", err)
	}
	if got := f.store.Len(); got != 0 {
		t.Errorf("store length = %d, want 0 (never stored unverified)", got)
	}
	if beaconer.BootstrapRoute(iaLineC) == nil {
		t.Error("bootstrap route not recorded")
	}
}

// TestHandleBeaconChecks covers each Section 2.3.1 reception check with its
// respective malformed beacon.
func TestHandleBeaconChecks(t *testing.T) {
	cases := map[string]struct {
		build   func(*testing.T, *beaconFixture, time.Time) *segment.PCB
		ingress uint16
	}{
		"wrong neighbor IA": {ingress: 1, build: func(t *testing.T, f *beaconFixture, now time.Time) *segment.PCB {
			// The beacon [A, B] arrives on B's link to A, but its last
			// entry names B, not the link's neighbor A.
			return extendedBeacon(t, f, now)
		}},
		"unknown interface": {ingress: 9, build: func(t *testing.T, f *beaconFixture, now time.Time) *segment.PCB {
			return lineBeacon(t, f, now)
		}},
		"expired hop": {ingress: 1, build: func(t *testing.T, f *beaconFixture, now time.Time) *segment.PCB {
			// Older than the six-hour hop validity.
			return lineBeacon(t, f, now.Add(-8*time.Hour))
		}},
		"future timestamp": {ingress: 1, build: func(t *testing.T, f *beaconFixture, now time.Time) *segment.PCB {
			return lineBeacon(t, f, now.Add(clockSkewAllowance*2))
		}},
		"broken continuity": {ingress: 1, build: func(t *testing.T, f *beaconFixture, now time.Time) *segment.PCB {
			// The core's entry promises C as the next AS, but B's entry
			// follows anyway: the entries do not chain.
			pcb, err := segment.NewPCB(now)
			if err != nil {
				t.Fatal(err)
			}
			if err := pcb.AppendEntry(context.Background(), coreIATest, segment.EntryOptions{
				Next: iaLineC, EgressIfID: 1,
			}, macFactory(), f.engines[coreIATest]); err != nil {
				t.Fatal(err)
			}
			if err := pcb.AppendEntry(context.Background(), nodeIATest, segment.EntryOptions{
				Next: iaLineC, IngressIfID: 1, EgressIfID: 2,
			}, macFactory(), f.engines[nodeIATest]); err != nil {
				t.Fatal(err)
			}
			return pcb
		}},
		"bad signature": {ingress: 1, build: func(t *testing.T, f *beaconFixture, now time.Time) *segment.PCB {
			pcb := lineBeacon(t, f, now)
			// Tamper with the signature; the parsed entry shares the wire
			// message's signed component.
			pcb.Entries[0].Signed.Signature[0] ^= 0xff
			return pcb
		}},
		"own IA on segment": {ingress: 1, build: func(t *testing.T, f *beaconFixture, now time.Time) *segment.PCB {
			pcb := lineBeacon(t, f, now)
			if err := pcb.AppendEntry(context.Background(), nodeIATest, segment.EntryOptions{
				Next: iaLineC, IngressIfID: 1, EgressIfID: 2,
			}, macFactory(), f.engines[nodeIATest]); err != nil {
				t.Fatal(err)
			}
			return pcb
		}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newBeaconFixture(t)
			pcb := tc.build(t, f, time.Now())
			// Re-parse so checks see the wire form of the mutations.
			reparsed, err := segment.ParsePCB(pcb.PB)
			if err != nil {
				t.Fatal(err)
			}
			if err := f.beaconer.HandleBeacon(context.Background(), reparsed, tc.ingress); err == nil {
				t.Error("malformed beacon accepted")
			}
			if got := f.store.Len(); got != 0 {
				t.Errorf("store length = %d, want 0", got)
			}
		})
	}
}

// TestHandleBeaconWithoutTRC checks the bootstrapping subtlety: a node that
// has not pinned the TRC records the beacon as its enrollment route but
// never stores it, and the route serves only while the link table holds the
// interface the beacon arrived on.
func TestHandleBeaconWithoutTRC(t *testing.T) {
	f := newBeaconFixture(t)
	ctx := context.Background()

	// A fresh node's engine: no TRC pinned, no chains.
	freshDB := openTrustDB(t, t.TempDir())
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fresh := trust.NewEngine(nodeIATest, key, &trust.NetworkProvider{DB: freshDB},
		trusttest.Unchecked{})
	links := tableTopic(map[uint16]addr.IA{1: coreIATest})
	beaconer, err := NewBeaconer(BeaconerConfig{
		IA:     nodeIATest,
		Engine: fresh,
		MACKey: []byte(testMACKey),
		Store:  f.store,
		DB:     f.pathDB,
		Links:  links,
	})
	if err != nil {
		t.Fatal(err)
	}

	pcb := lineBeacon(t, f, time.Now())
	if err := beaconer.HandleBeacon(ctx, pcb, 1); err != nil {
		t.Fatalf("unverified beacon rejected outright: %v", err)
	}
	if got := f.store.Len(); got != 0 {
		t.Errorf("store length = %d, want 0 (never stored unverified)", got)
	}
	route := beaconer.BootstrapRoute(coreIATest)
	if route == nil {
		t.Fatal("bootstrap route not recorded")
	}
	// The route is the reversed [A] beacon extended with the node's own hop:
	// two hops, against the construction direction.
	if route.InfoFields[0].ConsDir || len(route.HopFields) != 2 {
		t.Fatalf("bootstrap route = %d hops (consDir %v), want 2 reversed",
			len(route.HopFields), route.InfoFields[0].ConsDir)
	}
	// The route serves only its originating core.
	if beaconer.BootstrapRoute(iaLineC) != nil {
		t.Error("bootstrap route served a destination it does not originate from")
	}
	// The node's own hop leads, so its router can verify and forward it.
	if route.HopFields[0].ExpTime != segment.HopExpTime {
		t.Error("bootstrap route does not start with the node's own hop")
	}
	// The link to the core moves to a fresh interface: the data plane
	// carries the beacon's arrival interface no more, so the route goes.
	links.Publish(tableState(map[uint16]addr.IA{2: coreIATest}))
	if beaconer.BootstrapRoute(coreIATest) != nil {
		t.Error("bootstrap route served over an interface the link table no longer holds")
	}
}

// TestBootstrapCoreNamesTheFreshestOrigin checks the bootstrap slots'
// per-origin keeping and the core a node that has not pinned the TRC aims
// at: each origin's freshest unverified beacon stands in its own slot,
// BootstrapCore names the origin of the freshest at every call, taking no
// turns, BootstrapNeighbor the neighbor that sent it, and BootstrapRoute
// serves each origin its own route.
func TestBootstrapCoreNamesTheFreshestOrigin(t *testing.T) {
	f := newBeaconFixture(t)
	ctx := context.Background()

	// A fresh node's engine: no TRC pinned, no chains.
	freshDB := openTrustDB(t, t.TempDir())
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fresh := trust.NewEngine(nodeIATest, key, &trust.NetworkProvider{DB: freshDB},
		trusttest.Unchecked{})
	beaconer, err := NewBeaconer(BeaconerConfig{
		IA:     nodeIATest,
		Engine: fresh,
		MACKey: []byte(testMACKey),
		Store:  f.store,
		DB:     f.pathDB,
		Links:  tableTopic(map[uint16]addr.IA{1: coreIATest, 2: iaLineC, 3: iaCore2Test}),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := beaconer.BootstrapCore(); !got.IsZero() {
		t.Errorf("bootstrap core without a beacon = %v, want none", got)
	}

	// The two cores' beacons, the fellow core's the fresher.
	now := time.Now()
	if err := beaconer.HandleBeacon(ctx, lineBeacon(t, f, now), 1); err != nil {
		t.Fatal(err)
	}
	if err := beaconer.HandleBeacon(ctx, core2Beacon(t, f, now.Add(time.Second)), 3); err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		if got := beaconer.BootstrapCore(); !got.Equal(iaCore2Test) {
			t.Errorf("bootstrap core %d = %v, want the fresher origin %v", i, got, iaCore2Test)
		}
	}
	if got := beaconer.BootstrapNeighbor(iaCore2Test); !got.Equal(iaCore2Test) {
		t.Errorf("the fellow core's beacon came from %v, want its sender %v", got, iaCore2Test)
	}
	if got := beaconer.BootstrapNeighbor(iaLineC); !got.IsZero() {
		t.Errorf("an origin no beacon named came from %v, want none", got)
	}

	// Each origin's route serves its own beacon alone.
	if beaconer.BootstrapRoute(coreIATest) == nil {
		t.Error("the founder's bootstrap route missing")
	}
	if beaconer.BootstrapRoute(iaCore2Test) == nil {
		t.Error("the fellow core's bootstrap route missing")
	}
	if beaconer.BootstrapRoute(iaLineC) != nil {
		t.Error("a bootstrap route served an origin no beacon named")
	}

	// A fresher beacon of the founder, which C propagated, takes over.
	if err := beaconer.HandleBeacon(ctx,
		crossingBeacon(t, f, now.Add(2*time.Second), coreIATest, iaLineC), 2); err != nil {
		t.Fatal(err)
	}
	if got := beaconer.BootstrapCore(); !got.Equal(coreIATest) {
		t.Errorf("bootstrap core = %v, want the founder's fresher origin %v", got, coreIATest)
	}
	if got := beaconer.BootstrapNeighbor(coreIATest); !got.Equal(iaLineC) {
		t.Errorf("the founder's beacon came from %v, want the neighbor that sent it %v", got, iaLineC)
	}
}

// TestBootstrapRouteFollowsVerifiedBeacons checks the slots across the pin:
// a slot opened before it follows the core's verified beacons after it, so
// a link the core moved to a fresh interface on its own side — the node's
// interface unchanged — re-routes with the core's next beacon, and an origin
// first heard after the pin opens no slot.
func TestBootstrapRouteFollowsVerifiedBeacons(t *testing.T) {
	f := newBeaconFixture(t)
	ctx := context.Background()
	now := time.Now()

	// A fresh node's engine, pinned once the core's first beacon opened its
	// slot.
	freshDB := openTrustDB(t, t.TempDir())
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fresh := trust.NewEngine(nodeIATest, key, &trust.NetworkProvider{DB: freshDB},
		trusttest.Unchecked{})
	beaconer, err := NewBeaconer(BeaconerConfig{
		IA:     nodeIATest,
		Engine: fresh,
		MACKey: []byte(testMACKey),
		Store:  f.store,
		DB:     f.pathDB,
		Links:  tableTopic(map[uint16]addr.IA{1: coreIATest, 3: iaCore2Test}),
	})
	if err != nil {
		t.Fatal(err)
	}
	// coreBeacon builds the core's beacon [A] leaving on the given
	// interface.
	coreBeacon := func(created time.Time, egress uint16) *segment.PCB {
		pcb, err := segment.NewPCB(created)
		if err != nil {
			t.Fatal(err)
		}
		if err := pcb.AppendEntry(ctx, coreIATest, segment.EntryOptions{
			Next:       nodeIATest,
			EgressIfID: egress,
		}, macFactory(), f.engines[coreIATest]); err != nil {
			t.Fatal(err)
		}
		return pcb
	}
	// coreEgress reads the core's hop off the route, the reversal's last.
	coreEgress := func() uint16 {
		route := beaconer.BootstrapRoute(coreIATest)
		if route == nil {
			t.Fatal("no bootstrap route to the core")
		}
		return route.HopFields[len(route.HopFields)-1].ConsEgress
	}

	if err := beaconer.HandleBeacon(ctx, coreBeacon(now.Add(-2*time.Second), 1), 1); err != nil {
		t.Fatal(err)
	}
	// The pin: the fixture's TRC and the two cores' chains.
	trc, err := f.db.SignedTRC(ctx, cppki.TRCID{ISD: coreIATest.ISD(), Base: 1, Serial: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := freshDB.InsertTRC(ctx, trc); err != nil {
		t.Fatal(err)
	}
	for _, ia := range []addr.IA{coreIATest, iaCore2Test} {
		chains, err := f.db.Chains(ctx, trustdb.ChainQuery{IA: ia})
		if err != nil {
			t.Fatal(err)
		}
		for _, chain := range chains {
			if _, err := freshDB.InsertChain(ctx, chain); err != nil {
				t.Fatal(err)
			}
		}
	}
	if got := coreEgress(); got != 1 {
		t.Fatalf("bootstrap route enters the core on %d, want 1", got)
	}

	// The core re-links on its interface 7; the node's side stays on 1.
	if err := beaconer.HandleBeacon(ctx, coreBeacon(now.Add(-time.Second), 7), 1); err != nil {
		t.Fatal(err)
	}
	if got := coreEgress(); got != 7 {
		t.Errorf("bootstrap route enters the core on %d, want its fresh interface 7", got)
	}
	// The fellow core, first heard after the pin, opens no slot.
	if err := beaconer.HandleBeacon(ctx, core2Beacon(t, f, now), 3); err != nil {
		t.Fatal(err)
	}
	if beaconer.BootstrapRoute(iaCore2Test) != nil {
		t.Error("an origin first heard after the pin opened a bootstrap slot")
	}
}

// TestCoreOpensBootstrapSlots checks a core's slots: the founder, pinned
// from its creation, opens one for the fellow core whose beacon it verifies,
// and its bootstrap route leaves through the link to that core and enters
// it on the beacon's egress.
func TestCoreOpensBootstrapSlots(t *testing.T) {
	f := newBeaconFixture(t)
	ctx := context.Background()
	// The founder A, its interface 3 linking the fellow core A2.
	founder, err := NewBeaconer(BeaconerConfig{
		IA:     coreIATest,
		Engine: f.engines[coreIATest],
		MACKey: []byte(testMACKey),
		Store:  NewBeaconStore(),
		DB:     f.pathDB,
		Links:  tableTopic(map[uint16]addr.IA{3: iaCore2Test}),
		Core:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	// A2's beacon [A2], leaving A2 on its interface 5.
	pcb, err := segment.NewPCB(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := pcb.AppendEntry(ctx, iaCore2Test, segment.EntryOptions{
		Next:       coreIATest,
		EgressIfID: 5,
	}, macFactory(), f.engines[iaCore2Test]); err != nil {
		t.Fatal(err)
	}
	if err := founder.HandleBeacon(ctx, pcb, 3); err != nil {
		t.Fatal(err)
	}
	route := founder.BootstrapRoute(iaCore2Test)
	if route == nil {
		t.Fatal("the founder holds no route to the fellow core it verified")
	}
	if got := route.HopFields[0].ConsIngress; got != 3 {
		t.Errorf("the route leaves the founder on %d, want its link to the fellow core 3", got)
	}
	if got := route.HopFields[len(route.HopFields)-1].ConsEgress; got != 5 {
		t.Errorf("the route enters the fellow core on %d, want the beacon's egress 5", got)
	}
}

// TestPropagateOnce checks the propagation rule: every external
// interface except the one the beacon arrived on, and except interfaces
// whose neighbor the TRC names as a core.
func TestPropagateOnce(t *testing.T) {
	f := newBeaconFixture(t)
	ctx := context.Background()

	pcb := lineBeacon(t, f, time.Now())
	if err := f.beaconer.HandleBeacon(ctx, pcb, 1); err != nil {
		t.Fatal(err)
	}
	f.beaconer.propagateOnce(ctx)
	f.beaconer.sends.Wait()

	f.sender.mtx.Lock()
	defer f.sender.mtx.Unlock()
	if len(f.sender.beacons) != 1 {
		t.Fatalf("sent beacons = %d, want 1 (skipping ingress and core links)", len(f.sender.beacons))
	}
	sent := f.sender.beacons[0]
	if !sent.peer.IA.Equal(iaLineC) {
		t.Errorf("beacon sent to %v, want %v", sent.peer.IA, iaLineC)
	}
	if sent.peer.Service != addr.SvcCS {
		t.Errorf("beacon sent to service %#x, want the CS service %#x",
			uint16(sent.peer.Service), uint16(addr.SvcCS))
	}
	parsed, err := segment.ParsePCB(sent.pcb)
	if err != nil {
		t.Fatal(err)
	}
	if len(parsed.Entries) != 2 {
		t.Fatalf("propagated entries = %d, want 2", len(parsed.Entries))
	}
	if !parsed.LastIA().Equal(nodeIATest) {
		t.Errorf("last entry = %v, want the propagating node", parsed.LastIA())
	}
	if parsed.Entries[0].Hop.ConsEgress != 1 || parsed.Entries[1].Hop.ConsIngress != 1 {
		t.Error("hop fields do not record the traversal interfaces")
	}
	if parsed.Entries[1].Hop.ConsEgress != 2 {
		t.Errorf("egress = %d, want 2", parsed.Entries[1].Hop.ConsEgress)
	}
	// The extended beacon must verify.
	for i := range parsed.Entries {
		if _, err := f.engines[iaLineC].Verify(ctx,
			parsed.Entries[i].Signed, parsed.AssociatedData(i)...); err != nil {
			t.Fatalf("propagated entry %d does not verify: %v", i, err)
		}
	}
}

// TestPropagateOnceSendsAnUnenrolledPeerTheFounders checks the propagation
// to a peer that has not enrolled: B holds [A] from the founder and the
// fresher [A2] from the fellow core, and C, not enrolled, receives [A, B]
// alone beside a probe; once C has enrolled it receives both, the founder's
// first, and no probe.
func TestPropagateOnceSendsAnUnenrolledPeerTheFounders(t *testing.T) {
	f := newBeaconFixture(t)
	ctx := context.Background()
	now := time.Now()
	if err := f.beaconer.HandleBeacon(ctx, lineBeacon(t, f, now), 1); err != nil {
		t.Fatal(err)
	}
	if err := f.beaconer.HandleBeacon(ctx, core2Beacon(t, f, now.Add(time.Second)), 3); err != nil {
		t.Fatal(err)
	}
	f.sender.mtx.Lock()
	f.sender.unenrolled = map[addr.IA]bool{iaLineC: true}
	f.sender.mtx.Unlock()
	f.beaconer.propagateOnce(ctx)
	f.beaconer.sends.Wait()
	want := map[addr.IA][][]addr.IA{iaLineC: {{coreIATest, nodeIATest}}}
	if diff := cmp.Diff(want, propagatedHops(t, f)); diff != "" {
		t.Errorf("propagated to the unenrolled peer (-want +got):\n%s", diff)
	}
	f.sender.mtx.Lock()
	probes := slices.Clone(f.sender.probes)
	f.sender.unenrolled = nil
	f.sender.beacons = nil
	f.sender.mtx.Unlock()
	if !slices.Equal(probes, []addr.IA{iaLineC}) {
		t.Errorf("probed %v, want the unenrolled peer %v", probes, iaLineC)
	}

	f.beaconer.propagateOnce(ctx)
	f.beaconer.sends.Wait()
	want = map[addr.IA][][]addr.IA{iaLineC: {{coreIATest, nodeIATest}, {iaCore2Test, nodeIATest}}}
	if diff := cmp.Diff(want, propagatedHops(t, f)); diff != "" {
		t.Errorf("propagated to the enrolled peer (-want +got):\n%s", diff)
	}
	f.sender.mtx.Lock()
	defer f.sender.mtx.Unlock()
	if len(f.sender.probes) != 1 {
		t.Errorf("probes = %v, want none of the enrolled peer", f.sender.probes[1:])
	}
}

// TestOriginationReachesAnUnenrolledPeerFromTheFounderAlone checks the
// origination toward a peer that has not enrolled: the fellow core A2
// originates toward the founder A — a core the TRC names, enrolled whatever
// the record says — but not toward B, which has not enrolled, while the
// founder originates toward B all the same.
func TestOriginationReachesAnUnenrolledPeerFromTheFounderAlone(t *testing.T) {
	f := newBeaconFixture(t)
	ctx := context.Background()
	f.sender.unenrolled = map[addr.IA]bool{nodeIATest: true, coreIATest: true}
	// originated runs one origination pass of the core over the links and
	// returns the peers it sent a beacon.
	originated := func(ia addr.IA, links map[uint16]addr.IA) map[addr.IA]bool {
		t.Helper()
		core, err := NewBeaconer(BeaconerConfig{
			IA:     ia,
			Engine: f.engines[ia],
			MACKey: []byte(testMACKey),
			Store:  f.store,
			DB:     f.pathDB,
			Links:  tableTopic(links),
			Sender: f.sender,
			Core:   true,
		})
		if err != nil {
			t.Fatal(err)
		}
		before := len(snapshotBeacons(t, f))
		core.originateOnce(ctx)
		core.sends.Wait()
		peers := make(map[addr.IA]bool)
		for _, sent := range snapshotBeacons(t, f)[before:] {
			peers[sent.peer.IA] = true
		}
		return peers
	}
	got := originated(iaCore2Test, map[uint16]addr.IA{1: nodeIATest, 2: coreIATest})
	if diff := cmp.Diff(map[addr.IA]bool{coreIATest: true}, got); diff != "" {
		t.Errorf("the fellow core's origination (-want +got):\n%s", diff)
	}
	got = originated(coreIATest, map[uint16]addr.IA{1: nodeIATest, 2: iaCore2Test})
	if diff := cmp.Diff(map[addr.IA]bool{nodeIATest: true, iaCore2Test: true}, got); diff != "" {
		t.Errorf("the founder's origination (-want +got):\n%s", diff)
	}
}

// TestOriginationSkipsPassiveLinks checks the origination's read of the
// modes: the founder originates over its active link, and over a passive
// one only toward a neighbor that has not enrolled, which bootstraps over
// it.
func TestOriginationSkipsPassiveLinks(t *testing.T) {
	f := newBeaconFixture(t)
	ctx := context.Background()
	f.sender.unenrolled = map[addr.IA]bool{iaLineC: true}
	links := new(bus.Topic[bus.LinkState])
	links.Publish(modeState(map[uint16]addr.IA{1: nodeIATest, 2: iaCore2Test, 3: iaLineC}, []uint16{1, 3}))
	core, err := NewBeaconer(BeaconerConfig{
		IA:     coreIATest,
		Engine: f.engines[coreIATest],
		MACKey: []byte(testMACKey),
		Store:  f.store,
		DB:     f.pathDB,
		Links:  links,
		Sender: f.sender,
		Core:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	core.originateOnce(ctx)
	core.sends.Wait()
	got := make(map[addr.IA]bool)
	for _, sent := range snapshotBeacons(t, f) {
		got[sent.peer.IA] = true
	}
	if diff := cmp.Diff(map[addr.IA]bool{iaCore2Test: true, iaLineC: true}, got); diff != "" {
		t.Errorf("the founder's origination (-want +got):\n%s", diff)
	}
}

// TestOriginationRefreshesEachLinkEveryInterval checks the origination's
// records: the founder A originates on every link at its first pass and on
// none at the next, then on every link once an origination interval has
// passed. A new link gets an origination at once; a neighbor that has not
// enrolled gets one every pass; a failed origination goes again at the next
// pass; and a link back from a down verdict gets one at once.
func TestOriginationRefreshesEachLinkEveryInterval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newBeaconFixture(t)
		ctx := context.Background()
		table := map[uint16]addr.IA{1: nodeIATest, 2: iaCore2Test}
		links := tableTopic(table)
		core, err := NewBeaconer(BeaconerConfig{
			IA:     coreIATest,
			Engine: f.engines[coreIATest],
			MACKey: []byte(testMACKey),
			Store:  NewBeaconStore(),
			DB:     f.pathDB,
			Links:  links,
			Sender: f.sender,
			Core:   true,
		})
		if err != nil {
			t.Fatal(err)
		}
		// check runs an origination pass and compares the peers it sent a
		// beacon with want.
		check := func(step string, want ...addr.IA) {
			t.Helper()
			f.sender.mtx.Lock()
			f.sender.beacons = nil
			f.sender.mtx.Unlock()
			core.originateOnce(ctx)
			core.sends.Wait()
			var got []addr.IA
			for _, sent := range snapshotBeacons(t, f) {
				got = append(got, sent.peer.IA)
			}
			slices.Sort(got)
			slices.Sort(want)
			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("%s (-want +got):\n%s", step, diff)
			}
		}
		check("the first pass", nodeIATest, iaCore2Test)
		check("the next pass")
		time.Sleep(OriginationInterval)
		check("an interval on", nodeIATest, iaCore2Test)

		table[3] = iaLineC
		links.Publish(tableState(table))
		check("a new link", iaLineC)

		f.sender.mtx.Lock()
		f.sender.unenrolled = map[addr.IA]bool{iaLineC: true}
		f.sender.mtx.Unlock()
		check("a neighbor that has not enrolled", iaLineC)
		check("the next pass toward it", iaLineC)

		f.sender.mtx.Lock()
		f.sender.unenrolled = nil
		f.sender.failFor = map[addr.IA]error{iaLineC: errors.New("refused")}
		f.sender.mtx.Unlock()
		check("its enrollment, the origination failing")
		f.sender.mtx.Lock()
		f.sender.failFor = nil
		f.sender.mtx.Unlock()
		check("the pass after the failure", iaLineC)
		check("the next pass")

		links.Publish(tableState(table, 1))
		check("B's link down")
		links.Publish(tableState(table))
		check("B's link up", nodeIATest)

		table[1] = iaLineD
		links.Publish(tableState(table))
		check("interface 1 leading to another neighbor", iaLineD)
	})
}

// crossingBeacon builds the beacon the hops forwarded in order to B: the
// first hop originates it, each entry names the next hop, and the last entry
// names B.
func crossingBeacon(
	t *testing.T, f *beaconFixture, now time.Time, hops ...addr.IA) *segment.PCB {

	t.Helper()
	pcb, err := segment.NewPCB(now)
	if err != nil {
		t.Fatal(err)
	}
	for i, ia := range hops {
		opts := segment.EntryOptions{Next: nodeIATest, EgressIfID: 1}
		if i > 0 {
			opts.IngressIfID = 2
		}
		if i+1 < len(hops) {
			opts.Next = hops[i+1]
		}
		if err := pcb.AppendEntry(context.Background(), ia, opts, macFactory(),
			f.engines[ia]); err != nil {
			t.Fatal(err)
		}
	}
	return pcb
}

// beaconerOver builds B's beaconer over the fixture's stores, policy, and
// sender, its link state read from links on every pass.
func beaconerOver(t *testing.T, f *beaconFixture, links *bus.Topic[bus.LinkState]) *Beaconer {
	t.Helper()
	beaconer, err := NewBeaconer(BeaconerConfig{
		IA:     nodeIATest,
		Engine: f.engines[nodeIATest],
		MACKey: []byte(testMACKey),
		Store:  f.store,
		DB:     f.pathDB,
		Links:  links,
		Policy: f.policy,
		Sender: f.sender,
	})
	if err != nil {
		t.Fatal(err)
	}
	return beaconer
}

// propagatedHops returns the ISD-ASes each sent beacon crosses, by the peer
// it was sent to.
func propagatedHops(t *testing.T, f *beaconFixture) map[addr.IA][][]addr.IA {
	t.Helper()
	out := make(map[addr.IA][][]addr.IA)
	for _, sent := range snapshotBeacons(t, f) {
		parsed, err := segment.ParsePCB(sent.pcb)
		if err != nil {
			t.Fatal(err)
		}
		hops := make([]addr.IA, 0, len(parsed.Entries))
		for _, e := range parsed.Entries {
			hops = append(hops, e.IA)
		}
		out[sent.peer.IA] = append(out[sent.peer.IA], hops)
	}
	return out
}

// TestPropagateOnceSkipsNeighborsTheBeaconCrosses checks the loop filter on
// the sending side. Links between non-cores carry beacons both ways, so B —
// under the core A on link 1, beside C on link 2 and D on link 4 — holds
// [A, C, D] from D beside [A] from A: [A, C, D] goes to neither C nor D, each
// of which would discard it as a loop, while [A] reaches both.
func TestPropagateOnceSkipsNeighborsTheBeaconCrosses(t *testing.T) {
	f := newBeaconFixture(t)
	ctx := context.Background()
	b := beaconerOver(t, f, tableTopic(map[uint16]addr.IA{1: coreIATest, 2: iaLineC, 4: iaLineD}))
	now := time.Now()
	if err := b.HandleBeacon(ctx, lineBeacon(t, f, now), 1); err != nil {
		t.Fatal(err)
	}
	if err := b.HandleBeacon(ctx,
		crossingBeacon(t, f, now, coreIATest, iaLineC, iaLineD), 4); err != nil {
		t.Fatal(err)
	}
	b.propagateOnce(ctx)
	b.sends.Wait()

	want := map[addr.IA][][]addr.IA{
		iaLineC: {{coreIATest, nodeIATest}},
		iaLineD: {{coreIATest, nodeIATest}},
	}
	if diff := cmp.Diff(want, propagatedHops(t, f)); diff != "" {
		t.Errorf("propagated hops by peer (-want +got):\n%s", diff)
	}
}

// hopsOf returns the ISD-ASes the candidates' beacons cross, in order.
func hopsOf(cands []beaconing.Candidate) [][]addr.IA {
	out := make([][]addr.IA, 0, len(cands))
	for _, c := range cands {
		hops := make([]addr.IA, 0, len(c.PCB.Entries))
		for _, e := range c.PCB.Entries {
			hops = append(hops, e.IA)
		}
		out = append(out, hops)
	}
	return out
}

// TestBeaconingAsksThePolicyAmongTheRoutesEachReceiverCanTake checks the
// asks and their answers. B — under the core A on link 1, beside C on link 2
// and D on link 4 — holds [A] from A, [A, C] from C, and [A2, D] from D. C,
// which has not enrolled, is asked with [A] alone: [A, C] crosses it, and
// [A2, D] is not the founder's. D is asked with [A] and [A, C], the core A
// never, and B itself, registering, with all three. Each answer, the reverse
// of the order the candidates sort in, goes out in its order.
func TestBeaconingAsksThePolicyAmongTheRoutesEachReceiverCanTake(t *testing.T) {
	f := newBeaconFixture(t)
	ctx := context.Background()
	f.policy.reverse = true
	b := beaconerOver(t, f, tableTopic(map[uint16]addr.IA{1: coreIATest, 2: iaLineC, 4: iaLineD}))
	now := time.Now()
	for _, held := range []struct {
		ingress uint16
		pcb     *segment.PCB
	}{
		{1, lineBeacon(t, f, now)},
		{2, crossingBeacon(t, f, now, coreIATest, iaLineC)},
		{4, crossingBeacon(t, f, now, iaCore2Test, iaLineD)},
	} {
		if err := b.HandleBeacon(ctx, held.pcb, held.ingress); err != nil {
			t.Fatal(err)
		}
	}
	f.sender.mtx.Lock()
	f.sender.unenrolled = map[addr.IA]bool{iaLineC: true}
	f.sender.mtx.Unlock()
	b.propagateOnce(ctx)
	b.registerOnce(ctx)
	b.sends.Wait()

	handed := make(map[addr.IA][][]addr.IA)
	for receiver, ask := range f.policy.recorded() {
		if !ask.founder.Equal(coreIATest) {
			t.Errorf("asked for %v's set with the founder %v, want %v", receiver, ask.founder, coreIATest)
		}
		hops := hopsOf(ask.handed)
		slices.SortFunc(hops, slices.Compare)
		handed[receiver] = hops
	}
	wantHanded := map[addr.IA][][]addr.IA{
		iaLineC:    {{coreIATest}},
		iaLineD:    {{coreIATest}, {coreIATest, iaLineC}},
		nodeIATest: {{coreIATest}, {coreIATest, iaLineC}, {iaCore2Test, iaLineD}},
	}
	if diff := cmp.Diff(wantHanded, handed); diff != "" {
		t.Errorf("candidates handed by receiver (-want +got):\n%s", diff)
	}
	wantSent := map[addr.IA][][]addr.IA{
		iaLineC: {{coreIATest, nodeIATest}},
		iaLineD: {{coreIATest, iaLineC, nodeIATest}, {coreIATest, nodeIATest}},
	}
	if diff := cmp.Diff(wantSent, propagatedHops(t, f)); diff != "" {
		t.Errorf("propagated hops by peer (-want +got):\n%s", diff)
	}
}

// TestChooseKeepsWhatAReceiverStores checks the bound on a set: of an answer
// longer than a receiver's store keeps per interface, the first
// storePerInterface candidates, in the policy's order.
func TestChooseKeepsWhatAReceiverStores(t *testing.T) {
	cands := make([]beaconing.Candidate, storePerInterface+6)
	for i := range cands {
		cands[i] = beaconing.Candidate{Ingress: uint16(i + 1), PCB: &segment.PCB{}}
	}
	policy := &askRecorder{reverse: true}
	b := &Beaconer{policy: policy}
	ingresses := func(cands []beaconing.Candidate) []uint16 {
		out := make([]uint16, len(cands))
		for i, c := range cands {
			out[i] = c.Ingress
		}
		return out
	}
	got := ingresses(b.choose(nodeIATest, coreIATest, cands))
	want := ingresses(policy.recorded()[nodeIATest].answer[:storePerInterface])
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("set's ingresses (-want +got):\n%s", diff)
	}
}

// TestBeaconingDropsARouteWhoseBeaconsStopped checks the window on the
// passes: B holds [A] over link 1, which C receives and B registers until
// two origination intervals pass without a fresher origination; then C
// receives nothing and B registers nothing, though the candidate stays
// stored, until a fresher origination arrives.
func TestBeaconingDropsARouteWhoseBeaconsStopped(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newBeaconFixture(t)
		ctx := context.Background()
		// pass runs a propagation and a registration pass and returns the
		// beacons and registrations they sent.
		pass := func() (int, int) {
			t.Helper()
			f.sender.mtx.Lock()
			f.sender.beacons, f.sender.registrations = nil, nil
			f.sender.mtx.Unlock()
			f.beaconer.propagateOnce(ctx)
			f.beaconer.registerOnce(ctx)
			f.beaconer.sends.Wait()
			f.sender.mtx.Lock()
			defer f.sender.mtx.Unlock()
			return len(f.sender.beacons), len(f.sender.registrations)
		}
		if err := f.beaconer.HandleBeacon(ctx, lineBeacon(t, f, time.Now()), 1); err != nil {
			t.Fatal(err)
		}
		time.Sleep(qualifyingOriginations * OriginationInterval)
		if beacons, regs := pass(); beacons != 1 || regs != 1 {
			t.Fatalf("at the window's end: %d beacons, %d registrations; want 1 and 1", beacons, regs)
		}
		time.Sleep(time.Second)
		if beacons, regs := pass(); beacons != 0 || regs != 0 {
			t.Fatalf("past the window: %d beacons, %d registrations; want none", beacons, regs)
		}
		if got := f.store.Len(); got != 1 {
			t.Fatalf("store length = %d, want the unexpired candidate kept", got)
		}
		if err := f.beaconer.HandleBeacon(ctx, lineBeacon(t, f, time.Now()), 1); err != nil {
			t.Fatal(err)
		}
		if beacons, regs := pass(); beacons != 1 || regs != 1 {
			t.Errorf("after a fresher origination: %d beacons, %d registrations; want 1 and 1",
				beacons, regs)
		}
	})
}

// TestQualifyingRidesOutADownLinksFlap checks the down links' hold: the route
// B holds over link 1 keeps qualifying while the link has been down for less
// than downIntervals propagation intervals, stops once it has been down that
// long, its candidate kept, and qualifies again once the link is back up, a
// later down verdict starting the hold anew.
func TestQualifyingRidesOutADownLinksFlap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newBeaconFixture(t)
		ctx := context.Background()
		table := map[uint16]addr.IA{1: coreIATest, 2: iaLineC, 3: iaCore2Test}
		if err := f.beaconer.HandleBeacon(ctx, lineBeacon(t, f, time.Now()), 1); err != nil {
			t.Fatal(err)
		}
		// qualifying publishes the state whose down interfaces' verdicts are
		// down and returns how many routes qualify in it.
		qualifying := func(down ...uint16) int {
			state := tableState(table, down...)
			f.links.Publish(state)
			return len(f.beaconer.qualifying(state))
		}
		if got := qualifying(1); got != 1 {
			t.Fatalf("as link 1 goes down: %d qualifying, want 1", got)
		}
		time.Sleep(downIntervals*PropagationInterval - time.Second)
		if got := qualifying(1); got != 1 {
			t.Fatalf("within the hold: %d qualifying, want 1", got)
		}
		time.Sleep(time.Second)
		if got := qualifying(1); got != 0 {
			t.Fatalf("past the hold: %d qualifying, want 0", got)
		}
		if got := qualifying(); got != 1 {
			t.Fatalf("back up: %d qualifying, want 1", got)
		}
		if got := qualifying(1); got != 1 {
			t.Errorf("down again: %d qualifying, want 1, the hold starting anew", got)
		}
	})
}

// TestPropagateOnceEndsARoundAtAFailedCall checks a neighbor's round: B —
// under the core A on link 1, beside C on link 2 and D on link 4 — holds [A]
// and [A, D], both bound for C. A call to C that fails short of C's answer,
// a refused dial, ends C's round at its first beacon, while a beacon C
// rejects as invalid leaves the other to go; D gets its beacon either way.
func TestPropagateOnceEndsARoundAtAFailedCall(t *testing.T) {
	for _, tc := range []struct {
		name  string
		code  connect.Code
		calls int
	}{
		{"a refused dial", connect.CodeUnavailable, 1},
		{"a rejected beacon", connect.CodeInvalidArgument, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newBeaconFixture(t)
			ctx := context.Background()
			b := beaconerOver(t, f, tableTopic(map[uint16]addr.IA{1: coreIATest, 2: iaLineC, 4: iaLineD}))
			now := time.Now()
			if err := b.HandleBeacon(ctx, lineBeacon(t, f, now), 1); err != nil {
				t.Fatal(err)
			}
			if err := b.HandleBeacon(ctx, crossingBeacon(t, f, now, coreIATest, iaLineD), 4); err != nil {
				t.Fatal(err)
			}
			f.sender.mtx.Lock()
			f.sender.failFor = map[addr.IA]error{iaLineC: connect.NewError(tc.code, errors.New("refused"))}
			f.sender.mtx.Unlock()
			b.propagateOnce(ctx)
			b.sends.Wait()

			f.sender.mtx.Lock()
			calls := f.sender.attempts[iaLineC]
			f.sender.mtx.Unlock()
			if calls != tc.calls {
				t.Errorf("calls to C = %d, want %d", calls, tc.calls)
			}
			want := map[addr.IA][][]addr.IA{iaLineD: {{coreIATest, nodeIATest}}}
			if diff := cmp.Diff(want, propagatedHops(t, f)); diff != "" {
				t.Errorf("propagated hops by peer (-want +got):\n%s", diff)
			}
		})
	}
}

// TestPropagateOnceSendsEachRouteOnce checks the records: B holds [A] over
// link 1, which C receives at the first pass and not at the second. A
// fresher origination of the route goes out at the next pass, and a route
// that joins C's set, [A2] over link 3, goes out alone.
func TestPropagateOnceSendsEachRouteOnce(t *testing.T) {
	f := newBeaconFixture(t)
	ctx := context.Background()
	// pass runs a propagation pass and returns what C received.
	pass := func() [][]addr.IA {
		t.Helper()
		f.sender.mtx.Lock()
		f.sender.beacons = nil
		f.sender.mtx.Unlock()
		f.beaconer.propagateOnce(ctx)
		f.beaconer.sends.Wait()
		return propagatedHops(t, f)[iaLineC]
	}
	now := time.Now()
	if err := f.beaconer.HandleBeacon(ctx, lineBeacon(t, f, now), 1); err != nil {
		t.Fatal(err)
	}
	line := [][]addr.IA{{coreIATest, nodeIATest}}
	if diff := cmp.Diff(line, pass()); diff != "" {
		t.Errorf("the first pass (-want +got):\n%s", diff)
	}
	if got := pass(); len(got) != 0 {
		t.Errorf("the second pass sent C %v, want nothing: C holds the route", got)
	}
	if err := f.beaconer.HandleBeacon(ctx, lineBeacon(t, f, now.Add(time.Second)), 1); err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(line, pass()); diff != "" {
		t.Errorf("after a fresher origination (-want +got):\n%s", diff)
	}
	if err := f.beaconer.HandleBeacon(ctx, core2Beacon(t, f, now), 3); err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff([][]addr.IA{{iaCore2Test, nodeIATest}}, pass()); diff != "" {
		t.Errorf("after a route joined C's set (-want +got):\n%s", diff)
	}
}

// TestPropagateOnceRecordsWhatAnEnrolledNeighborTook checks whose deliveries
// count: C, not enrolled, receives the founder's route [A, B] at every pass,
// for it stores none of them. Once C has enrolled it receives its set, [A, B]
// again beside [A2, B], and then nothing. Shown as not enrolled again, it
// loses its records, so its enrollment brings the whole set anew.
func TestPropagateOnceRecordsWhatAnEnrolledNeighborTook(t *testing.T) {
	f := newBeaconFixture(t)
	ctx := context.Background()
	now := time.Now()
	if err := f.beaconer.HandleBeacon(ctx, lineBeacon(t, f, now), 1); err != nil {
		t.Fatal(err)
	}
	if err := f.beaconer.HandleBeacon(ctx, core2Beacon(t, f, now), 3); err != nil {
		t.Fatal(err)
	}
	// pass runs a propagation pass, C enrolled or not, and returns what C
	// received.
	pass := func(enrolled bool) [][]addr.IA {
		t.Helper()
		f.sender.mtx.Lock()
		f.sender.beacons = nil
		f.sender.unenrolled = map[addr.IA]bool{iaLineC: !enrolled}
		f.sender.mtx.Unlock()
		f.beaconer.propagateOnce(ctx)
		f.beaconer.sends.Wait()
		return propagatedHops(t, f)[iaLineC]
	}
	founders := [][]addr.IA{{coreIATest, nodeIATest}}
	set := [][]addr.IA{{coreIATest, nodeIATest}, {iaCore2Test, nodeIATest}}
	for i, step := range []struct {
		enrolled bool
		want     [][]addr.IA
	}{
		{false, founders},
		{false, founders},
		{true, set},
		{true, nil},
		{false, founders},
		{true, set},
	} {
		if diff := cmp.Diff(step.want, pass(step.enrolled)); diff != "" {
			t.Errorf("pass %d, C enrolled %v (-want +got):\n%s", i+1, step.enrolled, diff)
		}
	}
}

// TestPropagateOnceSendsAgainWhatALinkMissed checks the records' loss: C
// holds [A, B] after the first pass, but a link that sits out a pass — down,
// or passive toward C — loses its records, so the pass after its return
// sends C the route again, as does the pass after the route returns to C's
// set, its arrival link having turned passive and active again.
func TestPropagateOnceSendsAgainWhatALinkMissed(t *testing.T) {
	f := newBeaconFixture(t)
	ctx := context.Background()
	table := map[uint16]addr.IA{1: coreIATest, 2: iaLineC, 3: iaCore2Test}
	if err := f.beaconer.HandleBeacon(ctx, lineBeacon(t, f, time.Now()), 1); err != nil {
		t.Fatal(err)
	}
	// pass runs a propagation pass over the state and returns how many
	// beacons C received.
	pass := func(state bus.LinkState) int {
		t.Helper()
		f.links.Publish(state)
		f.sender.mtx.Lock()
		f.sender.beacons = nil
		f.sender.mtx.Unlock()
		f.beaconer.propagateOnce(ctx)
		f.beaconer.sends.Wait()
		return len(propagatedHops(t, f)[iaLineC])
	}
	for i, step := range []struct {
		name  string
		state bus.LinkState
		want  int
	}{
		{"the first pass", tableState(table), 1},
		{"the next pass", tableState(table), 0},
		{"C's link down", tableState(table, 2), 0},
		{"C's link up", tableState(table), 1},
		{"C's link passive", modeState(table, []uint16{2}), 0},
		{"C's link active", tableState(table), 1},
		{"the arrival link passive", modeState(table, []uint16{1}), 0},
		{"the arrival link active", tableState(table), 1},
		{"the next pass", tableState(table), 0},
	} {
		if got := pass(step.state); got != step.want {
			t.Errorf("pass %d, %s: C received %d beacons, want %d", i+1, step.name, got, step.want)
		}
	}
}

// TestPropagateOnceRecordsPerNeighbor checks whose records a link holds: C
// holds [A, B] over interface 2 after the first pass, and once interface 2
// leads to D instead, D receives the route at the next pass.
func TestPropagateOnceRecordsPerNeighbor(t *testing.T) {
	f := newBeaconFixture(t)
	ctx := context.Background()
	if err := f.beaconer.HandleBeacon(ctx, lineBeacon(t, f, time.Now()), 1); err != nil {
		t.Fatal(err)
	}
	f.beaconer.propagateOnce(ctx)
	f.beaconer.sends.Wait()
	f.links.Publish(tableState(map[uint16]addr.IA{1: coreIATest, 2: iaLineD, 3: iaCore2Test}))
	f.beaconer.propagateOnce(ctx)
	f.beaconer.sends.Wait()
	want := map[addr.IA][][]addr.IA{
		iaLineC: {{coreIATest, nodeIATest}},
		iaLineD: {{coreIATest, nodeIATest}},
	}
	if diff := cmp.Diff(want, propagatedHops(t, f)); diff != "" {
		t.Errorf("propagated hops by peer (-want +got):\n%s", diff)
	}
}

// TestPropagateOnceSendsAgainWhatItFailedToDeliver checks a failed
// delivery's records: B holds [A] and [A, D], both bound for C. A refused
// dial delivers neither, and the next pass sends both. Of their next
// originations, the beacon C rejects loses its record alone, and the pass
// after sends it alone.
func TestPropagateOnceSendsAgainWhatItFailedToDeliver(t *testing.T) {
	f := newBeaconFixture(t)
	ctx := context.Background()
	b := beaconerOver(t, f, tableTopic(map[uint16]addr.IA{1: coreIATest, 2: iaLineC, 4: iaLineD}))
	// originate has B hold fresh originations of [A] and [A, D].
	originate := func(now time.Time) {
		t.Helper()
		if err := b.HandleBeacon(ctx, lineBeacon(t, f, now), 1); err != nil {
			t.Fatal(err)
		}
		if err := b.HandleBeacon(ctx, crossingBeacon(t, f, now, coreIATest, iaLineD), 4); err != nil {
			t.Fatal(err)
		}
	}
	// pass runs a propagation pass and returns what C received.
	pass := func() [][]addr.IA {
		t.Helper()
		f.sender.mtx.Lock()
		f.sender.beacons = nil
		f.sender.mtx.Unlock()
		b.propagateOnce(ctx)
		b.sends.Wait()
		return propagatedHops(t, f)[iaLineC]
	}
	now := time.Now()
	originate(now)
	f.sender.mtx.Lock()
	f.sender.failFor = map[addr.IA]error{
		iaLineC: connect.NewError(connect.CodeUnavailable, errors.New("refused")),
	}
	f.sender.mtx.Unlock()
	if got := pass(); len(got) != 0 {
		t.Fatalf("under a refused dial C received %v, want nothing", got)
	}
	f.sender.mtx.Lock()
	f.sender.failFor = nil
	f.sender.mtx.Unlock()
	both := [][]addr.IA{{coreIATest, nodeIATest}, {coreIATest, iaLineD, nodeIATest}}
	if diff := cmp.Diff(both, pass()); diff != "" {
		t.Fatalf("after the refused dial (-want +got):\n%s", diff)
	}

	originate(now.Add(time.Second))
	f.sender.mtx.Lock()
	f.sender.refuse = map[addr.IA]int{iaLineC: 1}
	f.sender.mtx.Unlock()
	if diff := cmp.Diff(both[1:], pass()); diff != "" {
		t.Fatalf("with the first beacon rejected (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff(both[:1], pass()); diff != "" {
		t.Errorf("after the rejection (-want +got):\n%s", diff)
	}
	if got := pass(); len(got) != 0 {
		t.Errorf("once both were delivered C received %v, want nothing", got)
	}
}

// TestBeaconerForgetsByTheLatestLinkState checks the store's forgetting
// against a pass whose link state predates a link: the older state binds
// interface 5 to D, the newer to the core A, over which a candidate then
// arrives. The pass over the older state selects nothing, its table binding
// interface 5 to D rather than A, and the store keeps the candidate, which
// goes at the first pass once the latest state binds the interface to D again.
func TestBeaconerForgetsByTheLatestLinkState(t *testing.T) {
	f := newBeaconFixture(t)
	stale := tableState(map[uint16]addr.IA{2: iaLineC, 3: iaCore2Test, 5: iaLineD})
	f.links.Publish(tableState(map[uint16]addr.IA{2: iaLineC, 3: iaCore2Test, 5: coreIATest}))
	if err := f.beaconer.HandleBeacon(context.Background(), lineBeacon(t, f, time.Now()), 5); err != nil {
		t.Fatal(err)
	}
	if got := len(f.beaconer.qualifying(stale)); got != 0 {
		t.Errorf("the pass over the older state selected %d candidates, want none", got)
	}
	if got := f.store.Len(); got != 1 {
		t.Fatalf("the store holds %d candidates after a pass over an older state, want the newer link's", got)
	}
	f.links.Publish(stale)
	f.beaconer.qualifying(stale)
	if got := f.store.Len(); got != 0 {
		t.Errorf("the store holds %d candidates once the latest state bound their interface to D, want none", got)
	}
}

// TestBeaconerSkipsCandidatesOfDepartedInterfaces checks the candidates the
// passes select against the link table of the moment. B holds [A] from the
// core over link 1 and [A, C] from C over link 2; then the core's link
// re-establishes at interface 5, C's at 6, and interface 2, revived, names
// D. Every held candidate names an interface that no longer leads to its
// sender, so B propagates and terminates none of them — [A, C] would return
// to C as a loop, and either would publish a hop through an interface that
// no longer carries it — and its store forgets them. A fresh beacon over
// interface 5 then propagates and terminates through it.
func TestBeaconerSkipsCandidatesOfDepartedInterfaces(t *testing.T) {
	f := newBeaconFixture(t)
	ctx := context.Background()
	links := tableTopic(map[uint16]addr.IA{1: coreIATest, 2: iaLineC})
	b := beaconerOver(t, f, links)
	now := time.Now()
	if err := b.HandleBeacon(ctx, lineBeacon(t, f, now), 1); err != nil {
		t.Fatal(err)
	}
	if err := b.HandleBeacon(ctx, crossingBeacon(t, f, now, coreIATest, iaLineC), 2); err != nil {
		t.Fatal(err)
	}

	links.Publish(tableState(map[uint16]addr.IA{5: coreIATest, 6: iaLineC, 2: iaLineD}))
	b.propagateOnce(ctx)
	b.registerOnce(ctx)
	b.sends.Wait()
	if got := propagatedHops(t, f); len(got) != 0 {
		t.Fatalf("propagated %v over departed interfaces, want nothing", got)
	}
	if got := f.store.Len(); got != 0 {
		t.Errorf("the store holds %d candidates over departed interfaces, want none", got)
	}
	ups, err := f.pathDB.Get(ctx, pathdb.Query{Type: pathdb.SegmentTypeUp})
	if err != nil {
		t.Fatal(err)
	}
	if len(ups) != 0 {
		t.Fatalf("up segments = %d over departed interfaces, want none", len(ups))
	}
	f.sender.mtx.Lock()
	regs := len(f.sender.registrations)
	f.sender.mtx.Unlock()
	if regs != 0 {
		t.Fatalf("registrations = %d over departed interfaces, want none", regs)
	}

	// A fresh beacon over the core's new interface.
	if err := b.HandleBeacon(ctx, lineBeacon(t, f, now.Add(time.Second)), 5); err != nil {
		t.Fatal(err)
	}
	b.propagateOnce(ctx)
	b.registerOnce(ctx)
	b.sends.Wait()
	want := map[addr.IA][][]addr.IA{
		iaLineC: {{coreIATest, nodeIATest}},
		iaLineD: {{coreIATest, nodeIATest}},
	}
	if diff := cmp.Diff(want, propagatedHops(t, f)); diff != "" {
		t.Errorf("propagated hops by peer (-want +got):\n%s", diff)
	}
	for _, sent := range snapshotBeacons(t, f) {
		parsed, err := segment.ParsePCB(sent.pcb)
		if err != nil {
			t.Fatal(err)
		}
		if in := parsed.Entries[1].Hop.ConsIngress; in != 5 {
			t.Errorf("beacon to %v enters B at interface %d, want 5", sent.peer.IA, in)
		}
	}
	ups, err = f.pathDB.Get(ctx, pathdb.Query{Type: pathdb.SegmentTypeUp})
	if err != nil {
		t.Fatal(err)
	}
	if len(ups) != 1 {
		t.Fatalf("up segments = %d, want the fresh beacon's alone", len(ups))
	}
	if in := ups[0].PCB.Entries[len(ups[0].PCB.Entries)-1].Hop.ConsIngress; in != 5 {
		t.Errorf("up segment enters B at interface %d, want 5", in)
	}
}

// TestBeaconerReturnsTrustDBFailures checks the logged retry of a failed
// read of the pinned TRC: with the trust database closed, the reception
// check refuses the beacon with the failure, and the propagation and core
// termination passes skip their round, sending nothing.
func TestBeaconerReturnsTrustDBFailures(t *testing.T) {
	f := newBeaconFixture(t)
	ctx := context.Background()
	if err := f.beaconer.HandleBeacon(ctx, lineBeacon(t, f, time.Now()), 1); err != nil {
		t.Fatal(err)
	}
	late := lineBeacon(t, f, time.Now())
	if err := f.db.Close(); err != nil {
		t.Fatal(err)
	}

	if err := f.beaconer.HandleBeacon(ctx, late, 1); err == nil {
		t.Error("a beacon was accepted with the trust database unreadable")
	}
	f.beaconer.propagateOnce(ctx)
	f.beaconer.sends.Wait()
	f.beaconer.registerCoreOnce(ctx)
	f.sender.mtx.Lock()
	defer f.sender.mtx.Unlock()
	if len(f.sender.beacons) != 0 {
		t.Errorf("sent %d beacons with the trust database unreadable, want none",
			len(f.sender.beacons))
	}
}

// TestPropagateOnceDeclaresLatency checks the entry's declaration: the
// propagated entry declares the egress link's estimate in the latency
// topic's last event — the window's echo round trip halved — and an egress
// the event lacks declares nothing. The declaration sits in the signed body
// the signature covers.
func TestPropagateOnceDeclaresLatency(t *testing.T) {
	f := newBeaconFixture(t)
	ctx := context.Background()
	f.beaconer.latencies = new(bus.Topic[bus.LinkLatencies])
	f.beaconer.latencies.Publish(bus.NewLinkLatencies(map[uint16]time.Duration{2: 4 * time.Millisecond}))

	pcb := lineBeacon(t, f, time.Now())
	if err := f.beaconer.HandleBeacon(ctx, pcb, 1); err != nil {
		t.Fatal(err)
	}
	f.beaconer.propagateOnce(ctx)
	f.beaconer.sends.Wait()

	// sentBeacons snapshots the sent beacons.
	sentBeacons := func() []*cppb.PathSegment {
		f.sender.mtx.Lock()
		defer f.sender.mtx.Unlock()
		out := make([]*cppb.PathSegment, len(f.sender.beacons))
		for i, b := range f.sender.beacons {
			out[i] = b.pcb
		}
		return out
	}
	sent := sentBeacons()
	if len(sent) != 1 {
		t.Fatalf("sent beacons = %d, want 1", len(sent))
	}
	parsed, err := segment.ParsePCB(sent[0])
	if err != nil {
		t.Fatal(err)
	}
	want := map[segment.LinkID]time.Duration{
		{IA: nodeIATest, IfID: 2}: 4 * time.Millisecond,
	}
	if diff := cmp.Diff(want, parsed.Entries[1].Latency); diff != "" {
		t.Errorf("propagated declaration (-want +got):\n%s", diff)
	}
	// The upstream entry carries no declaration of its own here, and the
	// signature of the declaring entry verifies over what it declared.
	if parsed.Entries[0].Latency != nil {
		t.Errorf("upstream entry declares %v, want nothing", parsed.Entries[0].Latency)
	}
	if _, err := f.engines[iaLineC].Verify(ctx,
		parsed.Entries[1].Signed, parsed.AssociatedData(1)...); err != nil {
		t.Fatalf("declaring entry does not verify: %v", err)
	}

	// An egress the latencies lack declares nothing, from the route's next
	// origination on: a declaration rides the origination it extends.
	f.beaconer.latencies.Publish(bus.NewLinkLatencies(nil))
	fresher := lineBeacon(t, f, time.Now().Add(time.Second))
	if err := f.beaconer.HandleBeacon(ctx, fresher, 1); err != nil {
		t.Fatal(err)
	}
	f.sender.mtx.Lock()
	f.sender.beacons = nil
	f.sender.mtx.Unlock()
	f.beaconer.propagateOnce(ctx)
	f.beaconer.sends.Wait()
	sent = sentBeacons()
	if len(sent) != 1 {
		t.Fatalf("sent beacons = %d, want 1", len(sent))
	}
	parsed, err = segment.ParsePCB(sent[0])
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Entries[1].Latency != nil {
		t.Errorf("entry without an estimate declares %v, want nothing",
			parsed.Entries[1].Latency)
	}
}

// TestRegisterOnce checks termination per Section 3.1.1 and registration per
// Sections 3.1.2 and 3.1.3: the up segment lands in the local path database,
// the down segment at the core.
func TestRegisterOnce(t *testing.T) {
	f := newBeaconFixture(t)
	ctx := context.Background()

	pcb := lineBeacon(t, f, time.Now())
	if err := f.beaconer.HandleBeacon(ctx, pcb, 1); err != nil {
		t.Fatal(err)
	}
	f.beaconer.registerOnce(ctx)
	f.beaconer.sends.Wait()

	ups, err := f.pathDB.Get(ctx, pathdb.Query{Type: pathdb.SegmentTypeUp})
	if err != nil {
		t.Fatal(err)
	}
	if len(ups) != 1 {
		t.Fatalf("up segments = %d, want 1", len(ups))
	}
	up := ups[0]
	if !up.FirstIA().Equal(coreIATest) || !up.LastIA().Equal(nodeIATest) {
		t.Errorf("up segment = %v..%v, want %v..%v",
			up.FirstIA(), up.LastIA(), coreIATest, nodeIATest)
	}
	last := up.PCB.Entries[len(up.PCB.Entries)-1]
	if !last.Next.IsZero() || last.Hop.ConsEgress != 0 {
		t.Error("up segment's terminating entry sets next AS or egress")
	}

	f.sender.mtx.Lock()
	defer f.sender.mtx.Unlock()
	if len(f.sender.registrations) != 1 {
		t.Fatalf("registrations = %d, want 1", len(f.sender.registrations))
	}
	reg := f.sender.registrations[0]
	if !reg.peer.IA.Equal(coreIATest) {
		t.Errorf("registered with %v, want the core", reg.peer.IA)
	}
	if len(reg.segments) != 1 {
		t.Fatalf("registered segments = %d, want 1", len(reg.segments))
	}
}

// TestCoreTierBeaconerRunsTheCoreLoops checks the core tier's loops on the
// beaconer the widened selection builds: it originates on every link — the
// core link included — propagates its stored candidates to non-core
// neighbors alone, and terminates the beacons received over core links into
// core segments, registering none. A normal node's loops are
// TestPropagateOnce's and TestRegisterOnce's, unchanged.
func TestCoreTierBeaconerRunsTheCoreLoops(t *testing.T) {
	f := newBeaconFixture(t)
	ctx := context.Background()

	// The core A under test: the child B on link 1, the fellow core A2 on
	// link 2.
	core, err := NewBeaconer(BeaconerConfig{
		IA:     coreIATest,
		Engine: f.engines[coreIATest],
		MACKey: []byte(testMACKey),
		Store:  f.store,
		DB:     f.pathDB,
		Links:  tableTopic(map[uint16]addr.IA{1: nodeIATest, 2: iaCore2Test}),
		Policy: f.policy,
		Sender: f.sender,
		Core:   true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Origination reaches every link, the core link included: the drafts'
	// own sentence for cores, which originate over core and parent-child
	// links alike.
	core.originateOnce(ctx)
	core.sends.Wait()
	originated := snapshotBeacons(t, f)
	peers := make(map[addr.IA]bool)
	for _, sent := range originated {
		peers[sent.peer.IA] = true
		if sent.peer.Service != addr.SvcCS {
			t.Errorf("beacon to %v = service %#x, want the CS service",
				sent.peer.IA, uint16(sent.peer.Service))
		}
		parsed, err := segment.ParsePCB(sent.pcb)
		if err != nil {
			t.Fatal(err)
		}
		if len(parsed.Entries) != 1 || !parsed.FirstIA().Equal(coreIATest) {
			t.Errorf("originated beacon = %v, want the core's own single entry", parsed.Entries)
		}
	}
	if !peers[nodeIATest] || !peers[iaCore2Test] {
		t.Fatalf("origination reached %v, want the child and the core link alike", peers)
	}

	// The fellow core's beacon arrives over the core link and propagates to
	// the non-core neighbor alone: the route crosses the fellow core, which
	// would discard it.
	fromCore2, err := segment.NewPCB(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := fromCore2.AppendEntry(ctx, iaCore2Test, segment.EntryOptions{
		Next:       coreIATest,
		EgressIfID: 1,
	}, macFactory(), f.engines[iaCore2Test]); err != nil {
		t.Fatal(err)
	}
	if err := core.HandleBeacon(ctx, fromCore2, 2); err != nil {
		t.Fatalf("handle core beacon: %v", err)
	}
	core.propagateOnce(ctx)
	core.sends.Wait()
	propagated := snapshotBeacons(t, f)[len(originated):]
	if len(propagated) != 1 {
		t.Fatalf("propagated %d beacons, want 1 to the non-core neighbor alone", len(propagated))
	}
	if !propagated[0].peer.IA.Equal(nodeIATest) {
		t.Errorf("propagated to %v, want the non-core neighbor", propagated[0].peer.IA)
	}
	parsed, err := segment.ParsePCB(propagated[0].pcb)
	if err != nil {
		t.Fatal(err)
	}
	if len(parsed.Entries) != 2 || !parsed.FirstIA().Equal(iaCore2Test) ||
		!parsed.LastIA().Equal(coreIATest) {

		t.Errorf("propagated beacon = %v, want [A2, A]", parsed.Entries)
	}

	// Termination: the core-link beacon becomes a core segment in the core's
	// own database, and no up segment or registration leaves the core.
	core.registerCoreOnce(ctx)
	segs, err := f.pathDB.Get(ctx, pathdb.Query{Type: pathdb.SegmentTypeCore})
	if err != nil {
		t.Fatal(err)
	}
	if len(segs) != 1 || !segs[0].FirstIA().Equal(iaCore2Test) ||
		!segs[0].LastIA().Equal(coreIATest) {

		t.Fatalf("core segments = %v, want [A2, A] alone", segs)
	}
	if ups, err := f.pathDB.Get(ctx, pathdb.Query{Type: pathdb.SegmentTypeUp}); err != nil {
		t.Fatal(err)
	} else if len(ups) != 0 {
		t.Errorf("up segments = %d, want 0: the core registers none", len(ups))
	}
	f.sender.mtx.Lock()
	regs := len(f.sender.registrations)
	f.sender.mtx.Unlock()
	if regs != 0 {
		t.Errorf("registrations = %d, want 0: core segments stay local", regs)
	}
}

// snapshotBeacons returns the sender's recorded beacons under the lock.
func snapshotBeacons(t *testing.T, f *beaconFixture) []sentBeacon {
	t.Helper()
	f.sender.mtx.Lock()
	defer f.sender.mtx.Unlock()
	return append([]sentBeacon(nil), f.sender.beacons...)
}

// iaCore3Test is the third core of the core line.
var iaCore3Test = addr.MustIAFrom(20, 0xff0000000006)

// coreLineFixture is a line of three cores the TRC names — the founder A,
// the core A2 under test, and A3 — beside C, a non-core under A2: A2 links A
// on interface 1, A3 on 2, and C on 4.
type coreLineFixture struct {
	engines  map[addr.IA]*trust.Engine
	pathDB   pathdb.DB
	store    *BeaconStore
	sender   *fakeSender
	policy   *askRecorder
	beaconer *Beaconer
}

func newCoreLineFixture(t *testing.T) *coreLineFixture {
	t.Helper()
	founder := newFounderOf(t, coreIATest, iaCore2Test, iaCore3Test)
	pathDB, err := pathdbbbolt.New(filepath.Join(founder.Dir, "path.db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pathDB.Close() })
	f := &coreLineFixture{
		engines: make(map[addr.IA]*trust.Engine),
		pathDB:  pathDB,
		store:   NewBeaconStore(),
		sender:  &fakeSender{},
		policy:  &askRecorder{},
	}
	for _, ia := range []addr.IA{coreIATest, iaCore2Test, iaCore3Test, iaLineC} {
		f.engines[ia] = founder.Engine(t, ia)
	}
	f.beaconer, err = NewBeaconer(BeaconerConfig{
		IA:     iaCore2Test,
		Engine: f.engines[iaCore2Test],
		MACKey: []byte(testMACKey),
		Store:  f.store,
		DB:     pathDB,
		Links:  tableTopic(map[uint16]addr.IA{1: coreIATest, 2: iaCore3Test, 4: iaLineC}),
		Policy: f.policy,
		Sender: f.sender,
		Core:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// route builds the beacon that crosses the ASes in order and arrives at A2,
// each entry signed by its AS, each leaving by interface 7 and entering by
// interface 8.
func (f *coreLineFixture) route(t *testing.T, now time.Time, ias ...addr.IA) *segment.PCB {
	t.Helper()
	pcb, err := segment.NewPCB(now)
	if err != nil {
		t.Fatal(err)
	}
	for i, ia := range ias {
		opts := segment.EntryOptions{Next: iaCore2Test, EgressIfID: 7}
		if i > 0 {
			opts.IngressIfID = 8
		}
		if i < len(ias)-1 {
			opts.Next = ias[i+1]
		}
		if err := pcb.AppendEntry(context.Background(), ia, opts, macFactory(), f.engines[ia]); err != nil {
			t.Fatal(err)
		}
	}
	reparsed, err := segment.ParsePCB(pcb.PB)
	if err != nil {
		t.Fatal(err)
	}
	return reparsed
}

// propagated returns the ASes each beacon the sender sent crosses, by peer.
func (f *coreLineFixture) propagated(t *testing.T) map[addr.IA][][]addr.IA {
	t.Helper()
	f.sender.mtx.Lock()
	defer f.sender.mtx.Unlock()
	out := make(map[addr.IA][][]addr.IA)
	for _, sent := range f.sender.beacons {
		parsed, err := segment.ParsePCB(sent.pcb)
		if err != nil {
			t.Fatal(err)
		}
		var hops []addr.IA
		for _, e := range parsed.Entries {
			hops = append(hops, e.IA)
		}
		out[sent.peer.IA] = append(out[sent.peer.IA], hops)
	}
	return out
}

// TestCorePropagatesAcrossCores checks a core's propagation toward the
// cores it links to: A2 holds [A] from the founder and [A3] from A3, and
// sends each core the other's route extended with its own entry, never a
// route back to the core it crosses, while the non-core C receives both.
func TestCorePropagatesAcrossCores(t *testing.T) {
	f := newCoreLineFixture(t)
	ctx := context.Background()
	now := time.Now()
	if err := f.beaconer.HandleBeacon(ctx, f.route(t, now, coreIATest), 1); err != nil {
		t.Fatal(err)
	}
	if err := f.beaconer.HandleBeacon(ctx, f.route(t, now, iaCore3Test), 2); err != nil {
		t.Fatal(err)
	}
	f.beaconer.propagateOnce(ctx)
	f.beaconer.sends.Wait()
	want := map[addr.IA][][]addr.IA{
		coreIATest:  {{iaCore3Test, iaCore2Test}},
		iaCore3Test: {{coreIATest, iaCore2Test}},
		iaLineC:     {{coreIATest, iaCore2Test}, {iaCore3Test, iaCore2Test}},
	}
	if diff := cmp.Diff(want, f.propagated(t)); diff != "" {
		t.Errorf("propagated (-want +got):\n%s", diff)
	}
}

// TestCoreTerminatesAChainOfCores checks a core's reception and
// termination of a route across cores: [A, A3] arriving from A3 is stored,
// and terminates into the core segment [A, A3, A2], which a core reaches A
// over without a link to it.
func TestCoreTerminatesAChainOfCores(t *testing.T) {
	f := newCoreLineFixture(t)
	ctx := context.Background()
	if err := f.beaconer.HandleBeacon(ctx, f.route(t, time.Now(), coreIATest, iaCore3Test), 2); err != nil {
		t.Fatalf("handle a route of cores: %v", err)
	}
	f.beaconer.registerCoreOnce(ctx)
	segs, err := f.pathDB.Get(ctx, pathdb.Query{Type: pathdb.SegmentTypeCore})
	if err != nil {
		t.Fatal(err)
	}
	var got [][]addr.IA
	for _, seg := range segs {
		var hops []addr.IA
		for _, e := range seg.PCB.Entries {
			hops = append(hops, e.IA)
		}
		got = append(got, hops)
	}
	if diff := cmp.Diff([][]addr.IA{{coreIATest, iaCore3Test, iaCore2Test}}, got); diff != "" {
		t.Errorf("core segments (-want +got):\n%s", diff)
	}
}

// TestCoreRefusesARouteAcrossANonCore checks a core's reception rule: a
// route that crosses a non-core — [A, C] arriving from C — is refused with
// the non-core named before the store sees it, while a non-core takes the
// same route.
func TestCoreRefusesARouteAcrossANonCore(t *testing.T) {
	f := newCoreLineFixture(t)
	ctx := context.Background()
	err := f.beaconer.HandleBeacon(ctx, f.route(t, time.Now(), coreIATest, iaLineC), 4)
	if err == nil || !strings.Contains(err.Error(), iaLineC.String()) {
		t.Fatalf("error = %v, want the non-core named", err)
	}
	if got := f.store.Len(); got != 0 {
		t.Errorf("store length = %d, want 0", got)
	}

	b := newBeaconFixture(t)
	nonCore := beaconerOver(t, b, tableTopic(map[uint16]addr.IA{2: iaLineC}))
	pcb, err := segment.NewPCB(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for i, ia := range []addr.IA{coreIATest, iaLineC} {
		opts := segment.EntryOptions{Next: iaLineC, EgressIfID: 7}
		if i > 0 {
			opts = segment.EntryOptions{Next: nodeIATest, IngressIfID: 8, EgressIfID: 2}
		}
		if err := pcb.AppendEntry(ctx, ia, opts, macFactory(), b.engines[ia]); err != nil {
			t.Fatal(err)
		}
	}
	if err := nonCore.HandleBeacon(ctx, pcb, 2); err != nil {
		t.Errorf("a non-core refused the route across a non-core: %v", err)
	}
}

// TestUnnamedCoreSendsNothingTowardACore checks the rule for a node the TRC
// does not name a core, a core configured to join among them: holding [A],
// it sends the route to the non-core C alone, and nothing to the cores it
// links to.
func TestUnnamedCoreSendsNothingTowardACore(t *testing.T) {
	f := newBeaconFixture(t)
	ctx := context.Background()
	joining, err := NewBeaconer(BeaconerConfig{
		IA:     nodeIATest,
		Engine: f.engines[nodeIATest],
		MACKey: []byte(testMACKey),
		Store:  f.store,
		DB:     f.pathDB,
		Links:  f.links,
		Policy: f.policy,
		Sender: f.sender,
		Core:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := joining.HandleBeacon(ctx, lineBeacon(t, f, time.Now()), 1); err != nil {
		t.Fatal(err)
	}
	joining.propagateOnce(ctx)
	joining.sends.Wait()
	want := map[addr.IA][][]addr.IA{iaLineC: {{coreIATest, nodeIATest}}}
	if diff := cmp.Diff(want, propagatedHops(t, f)); diff != "" {
		t.Errorf("propagated (-want +got):\n%s", diff)
	}
}

// TestRegisterOnceRegistersPerOrigin checks the registration's per-origin
// send: candidates of two origins terminate and store as up segments, then
// each origin's down segments register at that core's own address — the peer
// client's dial resolving the route per destination — and one origin's
// failed dial leaves the other's registration delivered, the next pass
// retrying the failed one.
func TestRegisterOnceRegistersPerOrigin(t *testing.T) {
	f := newBeaconFixture(t)
	ctx := context.Background()

	// B stands under two cores: [A] over link 1, [A2] over link 3.
	if err := f.beaconer.HandleBeacon(ctx, lineBeacon(t, f, time.Now()), 1); err != nil {
		t.Fatal(err)
	}
	if err := f.beaconer.HandleBeacon(ctx, core2Beacon(t, f, time.Now()), 3); err != nil {
		t.Fatal(err)
	}
	f.beaconer.registerOnce(ctx)
	f.beaconer.sends.Wait()

	// The up segments store inside the same pass: both origins stand in the
	// database the registrations dial through.
	ups, err := f.pathDB.Get(ctx, pathdb.Query{Type: pathdb.SegmentTypeUp})
	if err != nil {
		t.Fatal(err)
	}
	origins := make(map[addr.IA]bool)
	for _, up := range ups {
		origins[up.FirstIA()] = true
	}
	if len(origins) != 2 || !origins[coreIATest] || !origins[iaCore2Test] {
		t.Fatalf("up segment origins = %v, want both cores'", origins)
	}

	// Each origin's down segments register at that core's own address.
	f.sender.mtx.Lock()
	regs := append([]sentRegistration(nil), f.sender.registrations...)
	f.sender.mtx.Unlock()
	if len(regs) != 2 {
		t.Fatalf("registrations = %d, want one per origin", len(regs))
	}
	sent := make(map[addr.IA]*cppb.PathSegment)
	for _, reg := range regs {
		if !reg.peer.IA.Equal(coreIATest) && !reg.peer.IA.Equal(iaCore2Test) {
			t.Errorf("registered with %v, want a core", reg.peer.IA)
			continue
		}
		if reg.peer.Service != addr.SvcCS {
			t.Errorf("registered with %v = service %#x, want the CS service",
				reg.peer.IA, uint16(reg.peer.Service))
		}
		if len(reg.segments) != 1 {
			t.Fatalf("registration to %v = %d segments, want 1", reg.peer.IA, len(reg.segments))
		}
		sent[reg.peer.IA] = reg.segments[0]
	}
	for origin, pb := range sent {
		parsed, err := segment.ParsePCB(pb)
		if err != nil {
			t.Fatal(err)
		}
		if !parsed.FirstIA().Equal(origin) {
			t.Errorf("registration to %v = segment of %v, want its own origin's",
				origin, parsed.FirstIA())
		}
	}

	// One origin's dial fails — a core the node holds no route to; the
	// other's registration is delivered regardless, and the next pass
	// retries the failed one.
	f.sender.mtx.Lock()
	f.sender.failFor = map[addr.IA]error{iaCore2Test: errors.New("no route")}
	f.sender.mtx.Unlock()
	f.sender.mtx.Lock()
	f.sender.registrations = nil
	f.sender.mtx.Unlock()
	f.beaconer.registerOnce(ctx)
	f.beaconer.sends.Wait()
	f.sender.mtx.Lock()
	regs = append([]sentRegistration(nil), f.sender.registrations...)
	f.sender.failFor = nil
	f.sender.registrations = nil
	f.sender.mtx.Unlock()
	if len(regs) != 1 || !regs[0].peer.IA.Equal(coreIATest) {
		t.Fatalf("registrations under one failed dial = %v, want the other core's alone", regs)
	}
	f.beaconer.registerOnce(ctx)
	f.beaconer.sends.Wait()
	f.sender.mtx.Lock()
	regs = append([]sentRegistration(nil), f.sender.registrations...)
	f.sender.mtx.Unlock()
	if len(regs) != 2 {
		t.Fatalf("registrations after the retry = %d, want both origins' again", len(regs))
	}
}

// TestOriginationSkipsASilentNeighbor checks the per-neighbor sends: a
// neighbor gone silent before its verdict turns — its beacon RPC waiting
// out the deadline — holds its own slot alone. Two passes return at once,
// the live neighbor's beacons leave regardless, and the silent neighbor
// gets one attempt in all, delivered once it answers again.
func TestOriginationSkipsASilentNeighbor(t *testing.T) {
	f := newBeaconFixture(t)
	ctx := context.Background()
	silent := make(chan struct{})
	f.sender.dark = map[addr.IA]chan struct{}{nodeIATest: silent}
	core, err := NewBeaconer(BeaconerConfig{
		IA:     coreIATest,
		Engine: f.engines[coreIATest],
		MACKey: []byte(testMACKey),
		Store:  NewBeaconStore(),
		DB:     f.pathDB,
		Links:  tableTopic(map[uint16]addr.IA{1: nodeIATest, 2: iaCore2Test}),
		Sender: f.sender,
		Core:   true,
	})
	if err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	core.originateOnce(ctx)
	core.originateOnce(ctx)
	if took := time.Since(start); took >= SendTimeout {
		t.Errorf("two passes took %v, want them back before the silent neighbor's deadline", took)
	}
	close(silent)
	core.sends.Wait()

	delivered := make(map[addr.IA]int)
	for _, sent := range snapshotBeacons(t, f) {
		delivered[sent.peer.IA]++
	}
	f.sender.mtx.Lock()
	attempts := f.sender.attempts[nodeIATest]
	f.sender.mtx.Unlock()
	if attempts != 1 || delivered[nodeIATest] != 1 {
		t.Errorf("the silent neighbor got %d attempts, %d delivered; want its one outstanding beacon",
			attempts, delivered[nodeIATest])
	}
	if delivered[iaCore2Test] == 0 {
		t.Error("the live neighbor got no beacon while the other was silent")
	}
}

// TestRegistrationSkipsASilentCore checks the per-origin registrations: a
// core whose registration waits on a route gone silent holds its own slot
// alone. The next pass returns at once with the candidate that arrived
// meanwhile stored, the other core's registration leaves regardless, and
// the silent core gets one attempt in all, delivered once it answers again.
func TestRegistrationSkipsASilentCore(t *testing.T) {
	f := newBeaconFixture(t)
	ctx := context.Background()
	silent := make(chan struct{})
	f.sender.dark = map[addr.IA]chan struct{}{coreIATest: silent}

	// B stands under two cores: [A] over link 1, [A2] over link 3.
	if err := f.beaconer.HandleBeacon(ctx,
		lineBeacon(t, f, time.Now().Add(-time.Minute)), 1); err != nil {

		t.Fatal(err)
	}
	if err := f.beaconer.HandleBeacon(ctx, core2Beacon(t, f, time.Now()), 3); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	f.beaconer.registerOnce(ctx)
	fresher := lineBeacon(t, f, time.Now())
	if err := f.beaconer.HandleBeacon(ctx, fresher, 1); err != nil {
		t.Fatal(err)
	}
	f.beaconer.registerOnce(ctx)
	if took := time.Since(start); took >= SendTimeout {
		t.Errorf("two passes took %v, want them back before the silent core's deadline", took)
	}
	ups, err := f.pathDB.Get(ctx, pathdb.Query{Type: pathdb.SegmentTypeUp})
	if err != nil {
		t.Fatal(err)
	}
	stored := false
	for _, up := range ups {
		if up.FirstIA().Equal(coreIATest) && up.PCB.Timestamp().Equal(fresher.Timestamp()) {
			stored = true
		}
	}
	if !stored {
		t.Error("the candidate that arrived during the silent registration has no up segment")
	}
	close(silent)
	f.beaconer.sends.Wait()

	f.sender.mtx.Lock()
	defer f.sender.mtx.Unlock()
	registered := make(map[addr.IA]int)
	for _, reg := range f.sender.registrations {
		registered[reg.peer.IA]++
	}
	if attempts := f.sender.attempts[coreIATest]; attempts != 1 || registered[coreIATest] != 1 {
		t.Errorf("the silent core got %d attempts, %d delivered; want its one outstanding registration",
			attempts, registered[coreIATest])
	}
	if registered[iaCore2Test] == 0 {
		t.Error("the other core got no registration while one was silent")
	}
}

// TestHandleRegistration checks the receiving core's checks (Section 3.1.3).
func TestHandleRegistration(t *testing.T) {
	f := newBeaconFixture(t)
	ctx := context.Background()

	// A down segment registered by B: the [A] beacon it received,
	// terminated by B's final entry.
	terminated := lineBeacon(t, f, time.Now())
	if err := terminated.AppendEntry(ctx, nodeIATest, segment.EntryOptions{
		IngressIfID: 1,
	}, macFactory(), f.engines[nodeIATest]); err != nil {
		t.Fatal(err)
	}

	// The core under test.
	coreBeaconer, err := NewBeaconer(BeaconerConfig{
		IA:     coreIATest,
		Engine: f.engines[coreIATest],
		MACKey: []byte(testMACKey),
		Store:  NewBeaconStore(),
		DB:     f.pathDB,
		Links:  tableTopic(map[uint16]addr.IA{1: nodeIATest}),
		Core:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := coreBeaconer.HandleRegistration(ctx, terminated.PB, nil); err != nil {
		t.Fatalf("handle registration: %v", err)
	}
	downs, err := f.pathDB.Get(ctx, pathdb.Query{Type: pathdb.SegmentTypeDown, DstIA: nodeIATest})
	if err != nil {
		t.Fatal(err)
	}
	if len(downs) != 1 {
		t.Fatalf("down segments = %d, want 1", len(downs))
	}

	// A segment not originating at this core is rejected: [B, C] signed by
	// B and C, with B — not a core — first.
	foreign, err := segment.NewPCB(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := foreign.AppendEntry(ctx, nodeIATest, segment.EntryOptions{
		Next: iaLineC, EgressIfID: 1,
	}, macFactory(), f.engines[nodeIATest]); err != nil {
		t.Fatal(err)
	}
	if err := foreign.AppendEntry(ctx, iaLineC, segment.EntryOptions{
		IngressIfID: 1,
	}, macFactory(), f.engines[iaLineC]); err != nil {
		t.Fatal(err)
	}
	if err := coreBeaconer.HandleRegistration(ctx, foreign.PB, nil); err == nil {
		t.Error("registration of a foreign-origin segment accepted")
	}
}

// TestHandleRegistrationFabricatedIdentity checks the identity binding at
// registration: a down segment whose first entry claims this core but is
// signed by another's key is refused, so the core's down-segment store
// inherits no fabrication — checkRegistered's origin claim is the signer's
// own.
func TestHandleRegistrationFabricatedIdentity(t *testing.T) {
	f := newBeaconFixture(t)
	ctx := context.Background()

	// The fabricated down segment: [A claimed but signed by C, B terminated],
	// registered at the core A.
	fab, err := segment.NewPCB(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := fab.AppendEntry(ctx, coreIATest, segment.EntryOptions{
		Next:       nodeIATest,
		EgressIfID: 1,
	}, macFactory(), f.engines[iaLineC]); err != nil {
		t.Fatal(err)
	}
	if err := fab.AppendEntry(ctx, nodeIATest, segment.EntryOptions{
		IngressIfID: 1,
	}, macFactory(), f.engines[nodeIATest]); err != nil {
		t.Fatal(err)
	}

	coreBeaconer, err := NewBeaconer(BeaconerConfig{
		IA:     coreIATest,
		Engine: f.engines[coreIATest],
		MACKey: []byte(testMACKey),
		Store:  NewBeaconStore(),
		DB:     f.pathDB,
		Links:  tableTopic(map[uint16]addr.IA{1: nodeIATest}),
		Core:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := coreBeaconer.HandleRegistration(ctx, fab.PB, nil); err == nil {
		t.Fatal("registration of a fabricated segment accepted")
	}
	downs, err := f.pathDB.Get(ctx, pathdb.Query{Type: pathdb.SegmentTypeDown})
	if err != nil {
		t.Fatal(err)
	}
	if len(downs) != 0 {
		t.Errorf("down segments = %d, want 0", len(downs))
	}
}

// TestHandleRegistrationAsksTheRegistrant checks where a registration's
// missing trust material comes from: the core A holds the TRC and none of
// the chains — the shape of a core that issued none of them and has no
// remote — and verifies the segment [A, C, B] B registers with the chains B
// serves, asked of the registrant's control service it is handed, keeping
// them. A registrant that serves none leaves the segment refused and
// nothing stored.
func TestHandleRegistrationAsksTheRegistrant(t *testing.T) {
	f := newBeaconFixture(t)
	ctx := context.Background()
	trc, err := f.db.SignedTRC(ctx, cppki.TRCID{ISD: coreIATest.ISD(), Base: 1, Serial: 1})
	if err != nil {
		t.Fatal(err)
	}
	registered, err := segment.NewPCB(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, hop := range []struct {
		ia   addr.IA
		opts segment.EntryOptions
	}{
		{coreIATest, segment.EntryOptions{Next: iaLineC, EgressIfID: 1}},
		{iaLineC, segment.EntryOptions{Next: nodeIATest, IngressIfID: 1, EgressIfID: 2}},
		{nodeIATest, segment.EntryOptions{IngressIfID: 2}},
	} {
		if err := registered.AppendEntry(ctx, hop.ia, hop.opts, macFactory(),
			f.engines[hop.ia]); err != nil {
			t.Fatal(err)
		}
	}
	registrant := &scion.Addr{IA: nodeIATest, Service: addr.SvcCS, Path: &spath.Decoded{}}

	// coreOf returns the core A whose provider holds the TRC alone and asks
	// the server it is handed of serving, recording each server asked.
	coreOf := func(serving trustdb.DB, asked *[]net.Addr) (*Beaconer, trustdb.DB, pathdb.DB) {
		t.Helper()
		db := openTrustDB(t, t.TempDir())
		if _, err := db.InsertTRC(ctx, trc); err != nil {
			t.Fatal(err)
		}
		pathDB, err := pathdbbbolt.New(filepath.Join(t.TempDir(), "path.db"), nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pathDB.Close() })
		provider := &trust.NetworkProvider{DB: db, Peer: func(server net.Addr) trust.Fetcher {
			*asked = append(*asked, server)
			return dbFetcher{db: serving}
		}}
		engine := trust.NewEngine(coreIATest, f.engines[coreIATest].Key, provider, trusttest.Unchecked{})
		b, err := NewBeaconer(BeaconerConfig{
			IA:     coreIATest,
			Engine: engine,
			MACKey: []byte(testMACKey),
			Store:  NewBeaconStore(),
			DB:     pathDB,
			Links:  tableTopic(map[uint16]addr.IA{1: iaLineC}),
			Core:   true,
		})
		if err != nil {
			t.Fatal(err)
		}
		return b, db, pathDB
	}

	var asked []net.Addr
	core, db, pathDB := coreOf(f.db, &asked)
	if err := core.HandleRegistration(ctx, registered.PB, registrant); err != nil {
		t.Fatalf("handle registration: %v", err)
	}
	if len(asked) == 0 {
		t.Fatal("the core asked no registrant for the missing chains")
	}
	for _, server := range asked {
		if server != net.Addr(registrant) {
			t.Errorf("asked %v, want the registrant's control service it was handed", server)
		}
	}
	for _, ia := range []addr.IA{iaLineC, nodeIATest} {
		if chains, err := db.Chains(ctx, trustdb.ChainQuery{IA: ia}); err != nil || len(chains) == 0 {
			t.Errorf("stored chains of %s = %d (%v), want the fetched chain kept", ia, len(chains), err)
		}
	}
	if downs, err := pathDB.Get(ctx, pathdb.Query{Type: pathdb.SegmentTypeDown}); err != nil ||
		len(downs) != 1 {

		t.Errorf("down segments = %d (%v), want the registered one", len(downs), err)
	}

	silent := openTrustDB(t, t.TempDir())
	if _, err := silent.InsertTRC(ctx, trc); err != nil {
		t.Fatal(err)
	}
	var askedSilent []net.Addr
	core, _, pathDB = coreOf(silent, &askedSilent)
	if err := core.HandleRegistration(ctx, registered.PB, registrant); err == nil {
		t.Fatal("a registration whose chains the registrant does not serve was accepted")
	}
	if downs, err := pathDB.Get(ctx, pathdb.Query{Type: pathdb.SegmentTypeDown}); err != nil ||
		len(downs) != 0 {

		t.Errorf("down segments = %d (%v), want none stored", len(downs), err)
	}
}

// dbRemote serves a database's trust material as the founder's channel
// does, and renews nothing.
type dbRemote struct {
	nilRemote
	db trustdb.DB
}

func (r dbRemote) TRC(ctx context.Context, id cppki.TRCID) (cppki.SignedTRC, error) {
	return r.db.SignedTRC(ctx, id)
}

func (r dbRemote) Chains(ctx context.Context, q trustdb.ChainQuery) ([][]*x509.Certificate, error) {
	return r.db.Chains(ctx, q)
}

// TestHandleRegistrationBeforeThePin checks a core that has not pinned the
// TRC: it refuses a registration before verifying it, asking neither the
// registrant nor the founder's channel — both of which serve every TRC and
// chain the segment references — so it pins and stores nothing.
func TestHandleRegistrationBeforeThePin(t *testing.T) {
	f := newBeaconFixture(t)
	ctx := context.Background()
	registered := lineBeacon(t, f, time.Now())
	if err := registered.AppendEntry(ctx, nodeIATest, segment.EntryOptions{
		IngressIfID: 1,
	}, macFactory(), f.engines[nodeIATest]); err != nil {
		t.Fatal(err)
	}
	registrant := &scion.Addr{IA: nodeIATest, Service: addr.SvcCS, Path: &spath.Decoded{}}

	db := openTrustDB(t, t.TempDir())
	pathDB, err := pathdbbbolt.New(filepath.Join(t.TempDir(), "path.db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pathDB.Close() })
	provider := &trust.NetworkProvider{
		DB:     db,
		Remote: dbRemote{db: f.db},
		Peer:   func(net.Addr) trust.Fetcher { return dbFetcher{db: f.db} },
	}
	core, err := NewBeaconer(BeaconerConfig{
		IA:     coreIATest,
		Engine: trust.NewEngine(coreIATest, f.engines[coreIATest].Key, provider, trusttest.Unchecked{}),
		MACKey: []byte(testMACKey),
		Store:  NewBeaconStore(),
		DB:     pathDB,
		Links:  tableTopic(map[uint16]addr.IA{1: nodeIATest}),
		Core:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := core.HandleRegistration(ctx, registered.PB, registrant); err == nil {
		t.Error("a core that has not pinned the TRC accepted a registration")
	}
	if trc, err := db.SignedTRC(ctx, trust.NewestTRCID(coreIATest.ISD())); err != nil || !trc.IsZero() {
		t.Errorf("pinned %v (%v), want nothing pinned", trc.TRC.ID, err)
	}
	if downs, err := pathDB.Get(ctx, pathdb.Query{Type: pathdb.SegmentTypeDown}); err != nil ||
		len(downs) != 0 {

		t.Errorf("down segments = %d (%v), want none stored", len(downs), err)
	}
}

// TestBeaconerPausesOnDownInterface checks the verdict's read: a down
// interface originates and propagates nothing — the endpoint is identity
// the map serves however stale, and the monitor's verdict is the pause.
func TestBeaconerPausesOnDownInterface(t *testing.T) {
	f := newBeaconFixture(t)
	ctx := context.Background()

	// Interface 2 — toward C — is verdict-down.
	table := map[uint16]addr.IA{1: coreIATest, 2: iaLineC, 3: iaCore2Test}
	f.links.Publish(tableState(table, 2))

	pcb := lineBeacon(t, f, time.Now())
	if err := f.beaconer.HandleBeacon(ctx, pcb, 1); err != nil {
		t.Fatal(err)
	}
	f.beaconer.propagateOnce(ctx)
	f.beaconer.sends.Wait()
	f.sender.mtx.Lock()
	sent := len(f.sender.beacons)
	f.sender.mtx.Unlock()
	if sent != 0 {
		t.Fatalf("propagated %d beacons over a down interface, want 0", sent)
	}

	// The core's origination pauses the same way.
	core, err := NewBeaconer(BeaconerConfig{
		IA:     coreIATest,
		Engine: f.engines[coreIATest],
		MACKey: []byte(testMACKey),
		Store:  NewBeaconStore(),
		DB:     f.pathDB,
		Links:  tableTopic(map[uint16]addr.IA{1: nodeIATest}, 1),
		Sender: f.sender,
		Core:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	core.originateOnce(ctx)
	core.sends.Wait()
	f.sender.mtx.Lock()
	sent = len(f.sender.beacons)
	f.sender.mtx.Unlock()
	if sent != 0 {
		t.Fatalf("originated %d beacons on a down interface, want 0", sent)
	}

	// The verdict's up edge resumes.
	f.links.Publish(tableState(table))
	f.beaconer.propagateOnce(ctx)
	f.beaconer.sends.Wait()
	f.sender.mtx.Lock()
	sent = len(f.sender.beacons)
	f.sender.mtx.Unlock()
	if sent != 1 {
		t.Fatalf("propagated %d beacons after the up edge, want 1", sent)
	}
}

// TestBeaconerSkipsPassiveLinks checks the modes' read: no beacon crosses a
// passive link — a pinned node refuses and stores every one arriving over it,
// and propagates none over it — but the founder's routes to a neighbor that
// has not enrolled, which bootstraps over them; a beacon that arrived over a
// link since turned passive is propagated no further; and the link's turn to
// active resumes it.
func TestBeaconerSkipsPassiveLinks(t *testing.T) {
	f := newBeaconFixture(t)
	ctx := context.Background()
	sent := func() int {
		f.beaconer.sends.Wait()
		f.sender.mtx.Lock()
		defer f.sender.mtx.Unlock()
		return len(f.sender.beacons)
	}

	// Interface 1 — toward the core — is passive: its beacon is refused, so
	// that its sender records no delivery, and stored nowhere.
	table := map[uint16]addr.IA{1: coreIATest, 2: iaLineC, 3: iaCore2Test}
	f.links.Publish(modeState(table, []uint16{1}))
	if err := f.beaconer.HandleBeacon(ctx, lineBeacon(t, f, time.Now()), 1); err == nil {
		t.Error("a beacon that arrived over a passive link was accepted, want it refused")
	}
	if got := f.store.Len(); got != 0 {
		t.Errorf("stored %d beacons that arrived over a passive link, want 0", got)
	}

	// Interface 2 — toward C — is passive.
	f.links.Publish(modeState(table, []uint16{2}))
	if err := f.beaconer.HandleBeacon(ctx, lineBeacon(t, f, time.Now()), 1); err != nil {
		t.Fatal(err)
	}
	f.beaconer.propagateOnce(ctx)
	if n := sent(); n != 0 {
		t.Fatalf("propagated %d beacons over a passive link, want 0", n)
	}

	// A neighbor that has not enrolled is offered the founder's routes over
	// it whatever its mode.
	f.sender.mtx.Lock()
	f.sender.unenrolled = map[addr.IA]bool{iaLineC: true}
	f.sender.mtx.Unlock()
	f.beaconer.propagateOnce(ctx)
	if n := sent(); n != 1 {
		t.Fatalf("propagated %d beacons to an unenrolled neighbor over a passive link, want 1", n)
	}
	f.sender.mtx.Lock()
	f.sender.unenrolled, f.sender.beacons = nil, nil
	f.sender.mtx.Unlock()

	// The arrival link turned passive: its beacon goes no further.
	f.links.Publish(modeState(table, []uint16{1}))
	f.beaconer.propagateOnce(ctx)
	if n := sent(); n != 0 {
		t.Fatalf("propagated %d beacons that arrived over a link since turned passive, want 0", n)
	}

	// Both links active again.
	f.links.Publish(tableState(table))
	f.beaconer.propagateOnce(ctx)
	if n := sent(); n != 1 {
		t.Fatalf("propagated %d beacons once the links turned active, want 1", n)
	}
}

// TestPinnedCoreBootstrapsOverAPassiveLink checks the one thing a pinned
// node takes from a beacon over a passive link: a core that has yet to
// enroll records the founder's route it brings, which its enrollment aims
// at, and refuses the beacon, storing it nowhere.
func TestPinnedCoreBootstrapsOverAPassiveLink(t *testing.T) {
	f := newBeaconFixture(t)
	links := new(bus.Topic[bus.LinkState])
	links.Publish(modeState(map[uint16]addr.IA{1: coreIATest}, []uint16{1}))
	core, err := NewBeaconer(BeaconerConfig{
		IA:     nodeIATest,
		Engine: f.engines[nodeIATest],
		MACKey: []byte(testMACKey),
		Store:  f.store,
		DB:     f.pathDB,
		Links:  links,
		Sender: f.sender,
		Core:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := core.HandleBeacon(context.Background(), lineBeacon(t, f, time.Now()), 1); err == nil {
		t.Error("the beacon over the passive link was accepted, want it refused")
	}
	if core.BootstrapRoute(coreIATest) == nil {
		t.Error("the founder's route over the passive link was not recorded")
	}
	if got := f.store.Len(); got != 0 {
		t.Errorf("stored %d beacons that arrived over a passive link, want 0", got)
	}
}

// TestBeaconingRunReturnsOnCancel checks Run's own join: the loops step on
// their tickers, and Run returns once every loop has exited after the
// cancellation — on the bubble-and-cancel shape the sweep loop's episode
// set.
func TestBeaconingRunReturnsOnCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newBeaconFixture(t)
		b, err := NewBeaconer(BeaconerConfig{
			IA:                   coreIATest,
			Engine:               f.engines[coreIATest],
			MACKey:               []byte(testMACKey),
			Store:                f.store,
			DB:                   f.pathDB,
			Links:                tableTopic(map[uint16]addr.IA{1: nodeIATest}),
			Policy:               f.policy,
			Sender:               f.sender,
			Core:                 true,
			PropagationInterval:  time.Millisecond,
			OriginationInterval:  time.Millisecond,
			RegistrationInterval: 2 * time.Millisecond,
		})
		if err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan struct{})
		go func() {
			defer close(done)
			b.Run(ctx)
		}()
		time.Sleep(10 * time.Millisecond)
		f.sender.mtx.Lock()
		rounds := len(f.sender.beacons)
		f.sender.mtx.Unlock()
		if rounds < 3 {
			t.Fatalf("origination rounds = %d, want the loops stepping on their tickers", rounds)
		}

		cancel()
		synctest.Wait()
		select {
		case <-done:
		default:
			t.Fatal("Run did not return once its loops had exited")
		}
	})
}

// tableState returns the link state of an active link to each of the
// table's neighbors, by interface ID, the down interfaces' verdicts down.
func tableState(table map[uint16]addr.IA, down ...uint16) bus.LinkState {
	return modeState(table, nil, down...)
}

// modeState returns the link state of a link to each of the table's
// neighbors, by interface ID, the passive interfaces' links passive and the
// rest active, the down interfaces' verdicts down.
func modeState(table map[uint16]addr.IA, passive []uint16, down ...uint16) bus.LinkState {
	ls := make([]bus.Link, 0, len(table))
	for ifID, ia := range table {
		mode := links.ModeActive
		if slices.Contains(passive, ifID) {
			mode = links.ModePassive
		}
		ls = append(ls, bus.Link{
			Entry: links.Link{IfID: ifID, NeighborIA: ia, Mode: mode},
			Down:  slices.Contains(down, ifID),
		})
	}
	return bus.NewLinkState(ls...)
}

// tableTopic returns a link state topic holding tableState(table, down...).
func tableTopic(table map[uint16]addr.IA, down ...uint16) *bus.Topic[bus.LinkState] {
	t := new(bus.Topic[bus.LinkState])
	t.Publish(tableState(table, down...))
	return t
}
