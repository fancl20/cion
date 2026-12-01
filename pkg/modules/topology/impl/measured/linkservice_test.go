package measured

import (
	"context"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"connectrpc.com/connect/v2"
	"github.com/quic-go/quic-go/http3"
	"github.com/scionproto/scion/pkg/addr"

	"github.com/fancl20/cion/pkg/libs/bus"
	"github.com/fancl20/cion/pkg/libs/peeria"
	"github.com/fancl20/cion/pkg/libs/scion"
	"github.com/fancl20/cion/pkg/modules/links"
	"github.com/fancl20/cion/pkg/modules/links/impl/memory"
	nodev1 "github.com/fancl20/cion/proto/node/v1"
)

var (
	linkIA  = addr.MustIAFrom(20, 0xfd0000000031)
	linkIA2 = addr.MustIAFrom(20, 0xfd0000000032)
	linkIA3 = addr.MustIAFrom(20, 0xfd0000000033)
)

// acceptorSeen is where the tests' requesters see the acceptor.
const acceptorSeen = "198.51.100.1:31000"

// newLinkService builds a link service over a memory store, whose echoes
// answer and which records nothing of what requests report.
func newLinkService(t *testing.T, mutate func(*LinkService)) *LinkService {
	t.Helper()
	svc := &LinkService{
		Store:       memory.New(),
		MaxLinks:    8,
		MaxPassive:  16,
		LinkHost:    netip.MustParseAddr("127.0.0.1"),
		MinInterval: time.Second,
		Echo:        func(context.Context, netip.AddrPort) bool { return true },
		Seen:        func(uint16, netip.AddrPort, bool) {},
	}
	if mutate != nil {
		mutate(svc)
	}
	if svc.Store == nil {
		svc.Store = memory.New()
	}
	return svc
}

// linkRequest calls the handler as the authenticated peer — the identity the
// middleware peers into the context.
func linkRequest(
	ctx context.Context, svc *LinkService, peer addr.IA, local string, ifID uint32,
) (*nodev1.LinkReply, error) {

	sctx := context.WithValue(ctx, peeria.AuthenticatedIAContextKey(), peer)
	reply, err := svc.Request(sctx, &nodev1.LinkRequest{
		LocalAddr: local,
		IfId:      ifID,
		Observed:  acceptorSeen,
	})
	if err != nil {
		return nil, err
	}
	return reply, nil
}

// linkEntry returns the peer's recorded entry.
func linkEntry(t *testing.T, svc *LinkService, peer addr.IA) *links.Link {
	t.Helper()
	entry, err := svc.Store.ByNeighbor(context.Background(), peer)
	if err != nil || entry == nil {
		t.Fatalf("no entry for %s (%v)", peer, err)
	}
	return entry
}

// staleStore is a memory link store whose next neighbor lookup misses once
// armed: the view of a writer that looked the neighbor up just before
// another writer recorded it.
type staleStore struct {
	*memory.DB
	armed atomic.Bool
}

func (s *staleStore) ByNeighbor(ctx context.Context, ia addr.IA) (*links.Link, error) {
	if s.armed.CompareAndSwap(true, false) {
		return nil, nil
	}
	return s.DB.ByNeighbor(ctx, ia)
}

// TestLinkServiceLosesRecordRace checks a request that loses the race to
// record its peer: the rendezvous acceptor records the peer between the
// service's lookup and its insert, the store refuses the second live entry,
// and the request refreshes the recorded one, answering with its side.
func TestLinkServiceLosesRecordRace(t *testing.T) {
	store := &staleStore{DB: memory.New()}
	svc := newLinkService(t, func(s *LinkService) { s.Store = store })
	minted := liveLink(linkIA, 29001)
	minted.State = links.StateCandidate
	if err := store.Insert(context.Background(), minted); err != nil {
		t.Fatal(err)
	}
	store.armed.Store(true)
	reply, err := linkRequest(context.Background(), svc, linkIA, "127.0.0.1:4242", 9)
	if err != nil {
		t.Fatal(err)
	}
	if got := netip.MustParseAddrPort(reply.LocalAddr); got != minted.Local ||
		reply.IfId != uint32(minted.IfID) {
		t.Errorf("reply = %v/%d, want the recorded entry's %v/%d",
			got, reply.IfId, minted.Local, minted.IfID)
	}
	want := []links.State{links.StateEstablished}
	if got := statesOf(t, store.DB, linkIA); !slices.Equal(got, want) {
		t.Errorf("the peer's entries = %v, want the recorded one alone, established", got)
	}
	if entry := linkEntry(t, svc, linkIA); entry.IfID != minted.IfID || entry.RemoteIfID != 9 {
		t.Errorf("the peer's entry = %+v, want the recorded one with the request's side", entry)
	}
}

// squattedStore is a memory link store whose next insert of an entry with
// a local address finds the address taken once armed: the view of a writer
// that drew a port another writer recorded between the draw and the insert.
// The squatter is a seeded entry, live with no remote, so only the local
// rule refuses the writer.
type squattedStore struct {
	*memory.DB
	armed    atomic.Bool
	squatter *links.Link
}

func (s *squattedStore) Insert(ctx context.Context, l *links.Link) error {
	if l.Local.IsValid() && s.armed.CompareAndSwap(true, false) {
		s.squatter = &links.Link{Local: l.Local, State: links.StateCandidate}
		if err := s.DB.Insert(ctx, s.squatter); err != nil {
			return err
		}
	}
	return s.DB.Insert(ctx, l)
}

// lostPortRace checks the outcome of a writer's lost race for the port it
// drew: the squatter's entry stands on the address, and the neighbor's
// entry, the one the writer answered with, lies on another.
func lostPortRace(t *testing.T, store *squattedStore, ia addr.IA, answered netip.AddrPort) {
	t.Helper()
	if store.squatter == nil {
		t.Fatal("the writer inserted no entry on a drawn address")
	}
	entries, err := store.All(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var squatter, entry *links.Link
	for _, l := range entries {
		switch {
		case l.IfID == store.squatter.IfID:
			squatter = l
		case l.Live() && l.NeighborIA.Equal(ia):
			entry = l
		}
	}
	if squatter == nil || !squatter.Live() || squatter.Local != store.squatter.Local {
		t.Errorf("the squatter's entry = %+v, want it live on %v", squatter, store.squatter.Local)
	}
	if entry == nil {
		t.Fatalf("no live entry of %s", ia)
	}
	if !entry.Local.IsValid() || entry.Local == store.squatter.Local {
		t.Errorf("the entry of %s lies on %v, want another address than the squatter's",
			ia, entry.Local)
	}
	if answered != entry.Local {
		t.Errorf("the writer answered %v, want its entry's %v", answered, entry.Local)
	}
}

// TestLinkServiceLosesPortRace checks a request that loses the race for
// the port it drew: another writer records an entry on that address
// between the service's draw and its insert, the store refuses a second
// live entry on it, and the request records its own entry on a fresh
// address.
func TestLinkServiceLosesPortRace(t *testing.T) {
	store := &squattedStore{DB: memory.New()}
	svc := newLinkService(t, func(s *LinkService) { s.Store = store })
	store.armed.Store(true)
	reply, err := linkRequest(context.Background(), svc, linkIA, "127.0.0.1:4242", 9)
	if err != nil {
		t.Fatal(err)
	}
	lostPortRace(t, store, linkIA, netip.MustParseAddrPort(reply.LocalAddr))
}

// TestLinkServiceAdmits checks the in-band establishment: the authenticated
// peer's link is recorded as established with both sides' addresses, the
// reply carrying the acceptor's. The rate cap reads the clock, so the test
// runs in a bubble: the pause past the interval is a fake-time sleep,
// instant and never a real-time race.
func TestLinkServiceAdmits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// The rate cap is loose here: the re-request below is a refresh, not a
		// burst.
		svc := newLinkService(t, func(s *LinkService) { s.MinInterval = time.Millisecond })
		reply, err := linkRequest(context.Background(), svc, linkIA, "127.0.0.1:4242", 9)
		if err != nil {
			t.Fatal(err)
		}
		entry := linkEntry(t, svc, linkIA)
		if entry.State != links.StateEstablished {
			t.Errorf("state = %v, want established", entry.State)
		}
		if entry.Remote != netip.MustParseAddrPort("127.0.0.1:4242") || entry.RemoteIfID != 9 {
			t.Errorf("requester side = %v/%d, want the request's", entry.Remote, entry.RemoteIfID)
		}
		if got := netip.MustParseAddrPort(reply.LocalAddr); got != entry.Local {
			t.Errorf("reply address = %v, want the entry's %v", got, entry.Local)
		}
		if reply.IfId != uint32(entry.IfID) {
			t.Errorf("reply interface ID = %d, want the entry's %d", reply.IfId, entry.IfID)
		}

		// A re-request refreshes the requester's addresses without a new
		// interface ID.
		time.Sleep(2 * time.Millisecond)
		reply2, err := linkRequest(context.Background(), svc, linkIA, "127.0.0.1:4243", 10)
		if err != nil {
			t.Fatal(err)
		}
		if reply2.IfId != reply.IfId {
			t.Error("a re-establishment allocated a second interface ID")
		}
		if entry := linkEntry(t, svc, linkIA); entry.RemoteIfID != 10 {
			t.Errorf("the re-request did not refresh the remote interface ID: %v", entry)
		}
	})
}

// TestLinkServiceRefusals checks the admission policy: a request over a
// channel that verified no chain, a new peer's past the passive bound, and
// a malformed one are refused — while a returning neighbor never is.
func TestLinkServiceRefusals(t *testing.T) {
	// No authenticated peer.
	svc := newLinkService(t, nil)
	if _, err := linkRequest(context.Background(), svc, addr.IA(0), "127.0.0.1:4242", 1); err == nil {
		t.Error("a request without an authenticated ISD-AS was admitted")
	}

	// The passive bound, which a new peer's link counts against.
	svc = newLinkService(t, func(s *LinkService) {
		s.MaxPassive = 1
	})
	if err := svc.Store.Insert(context.Background(), &links.Link{
		NeighborIA: linkIA2,
		Local:      netip.MustParseAddrPort("127.0.0.1:29001"),
		Remote:     netip.MustParseAddrPort("127.0.0.1:29002"),
		State:      links.StateEstablished,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := linkRequest(context.Background(), svc, linkIA, "127.0.0.1:4242", 1); err == nil {
		t.Error("a request past the passive bound was admitted")
	}
	// A returning neighbor is never blocked by the bound.
	if _, err := linkRequest(context.Background(), svc, linkIA2, "127.0.0.1:4243", 2); err != nil {
		t.Errorf("a returning neighbor was refused at the cap: %v", err)
	}

	// A malformed address, an out-of-range interface ID, a malformed
	// observation, and an unknown mode, each past the rate cap.
	svc = newLinkService(t, func(s *LinkService) { s.MinInterval = time.Nanosecond })
	if _, err := linkRequest(context.Background(), svc, linkIA, "not-an-address", 1); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("a request with a malformed address = %v, want an invalid argument", err)
	}
	if _, err := linkRequest(context.Background(), svc, linkIA, "127.0.0.1:4242", 1<<20); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("a request with an out-of-range interface ID = %v, want an invalid argument", err)
	}
	sctx := context.WithValue(context.Background(), peeria.AuthenticatedIAContextKey(), linkIA)
	if _, err := svc.Request(sctx, &nodev1.LinkRequest{
		LocalAddr: "127.0.0.1:4242", IfId: 1, Observed: "nowhere",
	}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("a request with a malformed observation = %v, want an invalid argument", err)
	}
	if _, err := svc.Request(sctx, &nodev1.LinkRequest{
		LocalAddr: "127.0.0.1:4242", IfId: 1, Observed: acceptorSeen, Mode: 4,
	}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("a request with an unknown mode = %v, want an invalid argument", err)
	}
}

// TestLinkServiceExchangesWhatEachEndSees checks the exchange's reports:
// the node records the host the requester sees it at and the requester's
// echo there, on the entry's interface; and the reply names the entry's
// locator — the requester as the node sees it — with whether the
// requester's rendezvous port answered the node's echo at that host.
func TestLinkServiceExchangesWhatEachEndSees(t *testing.T) {
	type report struct {
		ifID     uint16
		observed netip.AddrPort
		answered bool
	}
	var reports []report
	var echoed []netip.AddrPort
	svc := newLinkService(t, func(s *LinkService) {
		s.Echo = func(_ context.Context, target netip.AddrPort) bool {
			echoed = append(echoed, target)
			return false
		}
		s.Seen = func(ifID uint16, observed netip.AddrPort, answered bool) {
			reports = append(reports, report{ifID, observed, answered})
		}
	})
	sctx := context.WithValue(context.Background(), peeria.AuthenticatedIAContextKey(), linkIA)
	reply, err := svc.Request(sctx, &nodev1.LinkRequest{
		LocalAddr: "192.0.2.7:4242", IfId: 9, Observed: acceptorSeen, RendezvousAnswered: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	entry := linkEntry(t, svc, linkIA)
	if want := []report{{entry.IfID, netip.MustParseAddrPort(acceptorSeen), true}}; !slices.Equal(reports, want) {
		t.Errorf("recorded %v, want %v", reports, want)
	}
	if reply.Observed != entry.Remote.String() || reply.RendezvousAnswered {
		t.Errorf("the reply reports %q (answered %t), want the entry's locator %v unanswered",
			reply.Observed, reply.RendezvousAnswered, entry.Remote)
	}
	if want := []netip.AddrPort{netip.AddrPortFrom(entry.Remote.Addr(), RendezvousPort)}; !slices.Equal(echoed, want) {
		t.Errorf("echoed %v, want %v", echoed, want)
	}
}

// TestLinkServiceRateCap checks the peer rate cap: a burst of requests from
// one peer is admitted once per interval.
func TestLinkServiceRateCap(t *testing.T) {
	svc := newLinkService(t, nil)
	if _, err := linkRequest(context.Background(), svc, linkIA, "127.0.0.1:4242", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := linkRequest(context.Background(), svc, linkIA, "127.0.0.1:4242", 1); err == nil {
		t.Error("a burst of requests from one peer was admitted twice inside the interval")
	}
}

// arriving dials the handler as a peer whose request arrived on the given
// interface — the one-hop arrival's mark, the interface the channel names
// the connection by.
func arriving(
	ctx context.Context, svc *LinkService, peer addr.IA, local string, ifID uint32,
	arrival uint16,
) (*nodev1.LinkReply, error) {

	sctx := context.WithValue(ctx, peeria.AuthenticatedIAContextKey(), peer)
	sctx = context.WithValue(sctx, http3.RemoteAddrContextKey,
		&scion.Addr{IA: peer, IfID: arrival})
	reply, err := svc.Request(sctx, &nodev1.LinkRequest{
		LocalAddr: local,
		IfId:      ifID,
		Observed:  acceptorSeen,
	})
	if err != nil {
		return nil, err
	}
	return reply, nil
}

// TestLinkServiceConfirmInstallsObservation checks the confirm's agreement
// rule: a request that arrived on the entry's own link — the one-hop arrival
// the channel names — takes that link's last observed source as the entry's
// locator and establishes the candidate it landed on; a request whose
// arrival the entry does not name — a composed path's zero mark, another
// link's interface — refreshes the identity and the peer's interface ID
// without moving the locator; and a peer the table lacks records the
// observation of the link its request rode.
func TestLinkServiceConfirmInstallsObservation(t *testing.T) {
	observed := netip.MustParseAddrPort("192.0.2.9:54321")
	// observing builds a service whose interface 7 observed the address.
	observing := func() *LinkService {
		return newLinkService(t, func(s *LinkService) {
			s.MinInterval = time.Millisecond
			s.Links = new(bus.Topic[bus.LinkState])
			s.Links.Publish(bus.NewLinkState(bus.Link{Entry: links.Link{IfID: 7}, Observed: observed}))
		})
	}

	t.Run("the entry's own link", func(t *testing.T) {
		svc := observing()
		candidate := liveLink(linkIA, 29001)
		candidate.State = links.StateCandidate
		// The entry's interface is the one the arrival names: the link the
		// request rode and the entry's are one.
		candidate.IfID = 7
		if err := svc.Store.Insert(context.Background(), candidate); err != nil {
			t.Fatal(err)
		}
		if _, err := arriving(context.Background(), svc, linkIA,
			"127.0.0.1:4242", 9, 7); err != nil {
			t.Fatal(err)
		}
		entry := linkEntry(t, svc, linkIA)
		if entry.State != links.StateEstablished {
			t.Errorf("the candidate the confirm landed on is %v, want established", entry.State)
		}
		if entry.Remote != observed {
			t.Errorf("entry remote = %v, want the link's observation %v", entry.Remote, observed)
		}
		if entry.RemoteIfID != 9 {
			t.Errorf("entry remote interface = %d, want the request's 9", entry.RemoteIfID)
		}
	})

	t.Run("another link's arrival", func(t *testing.T) {
		svc := observing()
		held := liveLink(linkIA, 29001)
		if err := svc.Store.Insert(context.Background(), held); err != nil {
			t.Fatal(err)
		}
		if held.IfID == 7 {
			t.Fatal("the fixture drew the observing interface; the test needs another")
		}
		// The arrival names the interface the data plane keyed on, which the
		// entry does not hold: the observation installs nothing.
		if _, err := arriving(context.Background(), svc, linkIA,
			"127.0.0.1:4242", 9, 7); err != nil {
			t.Fatal(err)
		}
		entry := linkEntry(t, svc, linkIA)
		if entry.Remote != held.Remote {
			t.Errorf("entry remote = %v, want the recorded %v untouched", entry.Remote, held.Remote)
		}
		if entry.RemoteIfID != 9 {
			t.Errorf("entry remote interface = %d, want the identity refreshed to 9",
				entry.RemoteIfID)
		}
	})

	t.Run("a composed path", func(t *testing.T) {
		svc := observing()
		held := liveLink(linkIA, 29001)
		if err := svc.Store.Insert(context.Background(), held); err != nil {
			t.Fatal(err)
		}
		if _, err := arriving(context.Background(), svc, linkIA,
			"127.0.0.1:4243", 11, 0); err != nil {
			t.Fatal(err)
		}
		entry := linkEntry(t, svc, linkIA)
		if entry.Remote != held.Remote {
			t.Errorf("entry remote = %v, want the recorded %v untouched", entry.Remote, held.Remote)
		}
		if entry.RemoteIfID != 11 {
			t.Errorf("entry remote interface = %d, want 11", entry.RemoteIfID)
		}
	})

	t.Run("a peer the table lacks", func(t *testing.T) {
		svc := observing()
		if _, err := arriving(context.Background(), svc, linkIA2,
			"127.0.0.1:4242", 4, 7); err != nil {
			t.Fatal(err)
		}
		entry := linkEntry(t, svc, linkIA2)
		if entry.State != links.StateEstablished {
			t.Errorf("state = %v, want established", entry.State)
		}
		if entry.Remote != observed {
			t.Errorf("entry remote = %v, want the arrival link's observation %v",
				entry.Remote, observed)
		}
	})
}

// modeRequest requests the link as the peer, its own side the given link
// address and interface ID, asking the handler to hold it in the mode.
func modeRequest(svc *LinkService, peer addr.IA, local string, ifID uint32, mode links.Mode) (*nodev1.LinkReply, error) {
	ctx := context.WithValue(context.Background(), peeria.AuthenticatedIAContextKey(), peer)
	return svc.Request(ctx, &nodev1.LinkRequest{
		LocalAddr: local, IfId: ifID, Observed: acceptorSeen, Mode: nodev1.LinkMode(mode),
	})
}

// TestLinkServiceModes checks the mode a link request carries: the entry
// turns passive as asked; an activation is granted while the acceptor's
// active links are under its cap, or the link is active already, and past
// the cap the entry keeps its mode, a new peer's admitted passive; and the
// reply names the mode the entry holds. A new peer asking for an active link
// the cap grants is admitted past the passive bound.
func TestLinkServiceModes(t *testing.T) {
	svc := newLinkService(t, func(s *LinkService) {
		s.MaxLinks = 1
		s.MaxPassive = 1
		s.MinInterval = time.Nanosecond
	})
	const first, second = "127.0.0.1:4242", "127.0.0.1:4243"
	for _, step := range []struct {
		what  string
		peer  addr.IA
		local string
		ifID  uint32
		ask   links.Mode
		want  links.Mode
	}{
		{"a new peer's passive link", linkIA, first, 1, links.ModePassive, links.ModePassive},
		{"an activation under the cap", linkIA, first, 1, links.ModeActive, links.ModeActive},
		{"an active link's activation at the cap", linkIA, first, 1, links.ModeActive, links.ModeActive},
		// A second peer, at the cap of one.
		{"a new peer's activation at the cap", linkIA2, second, 2, links.ModeActive, links.ModePassive},
		{"a passive link's activation at the cap", linkIA2, second, 2, links.ModeActive, links.ModePassive},
		{"a drain", linkIA, first, 1, links.ModePassive, links.ModePassive},
		{"an activation under the cap again", linkIA2, second, 2, links.ModeActive, links.ModeActive},
	} {
		reply, err := modeRequest(svc, step.peer, step.local, step.ifID, step.ask)
		if err != nil {
			t.Fatalf("%s: %v", step.what, err)
		}
		if got, held := links.Mode(reply.Mode), linkEntry(t, svc, step.peer).Mode; got != step.want || held != step.want {
			t.Errorf("%s answered %v and recorded %v, want %v", step.what, got, held, step.want)
		}
	}

	// A third peer, its passive links at the bound and its active ones at
	// the cap: refused, until the second peer's link retires and frees the
	// cap's slot, and the third, asking for an active link, is admitted
	// active past the passive bound the first's link fills.
	if _, err := modeRequest(svc, linkIA3, "127.0.0.1:4244", 3, links.ModeActive); connect.CodeOf(err) != connect.CodeResourceExhausted {
		t.Errorf("a new peer at both bounds = %v, want refused", err)
	}
	current := linkEntry(t, svc, linkIA2)
	retired := *current
	retired.State = links.StateRetired
	if err := svc.Store.CompareAndSwap(context.Background(), current, &retired); err != nil {
		t.Fatal(err)
	}
	if reply, err := modeRequest(svc, linkIA3, "127.0.0.1:4244", 3, links.ModeActive); err != nil ||
		links.Mode(reply.Mode) != links.ModeActive {

		t.Errorf("a new peer asking for an active link under the cap answered %v, %v; want it admitted active",
			reply, err)
	}
}

// TestLinkServiceRequestLandsOnTheHeldLink checks a link request's landing on
// the entry as the table holds it: a locator another writer moved between the
// service's lookup and its write stands when the request rode another path,
// the request's own facts landing beside it.
func TestLinkServiceRequestLandsOnTheHeldLink(t *testing.T) {
	store := &changedStore{DB: memory.New()}
	svc := newLinkService(t, func(s *LinkService) {
		s.Store = store
		s.MinInterval = time.Nanosecond
	})
	if _, err := modeRequest(svc, linkIA2, "127.0.0.1:4244", 4, links.ModePassive); err != nil {
		t.Fatal(err)
	}
	read := linkEntry(t, svc, linkIA2)
	moved := netip.MustParseAddrPort("127.0.0.1:4344")
	store.afterNeighbor = func(ctx context.Context) error {
		other := *read
		other.Remote = moved
		return store.CompareAndSwap(ctx, read, &other)
	}
	store.neighbor.Store(true)
	if _, err := modeRequest(svc, linkIA2, "127.0.0.1:4244", 5, links.ModePassive); err != nil {
		t.Fatal(err)
	}
	entry := linkEntry(t, svc, linkIA2)
	if entry.Remote != moved || entry.RemoteIfID != 5 || entry.State != links.StateEstablished {
		t.Errorf("the entry after the request = %+v, want the other writer's locator %v with the "+
			"request's interface 5, established", entry, moved)
	}
}

// TestLinkServiceRequestEndsARetirementUnderIt checks an in-band link request
// landing on an entry retired between the service's lookup and its write: the
// request establishes it, its retirement ended as a confirmation ends it.
func TestLinkServiceRequestEndsARetirementUnderIt(t *testing.T) {
	store := &changedStore{DB: memory.New()}
	svc := newLinkService(t, func(s *LinkService) {
		s.Store = store
		s.MinInterval = time.Nanosecond
	})
	if _, err := modeRequest(svc, linkIA2, "127.0.0.1:4244", 4, links.ModePassive); err != nil {
		t.Fatal(err)
	}
	read := linkEntry(t, svc, linkIA2)
	store.afterNeighbor = func(ctx context.Context) error {
		_, err := (linkTable{store}).retire(ctx, read.IfID)
		return err
	}
	store.neighbor.Store(true)
	if _, err := modeRequest(svc, linkIA2, "127.0.0.1:4244", 5, links.ModePassive); err != nil {
		t.Fatal(err)
	}
	entry := linkEntry(t, svc, linkIA2)
	if entry.State != links.StateEstablished || entry.RemoteIfID != 5 || !entry.Retired.IsZero() {
		t.Errorf("the entry after the request = %+v, want it established on interface 5, its "+
			"retirement ended", entry)
	}
}
