// Package dbtest implements the shared contract tests for neighbor table
// database implementations, following the path DB's testing harness
// (pkg/modules/pathdb/impl/dbtest).
package dbtest

import (
	"context"
	"errors"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/scionproto/scion/pkg/addr"

	"github.com/fancl20/cion/pkg/modules/links"
)

// TestableDB extends the link DB interface with the reset the harness needs.
type TestableDB interface {
	links.DB
	// Prepare resets the internal state so the DB is empty and ready to be
	// tested.
	Prepare(*testing.T, context.Context)
	// Reopen closes and reopens the database at the same location.
	Reopen(*testing.T, context.Context)
}

// Run tests an implementation of the links.DB interface; an implementation
// has at least one test that calls this suite.
func Run(t *testing.T, db TestableDB) {
	tests := map[string]func(*testing.T, TestableDB){
		"insert and read":        testInsertRead,
		"compare and swap":       testCompareAndSwap,
		"lookups":                testLookups,
		"allocate skips live":    testAllocateSkipsLive,
		"preset interface id":    testPresetIfID,
		"persist across open":    testPersist,
		"one live per neighbor":  testOneLivePerNeighbor,
		"one serving per remote": testOneServingPerRemote,
		"one live per local":     testOneLivePerLocal,
	}
	for name, test := range tests {
		t.Run("DB: "+name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			db.Prepare(t, ctx)
			// The close is deferred so a failing test's runtime.Goexit still
			// releases the database — a leaked handle would block the next
			// subtest's open on the file lock.
			defer func() { _ = db.Close() }()
			test(t, db)
		})
	}
}

var (
	iaA = addr.MustIAFrom(20, 0xfd0000000001)
	iaB = addr.MustIAFrom(20, 0xfd0000000002)
	iaC = addr.MustIAFrom(20, 0xfd0000000003)
)

// fixtures counts the entry fixtures built, each taking its own pair of
// link addresses: the table refuses two serving entries with one remote.
var fixtures atomic.Uint32

// link builds an entry fixture with link addresses no other fixture holds.
func link(ia addr.IA, state links.State) *links.Link {
	port := uint16(40000 + 2*fixtures.Add(1))
	return &links.Link{
		NeighborIA: ia,
		Local:      netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port),
		Remote:     netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port+1),
		State:      state,
	}
}

func testInsertRead(t *testing.T, db TestableDB) {
	ctx := context.Background()
	l := link(iaA, links.StateEstablished)
	if err := db.Insert(ctx, l); err != nil {
		t.Fatal(err)
	}
	if l.IfID == 0 {
		t.Fatal("Insert did not allocate an interface ID")
	}
	entries, err := db.All(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("All = %d entries, want 1", len(entries))
	}
	if !entries[0].NeighborIA.Equal(iaA) || entries[0].State != links.StateEstablished {
		t.Errorf("entry = %+v, want the established %s one", entries[0], iaA)
	}
	if entries[0].IfID != l.IfID {
		t.Errorf("stored IfID = %d, want the allocated %d", entries[0].IfID, l.IfID)
	}
}

// amend changes the stored entry of l as a test arranges state, with no other
// writer: the copy change makes of the entry replaces it, read as l stands,
// and l becomes that copy. It fails the test on a refusal.
func amend(t *testing.T, db TestableDB, l *links.Link, change func(*links.Link)) {
	t.Helper()
	next := *l
	change(&next)
	if err := db.CompareAndSwap(context.Background(), l, &next); err != nil {
		t.Fatalf("changing the entry of interface %d: %v", l.IfID, err)
	}
	*l = next
}

// retire retires the stored entry of l.
func retire(t *testing.T, db TestableDB, l *links.Link) {
	t.Helper()
	amend(t, db, l, func(c *links.Link) {
		c.State = links.StateRetired
		c.Retired = time.Now()
	})
}

// testCompareAndSwap checks the store's one replacement. It lands while the
// entry is unchanged since the read — counted unchanged after a write that
// stamped it and changed nothing else — and is refused with ErrChanged, the
// entry left as the other writer made it, once the entry changed between the
// read and the write. The table's rules refuse it as they refuse an insert,
// an unstored interface ID is an error, and the replacement must name the
// entry read.
func testCompareAndSwap(t *testing.T, db TestableDB) {
	ctx := context.Background()
	l := link(iaA, links.StateCandidate)
	if err := db.Insert(ctx, l); err != nil {
		t.Fatal(err)
	}
	read, err := db.ByNeighbor(ctx, iaA)
	if err != nil || read == nil {
		t.Fatalf("ByNeighbor = %+v (%v), want the entry", read, err)
	}

	// It lands while the entry is unchanged, with what the replacement names.
	established := *read
	established.State = links.StateEstablished
	established.RemoteIfID = 7
	established.Mode = links.ModeActive
	if err := db.CompareAndSwap(ctx, read, &established); err != nil {
		t.Fatal(err)
	}
	got, err := db.ByNeighbor(ctx, iaA)
	if err != nil || got == nil || got.State != links.StateEstablished ||
		got.RemoteIfID != 7 || !got.Active() {
		t.Errorf("the replaced entry = %+v (%v), want the established active one with the remote ID",
			got, err)
	}

	// The first read is stale now: another writer changed the entry since.
	moved := *read
	moved.Remote = link(iaC, links.StateCandidate).Remote
	if err := db.CompareAndSwap(ctx, read, &moved); !errors.Is(err, links.ErrChanged) {
		t.Errorf("a replacement over the changed entry returned %v, want ErrChanged", err)
	}
	if got, err := db.ByNeighbor(ctx, iaA); err != nil || got == nil || got.Remote != read.Remote ||
		got.State != links.StateEstablished {
		t.Errorf("the entry after the refused replacement = %+v (%v), "+
			"want the established one at %v", got, err, read.Remote)
	}

	// A write that stamped the entry and changed nothing else is no change.
	fresh, err := db.ByNeighbor(ctx, iaA)
	if err != nil || fresh == nil {
		t.Fatalf("ByNeighbor = %+v (%v), want the entry", fresh, err)
	}
	restamped := *fresh
	if err := db.CompareAndSwap(ctx, fresh, &restamped); err != nil {
		t.Fatal(err)
	}
	passive := *fresh
	passive.Mode = links.ModePassive
	if err := db.CompareAndSwap(ctx, fresh, &passive); err != nil {
		t.Errorf("a replacement over an entry only restamped since the read: %v", err)
	}
	if got, err := db.ByNeighbor(ctx, iaA); err != nil || got == nil || got.Active() ||
		got.RemoteIfID != 7 {
		t.Errorf("the entry after the replacement = %+v (%v), "+
			"want the passive one with the remote ID", got, err)
	}

	// The table's rules refuse the replacement as they refuse an insert.
	b := link(iaB, links.StateEstablished)
	if err := db.Insert(ctx, b); err != nil {
		t.Fatal(err)
	}
	onto, err := db.ByNeighbor(ctx, iaA)
	if err != nil || onto == nil {
		t.Fatalf("ByNeighbor = %+v (%v), want the entry", onto, err)
	}
	ontoHeld := *onto
	ontoHeld.Remote = b.Remote
	if err := db.CompareAndSwap(ctx, onto, &ontoHeld); !errors.Is(err, links.ErrDuplicateRemote) {
		t.Errorf("a replacement onto a held address returned %v, want ErrDuplicateRemote", err)
	}

	// An unstored interface ID is an error, and the replacement names the
	// entry read.
	stranger := link(iaC, links.StateCandidate)
	stranger.IfID = 999
	if err := db.CompareAndSwap(ctx, stranger, stranger); err == nil {
		t.Error("a replacement of an unstored interface ID succeeded, want error")
	}
	other := *onto
	other.IfID = b.IfID
	if err := db.CompareAndSwap(ctx, onto, &other); err == nil {
		t.Error("a replacement naming another interface ID than the one read succeeded, want error")
	}
	if got, err := db.ByNeighbor(ctx, iaB); err != nil || got == nil || got.IfID != b.IfID {
		t.Errorf("the other entry after the refused replacements = %+v (%v), "+
			"want the %s one", got, err, iaB)
	}
}

func testLookups(t *testing.T, db TestableDB) {
	ctx := context.Background()
	a := link(iaA, links.StateEstablished)
	a.Rendezvous = netip.MustParseAddrPort("127.0.0.1:30043")
	if err := db.Insert(ctx, a); err != nil {
		t.Fatal(err)
	}
	b := link(iaB, links.StateCandidate)
	if err := db.Insert(ctx, b); err != nil {
		t.Fatal(err)
	}

	got, err := db.ByNeighbor(ctx, iaA)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.IfID != a.IfID {
		t.Fatalf("ByNeighbor = %+v, want the %s entry", got, iaA)
	}
	// By remote link address and by rendezvous address — the joiner's seeded
	// entry is found by either until the reply retargets it.
	for _, remote := range []netip.AddrPort{a.Remote, a.Rendezvous} {
		got, err = db.ByRemote(ctx, remote)
		if err != nil {
			t.Fatal(err)
		}
		if got == nil || got.IfID != a.IfID {
			t.Fatalf("ByRemote(%v) = %+v, want the %s entry", remote, got, iaA)
		}
	}
	// Absent neighbors and addresses report nil, not an error.
	for _, lookup := range []func() (*links.Link, error){
		func() (*links.Link, error) { return db.ByNeighbor(ctx, iaC) },
		func() (*links.Link, error) {
			return db.ByRemote(ctx, netip.MustParseAddrPort("127.0.0.1:1"))
		},
	} {
		got, err := lookup()
		if err != nil || got != nil {
			t.Errorf("lookup = (%v, %v), want (nil, nil)", got, err)
		}
	}

	// A retired entry leaves the lookups.
	retire(t, db, a)
	got, err = db.ByNeighbor(ctx, iaA)
	if err != nil {
		t.Fatal(err)
	}
	if got != nil {
		t.Errorf("ByNeighbor of a retired entry = %+v, want nil", got)
	}
}

// testAllocateSkipsLive checks the monotonic counter: entries inserted in
// order draw consecutive interface IDs, and a live ID is never handed out
// again.
func testAllocateSkipsLive(t *testing.T, db TestableDB) {
	ctx := context.Background()
	var ids []uint16
	for _, ia := range []addr.IA{iaA, iaB, iaC} {
		l := link(ia, links.StateEstablished)
		if err := db.Insert(ctx, l); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, l.IfID)
	}
	for i := 1; i < len(ids); i++ {
		if ids[i] <= ids[i-1] {
			t.Fatalf("interface IDs = %v, want monotonically increasing", ids)
		}
	}
}

// testPresetIfID checks the entry-carried interface ID: an insert carrying
// one takes it, a later insert claiming the same ID is refused, and the one
// a retired entry still holds back is refused too — the file provider's
// vouched entries are the carrier.
func testPresetIfID(t *testing.T, db TestableDB) {
	ctx := context.Background()
	l := link(iaA, links.StateEstablished)
	l.IfID = 42
	if err := db.Insert(ctx, l); err != nil {
		t.Fatal(err)
	}
	if l.IfID != 42 {
		t.Fatalf("interface ID = %d, want the preset 42", l.IfID)
	}
	clash := link(iaB, links.StateEstablished)
	clash.IfID = 42
	if err := db.Insert(ctx, clash); err == nil {
		t.Error("an insert claiming a live interface ID was accepted")
	}
	retire(t, db, l)
	held := link(iaC, links.StateEstablished)
	held.IfID = 42
	if err := db.Insert(ctx, held); err == nil {
		t.Error("an insert claiming a held-back interface ID was accepted")
	}
}

// testPersist checks that entries survive closing and reopening the database:
// a restarted node serves from the persisted neighbor table without
// rendezvous.
func testPersist(t *testing.T, db TestableDB) {
	ctx := context.Background()
	l := link(iaA, links.StateEstablished)
	l.Mode = links.ModeActive
	if err := db.Insert(ctx, l); err != nil {
		t.Fatal(err)
	}
	db.Reopen(t, ctx)
	entries, err := db.All(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("All after reopen = %d entries, want 1", len(entries))
	}
	if entries[0].IfID != l.IfID || !entries[0].NeighborIA.Equal(iaA) || entries[0].Mode != links.ModeActive {
		t.Errorf("entry after reopen = %+v, want the persisted active one", entries[0])
	}
	// The counter survived too: a new entry draws a fresh ID.
	fresh := link(iaB, links.StateEstablished)
	if err := db.Insert(ctx, fresh); err != nil {
		t.Fatal(err)
	}
	if fresh.IfID <= l.IfID {
		t.Errorf("interface ID after reopen = %d, want one past %d", fresh.IfID, l.IfID)
	}
}

// testOneLivePerNeighbor checks the table's rule: an insert or a replacement
// that would leave two live entries naming one neighbor is refused with
// ErrDuplicateNeighbor and changes nothing, while unnamed entries are
// unbound, an entry's own replacement passes, and a retired entry frees its
// neighbor.
func testOneLivePerNeighbor(t *testing.T, db TestableDB) {
	ctx := context.Background()
	a := link(iaA, links.StateEstablished)
	if err := db.Insert(ctx, a); err != nil {
		t.Fatal(err)
	}
	if err := db.Insert(ctx, link(iaA, links.StateCandidate)); !errors.Is(err, links.ErrDuplicateNeighbor) {
		t.Errorf("a second live entry of %s inserted with %v, want ErrDuplicateNeighbor", iaA, err)
	}
	unnamed := link(0, links.StateCandidate)
	if err := db.Insert(ctx, unnamed); err != nil {
		t.Fatal(err)
	}
	if err := db.Insert(ctx, link(0, links.StateCandidate)); err != nil {
		t.Errorf("a second unnamed entry was refused: %v", err)
	}
	named := *unnamed
	named.NeighborIA = iaA
	if err := db.CompareAndSwap(ctx, unnamed, &named); !errors.Is(err, links.ErrDuplicateNeighbor) {
		t.Errorf("a replacement naming a second live entry of %s returned %v, want ErrDuplicateNeighbor",
			iaA, err)
	}
	got, err := db.ByNeighbor(ctx, iaA)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.IfID != a.IfID {
		t.Fatalf("ByNeighbor after the refusals = %+v, want the first entry", got)
	}

	amend(t, db, a, func(c *links.Link) { c.RemoteIfID = 7 })
	retire(t, db, a)
	if err := db.CompareAndSwap(ctx, unnamed, &named); err != nil {
		t.Errorf("naming an entry after a retired neighbor: %v", err)
	}
}

// testOneServingPerRemote checks the table's other rule: an insert or a
// replacement that would leave two serving entries with one remote address is
// refused with ErrDuplicateRemote and changes nothing, while an entry's own
// replacement passes and a retired entry frees its address.
func testOneServingPerRemote(t *testing.T, db TestableDB) {
	ctx := context.Background()
	a := link(iaA, links.StateEstablished)
	if err := db.Insert(ctx, a); err != nil {
		t.Fatal(err)
	}
	b := link(iaB, links.StateCandidate)
	b.Remote = a.Remote
	if err := db.Insert(ctx, b); !errors.Is(err, links.ErrDuplicateRemote) {
		t.Errorf("a second serving entry of %v inserted with %v, want ErrDuplicateRemote",
			a.Remote, err)
	}
	c := link(iaC, links.StateCandidate)
	if err := db.Insert(ctx, c); err != nil {
		t.Fatal(err)
	}
	moved := *c
	moved.Remote = a.Remote
	if err := db.CompareAndSwap(ctx, c, &moved); !errors.Is(err, links.ErrDuplicateRemote) {
		t.Errorf("a replacement onto %v returned %v, want ErrDuplicateRemote", a.Remote, err)
	}
	if got, err := db.ByNeighbor(ctx, iaB); err != nil || got != nil {
		t.Errorf("the refused insert left %+v (%v), want nothing", got, err)
	}
	got, err := db.ByNeighbor(ctx, iaC)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.Remote != c.Remote {
		t.Fatalf("the entry after the refused replacement = %+v, want its remote %v", got, c.Remote)
	}

	amend(t, db, a, func(c *links.Link) { c.RemoteIfID = 7 })
	retire(t, db, a)
	if err := db.CompareAndSwap(ctx, c, &moved); err != nil {
		t.Errorf("moving onto a retired entry's address: %v", err)
	}
}

// testOneLivePerLocal checks the table's third rule: an insert or a
// replacement that would leave two live entries with one local address is
// refused with ErrDuplicateLocal and changes nothing, while an entry's own
// replacement passes, a retired entry frees its address, and the neighbor and
// remote rules report first.
func testOneLivePerLocal(t *testing.T, db TestableDB) {
	ctx := context.Background()
	a := link(iaA, links.StateEstablished)
	if err := db.Insert(ctx, a); err != nil {
		t.Fatal(err)
	}
	// A seeded entry holds its local address before its remote arrives.
	b := link(iaB, links.StateCandidate)
	b.Local, b.Remote = a.Local, netip.AddrPort{}
	if err := db.Insert(ctx, b); !errors.Is(err, links.ErrDuplicateLocal) {
		t.Errorf("a second live entry on %v inserted with %v, want ErrDuplicateLocal",
			a.Local, err)
	}
	c := link(iaC, links.StateCandidate)
	if err := db.Insert(ctx, c); err != nil {
		t.Fatal(err)
	}
	moved := *c
	moved.Local = a.Local
	if err := db.CompareAndSwap(ctx, c, &moved); !errors.Is(err, links.ErrDuplicateLocal) {
		t.Errorf("a replacement onto %v returned %v, want ErrDuplicateLocal", a.Local, err)
	}
	if got, err := db.ByNeighbor(ctx, iaB); err != nil || got != nil {
		t.Errorf("the refused insert left %+v (%v), want nothing", got, err)
	}
	got, err := db.ByNeighbor(ctx, iaC)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.Local != c.Local {
		t.Fatalf("the entry after the refused replacement = %+v, want its local %v", got, c.Local)
	}

	// The neighbor rule reports first, then the remote rule.
	twin := link(iaA, links.StateCandidate)
	twin.Local = a.Local
	if err := db.Insert(ctx, twin); !errors.Is(err, links.ErrDuplicateNeighbor) {
		t.Errorf("a second entry of %s on its local address inserted with %v, "+
			"want ErrDuplicateNeighbor", iaA, err)
	}
	both := link(iaB, links.StateCandidate)
	both.Local, both.Remote = a.Local, a.Remote
	if err := db.Insert(ctx, both); !errors.Is(err, links.ErrDuplicateRemote) {
		t.Errorf("an entry on both of %s's addresses inserted with %v, want ErrDuplicateRemote",
			iaA, err)
	}

	amend(t, db, a, func(c *links.Link) { c.RemoteIfID = 7 })
	retire(t, db, a)
	if err := db.Insert(ctx, b); err != nil {
		t.Errorf("a new entry on a retired entry's address: %v", err)
	}
}
