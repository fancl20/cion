package measured

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fancl20/cion/pkg/modules/links"
	"github.com/fancl20/cion/pkg/modules/links/impl/memory"
)

// TestLinkTableChangeLandsOnTheHeldLink checks the change that lands on the
// link as the table holds it: it applies to the stored link and returns the
// link as it stands, writes nothing when it changes nothing, reads again when
// another writer lands under it — that writer's change standing beside its
// own — and answers an error for an interface ID the table holds no link of.
// A change refusing on the link as it holds it writes nothing and answers its
// refusal.
func TestLinkTableChangeLandsOnTheHeldLink(t *testing.T) {
	ctx := context.Background()
	signals := 0
	store := &changedStore{DB: memory.New()}
	table := linkTable{links.Notifying(store, func() { signals++ })}
	live := liveLink(rendezvousIA, 29061)
	if err := table.insert(ctx, live); err != nil {
		t.Fatal(err)
	}
	if signals != 1 {
		t.Fatalf("signals after the insert = %d, want 1", signals)
	}
	moved := netip.MustParseAddrPort("127.0.0.1:29099")
	landed, err := table.change(ctx, live.IfID, func(cur *links.Link) error {
		cur.Remote = moved
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if stored := entryByIfID(t, store, live.IfID); landed.Remote != moved || stored.Remote != moved {
		t.Errorf("the change landed %v and stored %v, want both at %v",
			landed.Remote, stored.Remote, moved)
	}
	if signals != 2 {
		t.Errorf("signals after the change = %d, want 2", signals)
	}

	// A change that leaves the link as it stands writes nothing.
	landed, err = table.change(ctx, live.IfID, func(cur *links.Link) error {
		cur.Remote = moved
		return nil
	})
	if err != nil || landed.Remote != moved || signals != 2 {
		t.Errorf("an empty change returned %+v (%v) after %d signals, want the link unchanged and no signal",
			landed, err, signals)
	}

	// Another writer lands between the read and the write: the change reads
	// the link again and lands beside that writer's change.
	seeded := netip.MustParseAddrPort("127.0.0.1:30043")
	store.afterAll = func(ctx context.Context) error {
		current, err := store.ByNeighbor(ctx, rendezvousIA)
		if err != nil {
			return err
		}
		other := *current
		other.Rendezvous = seeded
		return store.CompareAndSwap(ctx, current, &other)
	}
	store.all.Store(true)
	landed, err = table.change(ctx, live.IfID, func(cur *links.Link) error {
		cur.RemoteIfID = 7
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if landed.Rendezvous != seeded || landed.RemoteIfID != 7 || landed.Remote != moved {
		t.Errorf("the change landed %+v, want the other writer's rendezvous %v beside its own "+
			"interface 7, the address %v kept", landed, seeded, moved)
	}

	// A change refusing on the link as the table holds it writes nothing and
	// answers its refusal.
	refused := errors.New("the link is not as the change decided on")
	if _, err := table.change(ctx, live.IfID, func(cur *links.Link) error {
		if cur.RemoteIfID == 7 {
			return refused
		}
		cur.RemoteIfID = 8
		return nil
	}); !errors.Is(err, refused) || entryByIfID(t, store, live.IfID).RemoteIfID != 7 ||
		signals != 3 {
		t.Errorf("a refusing change answered %v, the link at interface %d after %d signals; want the "+
			"refusal, interface 7, and 3 signals", err, entryByIfID(t, store, live.IfID).RemoteIfID, signals)
	}

	// An interface ID the table holds no link of is an error.
	if _, err := table.change(ctx, 9999, func(*links.Link) error { return nil }); !errors.Is(err, errGone) {
		t.Errorf("a change of an unknown interface returned %v, want the gone error", err)
	}
}

// TestLinkTableChangeIfLandsOnlyAsRead checks the change that lands only while
// the link is as the caller read it: it applies to the link as read, and is
// refused, the link left as the other writer made it, once the link changed
// since the read.
func TestLinkTableChangeIfLandsOnlyAsRead(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	table := linkTable{store}
	live := liveLink(rendezvousIA, 29062)
	if err := table.insert(ctx, live); err != nil {
		t.Fatal(err)
	}
	read, err := store.ByNeighbor(ctx, rendezvousIA)
	if err != nil || read == nil {
		t.Fatalf("ByNeighbor = %+v (%v), want the link", read, err)
	}
	moved := netip.MustParseAddrPort("127.0.0.1:29098")
	landed, err := table.changeIf(ctx, read, func(cur *links.Link) error {
		cur.Remote = moved
		return nil
	})
	if err != nil || landed.Remote != moved {
		t.Fatalf("the change of the link as read returned %+v (%v), want it landed at %v",
			landed, err, moved)
	}
	if _, err := table.changeIf(ctx, read, func(cur *links.Link) error {
		cur.RemoteIfID = 7
		return nil
	}); !errors.Is(err, links.ErrChanged) {
		t.Errorf("a change of the link as it was before the first landed returned %v, want ErrChanged", err)
	}
	if stored := entryByIfID(t, store, live.IfID); stored.RemoteIfID != 0 || stored.Remote != moved {
		t.Errorf("the refused change left %+v, want the first change alone", stored)
	}
	if _, err := table.changeIf(ctx, &links.Link{IfID: 9999}, func(*links.Link) error { return nil }); err == nil {
		t.Error("a change of a link the table holds none of succeeded, want an error")
	}
}

// TestLinkTableTransitions checks each transition's contract on the link as
// the table holds it: what it sets, what it leaves, and how it treats a
// retired link.
func TestLinkTableTransitions(t *testing.T) {
	ctx := context.Background()
	// at is a link address on the loopback host.
	at := func(port uint16) netip.AddrPort {
		return netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)
	}
	// candidate returns a table holding a candidate of rendezvousIA, as the
	// caller read it.
	candidate := func(t *testing.T) (linkTable, *links.Link) {
		t.Helper()
		table := linkTable{memory.New()}
		l := liveLink(rendezvousIA, 29071)
		l.State = links.StateCandidate
		if err := table.insert(ctx, l); err != nil {
			t.Fatal(err)
		}
		return table, l
	}

	t.Run("establish", func(t *testing.T) {
		table, l := candidate(t)
		landed, err := table.establish(ctx, l.IfID, peerSide{
			remote: at(29101), remoteIfID: 9, mode: links.ModeActive,
		})
		if err != nil {
			t.Fatal(err)
		}
		if landed.State != links.StateEstablished || landed.Remote != at(29101) ||
			landed.RemoteIfID != 9 || !landed.Active() || landed.Local != l.Local {
			t.Errorf("the established link = %+v, want established and active at the peer's side "+
				"on its own address %v", landed, l.Local)
		}
		// A zero address keeps the one the link records.
		landed, err = table.establish(ctx, l.IfID, peerSide{remoteIfID: 10, mode: links.ModePassive})
		if err != nil || landed.Remote != at(29101) || landed.RemoteIfID != 10 || landed.Active() {
			t.Errorf("the link established without an address = %+v (%v), want the address %v kept, "+
				"interface 10, passive", landed, err, at(29101))
		}
	})
	t.Run("a retired link stands behind its peer again", func(t *testing.T) {
		table, l := candidate(t)
		if _, err := table.retire(ctx, l.IfID); err != nil {
			t.Fatal(err)
		}
		landed, err := table.establish(ctx, l.IfID, peerSide{remoteIfID: 9, mode: links.ModeActive})
		if err != nil || landed.State != links.StateEstablished || !landed.Retired.IsZero() {
			t.Errorf("the retired link established = %+v (%v), want it established again, its retirement ended",
				landed, err)
		}
	})
	t.Run("seed", func(t *testing.T) {
		table, l := candidate(t)
		landed, err := table.seed(ctx, l.IfID, at(29102), 11)
		if err != nil || landed.Remote != at(29102) || landed.RemoteIfID != 11 ||
			landed.State != links.StateCandidate {
			t.Errorf("the seeded candidate = %+v (%v), want the peer's side on the candidate", landed, err)
		}
		if _, err := table.establish(ctx, l.IfID, peerSide{remoteIfID: 9, mode: links.ModeActive}); err != nil {
			t.Fatal(err)
		}
		landed, err = table.seed(ctx, l.IfID, at(29103), 12)
		if err != nil || landed.State != links.StateEstablished {
			t.Errorf("the seeded established link = %+v (%v), want it established still", landed, err)
		}
		if _, err := table.retire(ctx, l.IfID); err != nil {
			t.Fatal(err)
		}
		landed, err = table.seed(ctx, l.IfID, at(29104), 13)
		if err != nil || landed.State != links.StateRetired {
			t.Errorf("the seeded retired link = %+v (%v), want it retired still", landed, err)
		}
	})
	t.Run("hold", func(t *testing.T) {
		table, l := candidate(t)
		landed, err := table.hold(ctx, l.IfID, links.ModeActive)
		if err != nil || !landed.Active() || landed.State != links.StateCandidate {
			t.Errorf("the held link = %+v (%v), want the candidate active", landed, err)
		}
		if _, err := table.retire(ctx, l.IfID); err != nil {
			t.Fatal(err)
		}
		landed, err = table.hold(ctx, l.IfID, links.ModePassive)
		if err != nil || landed.State != links.StateRetired || !landed.Active() {
			t.Errorf("the retired link held = %+v (%v), want it retired and active still", landed, err)
		}
	})
	t.Run("rendezvous", func(t *testing.T) {
		table, l := candidate(t)
		landed, err := table.rendezvous(ctx, l.IfID, linkIA, at(29105), 14)
		if err != nil || !landed.NeighborIA.Equal(linkIA) || landed.Remote != at(29105) ||
			landed.RemoteIfID != 14 || landed.State != links.StateCandidate {
			t.Errorf("the candidate the reply seeded = %+v (%v), want the reply's facts on the candidate",
				landed, err)
		}
		// A link the table holds established refuses the reply and keeps its side.
		if _, err := table.establish(ctx, l.IfID, peerSide{
			remote: at(29106), remoteIfID: 15, mode: links.ModeActive,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := table.rendezvous(ctx, l.IfID, linkIA, at(29107), 16); !errors.Is(err, links.ErrChanged) {
			t.Errorf("a reply on the established link returned %v, want ErrChanged", err)
		}
		if held := entryByIfID(t, table.store, l.IfID); held.State != links.StateEstablished ||
			held.Remote != at(29106) || held.RemoteIfID != 15 {
			t.Errorf("the established link after the refused reply = %+v, want its confirmed side kept", held)
		}
		// A retired link takes the reply's facts and stays retired.
		if _, err := table.retire(ctx, l.IfID); err != nil {
			t.Fatal(err)
		}
		landed, err = table.rendezvous(ctx, l.IfID, linkIA, at(29108), 17)
		if err != nil || landed.State != links.StateRetired || landed.Remote != at(29108) {
			t.Errorf("the retired link the reply seeded = %+v (%v), want the reply's facts on a retired link",
				landed, err)
		}
	})
	t.Run("follow", func(t *testing.T) {
		table, l := candidate(t)
		landed, err := table.follow(ctx, l.IfID, at(29109))
		if err != nil || landed.Remote != at(29109) || landed.State != links.StateCandidate {
			t.Errorf("the candidate followed its flow = %+v (%v), want the observation on the candidate",
				landed, err)
		}
		if _, err := table.establish(ctx, l.IfID, peerSide{remote: at(29110), remoteIfID: 18}); err != nil {
			t.Fatal(err)
		}
		if _, err := table.follow(ctx, l.IfID, at(29111)); !errors.Is(err, links.ErrChanged) {
			t.Errorf("a flow's observation on the established link returned %v, want ErrChanged", err)
		}
		if held := entryByIfID(t, table.store, l.IfID); held.Remote != at(29110) {
			t.Errorf("the established link after the refused observation = %+v, want its confirmed side kept",
				held)
		}
		if _, err := table.retire(ctx, l.IfID); err != nil {
			t.Fatal(err)
		}
		if _, err := table.follow(ctx, l.IfID, at(29112)); !errors.Is(err, links.ErrChanged) {
			t.Errorf("a flow's observation on the retired link returned %v, want ErrChanged", err)
		}
	})
	t.Run("retire", func(t *testing.T) {
		table, l := candidate(t)
		if _, err := table.retire(ctx, l.IfID); err != nil {
			t.Fatal(err)
		}
		retired := entryByIfID(t, table.store, l.IfID)
		if retired.State != links.StateRetired || retired.Retired.IsZero() ||
			time.Since(retired.Retired) > time.Minute {
			t.Errorf("the retired link = %+v, want it retired now", retired)
		}
		if _, err := table.retire(ctx, l.IfID); err != nil {
			t.Fatal(err)
		}
		if again := entryByIfID(t, table.store, l.IfID); !again.Retired.Equal(retired.Retired) {
			t.Errorf("the link retired twice at %v, want it standing as the first retirement left it at %v",
				again.Retired, retired.Retired)
		}
	})
}

// storeWrites returns the neighbor store contract's write methods, its methods
// beside its reads and its Close: a write added to the contract joins them.
func storeWrites(t *testing.T) map[string]bool {
	t.Helper()
	contract := reflect.TypeFor[links.DB]()
	reads := map[string]bool{"All": true, "ByRemote": true, "ByNeighbor": true, "Close": true}
	writes := make(map[string]bool)
	for method := range contract.Methods() {
		if name := method.Name; !reads[name] {
			writes[name] = true
		}
	}
	if len(writes) != 2 {
		t.Fatalf("the store contract's writes = %v, want the insert and the compare-and-swap",
			slices.Sorted(maps.Keys(writes)))
	}
	return writes
}

// packageNames returns the names a file's imports go by: a selector on one of
// them names a package's own function, never a method on a value.
func packageNames(file *ast.File) map[string]bool {
	names := make(map[string]bool, len(file.Imports))
	for _, imp := range file.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		names[path[strings.LastIndex(path, "/")+1:]] = true
		if imp.Name != nil {
			names[imp.Name.Name] = true
		}
	}
	return names
}

// TestLinkTableOwnsTheWrites checks that the table is the neighbor store's one
// writer in this package: no production file but the table's names one of the
// store's writes, called or taken as a value, whatever the store is called
// there. A package's function of a write's name, `slices.Insert`, is no write.
func TestLinkTableOwnsTheWrites(t *testing.T) {
	writes := storeWrites(t)
	files, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	inTable := 0
	for _, f := range files {
		name := f.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		packages := packageNames(file)
		ast.Inspect(file, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok || !writes[sel.Sel.Name] {
				return true
			}
			if id, ok := sel.X.(*ast.Ident); ok && packages[id.Name] {
				return true
			}
			if name == "linktable.go" {
				inTable++
				return true
			}
			t.Errorf("%s: %s writes the link store outside the table",
				fset.Position(sel.Pos()), sel.Sel.Name)
			return true
		})
	}
	if inTable == 0 {
		t.Error("the table's own file writes the link store nowhere; the scan reads the wrong files")
	}
}
