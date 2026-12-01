package links_test

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/scionproto/scion/pkg/addr"

	"github.com/fancl20/cion/pkg/modules/links"
	"github.com/fancl20/cion/pkg/modules/links/impl/dbtest"
	"github.com/fancl20/cion/pkg/modules/links/impl/memory"
)

// notifyingDB adapts a memory store wrapped by Notifying to the contract
// harness.
type notifyingDB struct {
	links.DB
}

func (d *notifyingDB) Prepare(*testing.T, context.Context) {
	d.DB = links.Notifying(memory.New(), func() {})
}

func (d *notifyingDB) Reopen(t *testing.T, _ context.Context) {
	t.Skip("an in-memory table does not persist")
}

// TestNotifyingContract checks that a store wrapped by Notifying keeps the
// contract the bare store keeps.
func TestNotifyingContract(t *testing.T) {
	dbtest.Run(t, &notifyingDB{})
}

// TestNotifyingSignalsWrites checks the signal: once for each successful
// insert and replacement, and never for a refused write or a read.
func TestNotifyingSignalsWrites(t *testing.T) {
	ctx := context.Background()
	signals := 0
	db := links.Notifying(memory.New(), func() { signals++ })
	ia := addr.MustIAFrom(20, 0xfd0000000001)
	l := &links.Link{
		NeighborIA: ia,
		Local:      netip.MustParseAddrPort("127.0.0.1:31001"),
		Remote:     netip.MustParseAddrPort("127.0.0.1:31002"),
		State:      links.StateCandidate,
	}
	if err := db.Insert(ctx, l); err != nil {
		t.Fatal(err)
	}
	if signals != 1 {
		t.Errorf("signals after an insert = %d, want 1", signals)
	}
	read, err := db.ByNeighbor(ctx, ia)
	if err != nil || read == nil {
		t.Fatalf("ByNeighbor = %+v (%v), want the entry", read, err)
	}
	established := *read
	established.State = links.StateEstablished
	if err := db.CompareAndSwap(ctx, read, &established); err != nil {
		t.Fatal(err)
	}
	if signals != 2 {
		t.Errorf("signals after a replacement = %d, want 2", signals)
	}
	read, err = db.ByNeighbor(ctx, ia)
	if err != nil || read == nil {
		t.Fatalf("ByNeighbor = %+v (%v), want the entry", read, err)
	}
	activated := *read
	activated.Mode = links.ModeActive
	if err := db.CompareAndSwap(ctx, read, &activated); err != nil {
		t.Fatal(err)
	}
	if signals != 3 {
		t.Errorf("signals after a second replacement = %d, want 3", signals)
	}

	twin := &links.Link{
		NeighborIA: ia,
		Local:      netip.MustParseAddrPort("127.0.0.1:31003"),
		State:      links.StateCandidate,
	}
	if err := db.Insert(ctx, twin); !errors.Is(err, links.ErrDuplicateNeighbor) {
		t.Fatalf("a second live entry of %s inserted with %v, want ErrDuplicateNeighbor", ia, err)
	}
	stranger := &links.Link{IfID: 999, State: links.StateCandidate}
	if err := db.CompareAndSwap(ctx, stranger, stranger); err == nil {
		t.Fatal("replacing an unstored interface ID succeeded")
	}
	if err := db.CompareAndSwap(ctx, read, &activated); !errors.Is(err, links.ErrChanged) {
		t.Fatalf("a replacement over an entry changed since the read returned %v, want ErrChanged",
			err)
	}
	if _, err := db.All(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ByNeighbor(ctx, ia); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ByRemote(ctx, l.Remote); err != nil {
		t.Fatal(err)
	}
	if signals != 3 {
		t.Errorf("signals after refused writes and reads = %d, want the 3 of the writes", signals)
	}
}
