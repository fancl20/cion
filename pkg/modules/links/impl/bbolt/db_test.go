package bbolt

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/scionproto/scion/pkg/addr"
	"go.etcd.io/bbolt"

	filedb "github.com/fancl20/cion/internal/dbtest"
	"github.com/fancl20/cion/pkg/modules/links"
	"github.com/fancl20/cion/pkg/modules/links/impl/dbtest"
)

// testableDB adapts the bbolt implementation to the contract test harness
// over the shared file-backed lifecycle.
type testableDB struct {
	links.DB
	file *filedb.FileDB[links.DB]
}

func (d *testableDB) Prepare(t *testing.T, ctx context.Context) {
	d.file.Prepare(t)
	d.DB = d.file.DB()
}

func (d *testableDB) Reopen(t *testing.T, ctx context.Context) {
	d.file.Reopen(t)
	d.DB = d.file.DB()
}

func TestDB(t *testing.T) {
	dbtest.Run(t, &testableDB{
		file: filedb.NewFileDB(func(path string) (links.DB, error) {
			return New(path, nil)
		}),
	})
}

// TestAllocateHoldsRetired checks the interface ID holdback: with the counter
// rewound onto it, the allocator hands out the ID of an entry retired beyond
// the holdback but never that of a live or recently retired entry.
func TestAllocateHoldsRetired(t *testing.T) {
	path := filepath.Join(t.TempDir(), "links.db")
	db, err := New(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	ctx := context.Background()

	live := &links.Link{NeighborIA: ia(1), State: links.StateEstablished}
	recent := &links.Link{NeighborIA: ia(2), State: links.StateCandidate}
	old := &links.Link{NeighborIA: ia(3), State: links.StateCandidate}
	for _, l := range []*links.Link{live, recent, old} {
		if err := db.Insert(ctx, l); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	retire := func(l *links.Link, at time.Time) {
		t.Helper()
		retired := *l
		retired.State = links.StateRetired
		retired.Retired = at
		if err := db.CompareAndSwap(ctx, l, &retired); err != nil {
			t.Fatal(err)
		}
	}
	retire(recent, now)
	retire(old, now.Add(-links.IfIDHoldback-time.Minute))

	// Rewind the persisted counter onto the oldest held ID so every
	// allocation walks past all three.
	b := db.(*bboltDB)
	if err := b.db.Batch(func(tx *bbolt.Tx) error {
		return tx.Bucket([]byte(metaBucket)).
			Put([]byte(nextIfIDKey), beUint16(old.IfID))
	}); err != nil {
		t.Fatal(err)
	}
	allocated := make(map[uint16]bool)
	for i := range uint64(4) {
		fresh := &links.Link{NeighborIA: ia(4 + i), State: links.StateEstablished}
		if err := db.Insert(ctx, fresh); err != nil {
			t.Fatal(err)
		}
		allocated[fresh.IfID] = true
	}
	if allocated[live.IfID] || allocated[recent.IfID] {
		t.Errorf("allocated a held interface ID: live=%d recent=%d got=%v",
			live.IfID, recent.IfID, allocated)
	}
	if !allocated[old.IfID] {
		t.Errorf("the ID retired beyond the holdback (%d) was never reallocated: %v",
			old.IfID, allocated)
	}
}

func ia(n uint64) addr.IA {
	return addr.MustIAFrom(20, addr.AS(0xfd0000000000+n))
}
