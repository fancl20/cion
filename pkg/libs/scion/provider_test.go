package scion

import (
	"context"
	"errors"
	"hash"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/private/util"
	cryptopb "github.com/scionproto/scion/pkg/proto/crypto"
	"github.com/scionproto/scion/pkg/scrypto"
	spath "github.com/scionproto/scion/pkg/slayers/path/scion"

	"github.com/fancl20/cion/pkg/libs/bus"
	"github.com/fancl20/cion/pkg/libs/evidence"
	"github.com/fancl20/cion/pkg/libs/segment"
	"github.com/fancl20/cion/pkg/modules/links"
	"github.com/fancl20/cion/pkg/modules/pathdb"
)

var (
	iaCore  = addr.MustIAFrom(20, 0xff0000000001)
	iaMid   = addr.MustIAFrom(20, 0xff0000000002)
	iaLeaf  = addr.MustIAFrom(20, 0xff0000000003)
	iaDest  = addr.MustIAFrom(20, 0xff0000000004)
	iaCore2 = addr.MustIAFrom(20, 0xff0000000005)
	iaBelow = addr.MustIAFrom(20, 0xff0000000006)
)

// fakePathDB is an in-memory path database.
type fakePathDB struct{ segs []*pathdb.Segment }

func (d *fakePathDB) Insert(_ context.Context, seg *pathdb.Segment) (bool, error) {
	d.segs = append(d.segs, seg)
	return true, nil
}

func (d *fakePathDB) Get(_ context.Context, q pathdb.Query) ([]*pathdb.Segment, error) {
	var out []*pathdb.Segment
	for _, s := range d.segs {
		if q.Type != pathdb.SegmentTypeUnspecified && q.Type != s.Type {
			continue
		}
		if !q.SrcIA.IsZero() && !q.SrcIA.Equal(s.FirstIA()) {
			continue
		}
		if !q.DstIA.IsZero() && !q.DstIA.Equal(s.LastIA()) {
			continue
		}
		out = append(out, s)
	}
	return out, nil
}

func (d *fakePathDB) DeleteExpired(context.Context, time.Time) (int, error) { return 0, nil }
func (d *fakePathDB) Close() error                                          { return nil }

// linePCB builds the unsigned route form of a segment crossing the given
// ASes in order, MACed with the test forwarding key.
func linePCB(t *testing.T, now time.Time, ias ...addr.IA) *segment.PCB {
	t.Helper()
	pcb, err := segment.PCBWithID(now, 0x111)
	if err != nil {
		t.Fatal(err)
	}
	for i, ia := range ias {
		opts := segment.EntryOptions{}
		if i > 0 {
			opts.IngressIfID = testIfID
		}
		if i < len(ias)-1 {
			opts.EgressIfID = testIfID
		}
		if _, err := pcb.AppendRouteHop(ia, opts, testMACHasher); err != nil {
			t.Fatal(err)
		}
	}
	return pcb
}

func testMACHasher() hash.Hash {
	h, _ := scrypto.InitMac(testMACKeyBytes)
	return h
}

// checkHops fails the test unless the path's hop fields run exactly the
// given entries' hop fields in order.
func checkHops(t *testing.T, path *spath.Decoded, entries ...segment.ASEntry) {
	t.Helper()
	if len(path.HopFields) != len(entries) {
		t.Fatalf("path = %d hops, want the entries' %d", len(path.HopFields), len(entries))
	}
	for i, e := range entries {
		if path.HopFields[i] != e.Hop {
			t.Fatalf("hop %d = %+v, want entry %d's %+v", i, path.HopFields[i], i, e.Hop)
		}
	}
}

// TestProviderLocalPath checks the local-only resolution: a core destination
// resolves to the reversed freshest up segment, without any fetch.
func TestProviderLocalPath(t *testing.T) {
	db := &fakePathDB{}
	if _, err := db.Insert(context.Background(), &pathdb.Segment{
		Type: pathdb.SegmentTypeUp,
		PCB:  linePCB(t, time.Now(), iaCore, iaMid, iaLeaf),
	}); err != nil {
		t.Fatal(err)
	}
	fetched := false
	p := &PathProvider{
		IA: iaLeaf,
		DB: db,
		Lookup: func(context.Context, addr.IA) []*pathdb.Segment {
			fetched = true
			return nil
		},
	}

	path, err := p.LocalPath(iaCore)
	if err != nil {
		t.Fatal(err)
	}
	if len(path.HopFields) != 3 {
		t.Fatalf("route to the core = %d hops, want 3", len(path.HopFields))
	}
	if path.InfoFields[0].ConsDir {
		t.Error("route to the core is not reversed")
	}
	if fetched {
		t.Error("LocalPath fetched down segments, want local state only")
	}
}

// TestProviderLocalPathOnPath checks the on-path resolution: a destination
// an up segment already contains mid-segment resolves to the
// truncated reversed path, still without any fetch.
func TestProviderLocalPathOnPath(t *testing.T) {
	up := linePCB(t, time.Now(), iaCore, iaMid, iaLeaf)
	db := &fakePathDB{}
	if _, err := db.Insert(context.Background(), &pathdb.Segment{
		Type: pathdb.SegmentTypeUp,
		PCB:  up,
	}); err != nil {
		t.Fatal(err)
	}
	fetched := false
	p := &PathProvider{
		IA: iaLeaf,
		DB: db,
		Lookup: func(context.Context, addr.IA) []*pathdb.Segment {
			fetched = true
			return nil
		},
	}

	path, err := p.LocalPath(iaMid)
	if err != nil {
		t.Fatal(err)
	}
	if len(path.HopFields) != 2 || len(path.InfoFields) != 1 {
		t.Fatalf("route to the middle = %d hops / %d segments, want 2/1",
			len(path.HopFields), len(path.InfoFields))
	}
	if path.InfoFields[0].ConsDir {
		t.Error("route to the middle is not reversed")
	}
	checkHops(t, path, up.Entries[2], up.Entries[1])
	if fetched {
		t.Error("LocalPath fetched down segments, want local state only")
	}
}

// TestProviderLocalISDAS checks that the local ISD-AS errors rather than
// composing — in both variants, whatever down segments a fetch would find.
func TestProviderLocalISDAS(t *testing.T) {
	db := &fakePathDB{}
	if _, err := db.Insert(context.Background(), &pathdb.Segment{
		Type: pathdb.SegmentTypeUp,
		PCB:  linePCB(t, time.Now(), iaCore, iaLeaf),
	}); err != nil {
		t.Fatal(err)
	}
	p := &PathProvider{
		IA: iaLeaf,
		DB: db,
		// A down segment whose terminator is the local node: the meeting
		// rule must not turn it into a route to self.
		Lookup: func(context.Context, addr.IA) []*pathdb.Segment {
			return []*pathdb.Segment{{
				Type: pathdb.SegmentTypeDown,
				PCB:  linePCB(t, time.Now(), iaCore, iaLeaf),
			}}
		},
	}
	if _, err := p.LocalPath(iaLeaf); err == nil {
		t.Error("LocalPath of the local ISD-AS succeeded, want error")
	}
	if _, err := p.Path(context.Background(), iaLeaf); err == nil {
		t.Error("Path of the local ISD-AS succeeded, want error")
	}
}

// TestProviderComposedPath checks the composed resolution from a leaf, the
// draft's Case 2: the up and down segments share only their core, and the
// join is the full reversed up segment composed before the full forward down
// segment.
func TestProviderComposedPath(t *testing.T) {
	up := linePCB(t, time.Now(), iaCore, iaMid, iaLeaf)
	down := linePCB(t, time.Now(), iaCore, iaDest)
	db := &fakePathDB{}
	if _, err := db.Insert(context.Background(), &pathdb.Segment{
		Type: pathdb.SegmentTypeUp,
		PCB:  up,
	}); err != nil {
		t.Fatal(err)
	}
	lookups := 0
	p := &PathProvider{
		IA: iaLeaf,
		DB: db,
		Lookup: func(_ context.Context, dst addr.IA) []*pathdb.Segment {
			lookups++
			if !dst.Equal(iaDest) {
				t.Errorf("looked up %v, want %v", dst, iaDest)
			}
			return []*pathdb.Segment{{Type: pathdb.SegmentTypeDown, PCB: down}}
		},
	}

	path, err := p.Path(context.Background(), iaDest)
	if err != nil {
		t.Fatal(err)
	}
	if lookups != 1 {
		t.Errorf("down-segment lookups = %d, want 1", lookups)
	}
	// Reversed up [leaf, mid, core] composed before the forward down
	// [core, dest]: five hops in two segments.
	if len(path.HopFields) != 5 || len(path.InfoFields) != 2 {
		t.Fatalf("composed path = %d hops / %d segments, want 5/2",
			len(path.HopFields), len(path.InfoFields))
	}
	if path.InfoFields[0].ConsDir || !path.InfoFields[1].ConsDir {
		t.Error("composed directions are not reversed-then-forward")
	}
	checkHops(t, path, up.Entries[2], up.Entries[1], up.Entries[0],
		down.Entries[0], down.Entries[1])
}

// TestProviderCommonAncestorPath checks the draft's Case 4: the up and down
// segments share an ancestor below the core, and the join truncates both at
// it.
func TestProviderCommonAncestorPath(t *testing.T) {
	up := linePCB(t, time.Now(), iaCore, iaMid, iaLeaf)
	down := linePCB(t, time.Now(), iaCore, iaMid, iaDest)
	db := &fakePathDB{}
	if _, err := db.Insert(context.Background(), &pathdb.Segment{
		Type: pathdb.SegmentTypeUp,
		PCB:  up,
	}); err != nil {
		t.Fatal(err)
	}
	p := &PathProvider{
		IA: iaLeaf,
		DB: db,
		Lookup: func(context.Context, addr.IA) []*pathdb.Segment {
			return []*pathdb.Segment{{Type: pathdb.SegmentTypeDown, PCB: down}}
		},
	}

	path, err := p.Path(context.Background(), iaDest)
	if err != nil {
		t.Fatal(err)
	}
	if len(path.HopFields) != 4 || len(path.InfoFields) != 2 {
		t.Fatalf("joined path = %d hops / %d segments, want 4/2",
			len(path.HopFields), len(path.InfoFields))
	}
	if path.InfoFields[0].ConsDir || !path.InfoFields[1].ConsDir {
		t.Error("joined directions are not reversed-then-forward")
	}
	// Truncated at the shared middle: [leaf, mid] then [mid, dest], the
	// core's hops absent from both parts.
	checkHops(t, path, up.Entries[2], up.Entries[1], down.Entries[1], down.Entries[2])
}

// TestProviderMeetingAtLocalNode checks the draft's Case 5 on the down side:
// the local node sits on the down segment, and the truncated forward down
// segment alone carries the travel.
func TestProviderMeetingAtLocalNode(t *testing.T) {
	up := linePCB(t, time.Now(), iaCore, iaMid)
	down := linePCB(t, time.Now(), iaCore, iaMid, iaDest)
	db := &fakePathDB{}
	if _, err := db.Insert(context.Background(), &pathdb.Segment{
		Type: pathdb.SegmentTypeUp,
		PCB:  up,
	}); err != nil {
		t.Fatal(err)
	}
	p := &PathProvider{
		IA: iaMid,
		DB: db,
		Lookup: func(context.Context, addr.IA) []*pathdb.Segment {
			return []*pathdb.Segment{{Type: pathdb.SegmentTypeDown, PCB: down}}
		},
	}

	path, err := p.Path(context.Background(), iaDest)
	if err != nil {
		t.Fatal(err)
	}
	if len(path.HopFields) != 2 || len(path.InfoFields) != 1 {
		t.Fatalf("route from the middle = %d hops / %d segments, want 2/1",
			len(path.HopFields), len(path.InfoFields))
	}
	if !path.InfoFields[0].ConsDir {
		t.Error("route from the middle is reversed, want the forward down segment")
	}
	checkHops(t, path, down.Entries[1], down.Entries[2])
}

// TestProviderCorePath checks the resolution on the core a down segment
// starts at: the segment alone is the complete route — the local-node
// meeting's shallowest case.
func TestProviderCorePath(t *testing.T) {
	down := linePCB(t, time.Now(), iaCore, iaMid, iaLeaf)
	p := &PathProvider{
		IA: iaCore,
		DB: &fakePathDB{},
		Lookup: func(context.Context, addr.IA) []*pathdb.Segment {
			return []*pathdb.Segment{{Type: pathdb.SegmentTypeDown, PCB: down}}
		},
	}

	path, err := p.Path(context.Background(), iaLeaf)
	if err != nil {
		t.Fatal(err)
	}
	if len(path.HopFields) != 3 {
		t.Fatalf("route from the core = %d hops, want the down segment's 3",
			len(path.HopFields))
	}
	if !path.InfoFields[0].ConsDir {
		t.Error("route from the core is reversed, want the forward down segment")
	}
	checkHops(t, path, down.Entries...)
}

// TestProviderCoreComposesFromItsCoreSegments checks a core's composition:
// its core segment [A, B, local] serves as an up segment does, reversed to
// the core at its origin and truncated to the core mid-segment, locally and
// enumerated; the down segments registered with the core, which its
// database holds beside its core segments, compose the routes below it from
// the lookup alone: the one to the node a segment ends at, and none to a
// node mid-segment the lookup serves nothing for, for they end below the
// core and serve as no up segment.
func TestProviderCoreComposesFromItsCoreSegments(t *testing.T) {
	ctx := context.Background()
	core := linePCB(t, time.Now(), iaCore, iaMid, iaCore2)
	down := linePCB(t, time.Now(), iaCore2, iaLeaf)
	deep := linePCB(t, time.Now(), iaCore2, iaBelow, iaDest)
	db := &fakePathDB{}
	for _, seg := range []*pathdb.Segment{
		{Type: pathdb.SegmentTypeCore, PCB: core},
		{Type: pathdb.SegmentTypeDown, PCB: down},
		{Type: pathdb.SegmentTypeDown, PCB: deep},
	} {
		if _, err := db.Insert(ctx, seg); err != nil {
			t.Fatal(err)
		}
	}
	p := &PathProvider{
		IA: iaCore2,
		DB: db,
		Lookup: func(_ context.Context, dst addr.IA) []*pathdb.Segment {
			if dst.Equal(iaLeaf) {
				return []*pathdb.Segment{{Type: pathdb.SegmentTypeDown, PCB: down}}
			}
			return nil
		},
	}

	path, err := p.LocalPath(iaCore)
	if err != nil {
		t.Fatal(err)
	}
	if path.InfoFields[0].ConsDir {
		t.Error("route to the origin core is not reversed")
	}
	checkHops(t, path, core.Entries[2], core.Entries[1], core.Entries[0])
	for _, tc := range []struct {
		dst     addr.IA
		entries []segment.ASEntry
	}{
		{iaCore, []segment.ASEntry{core.Entries[2], core.Entries[1], core.Entries[0]}},
		{iaMid, []segment.ASEntry{core.Entries[2], core.Entries[1]}},
		{iaLeaf, []segment.ASEntry{down.Entries[0], down.Entries[1]}},
	} {
		candidates, err := p.Enumerate(ctx, tc.dst)
		if err != nil {
			t.Fatal(err)
		}
		if len(candidates) != 1 {
			t.Fatalf("candidates to %v = %d, want 1", tc.dst, len(candidates))
		}
		checkHops(t, candidates[0].Path, tc.entries...)
	}
	if candidates, err := p.Enumerate(ctx, iaBelow); err != nil || len(candidates) != 0 {
		t.Errorf("candidates to a node mid-way down a registered segment = %d (%v), want none",
			len(candidates), err)
	}
}

// TestProviderPrefersFewestHops checks the order behind the declared sums: of
// fresh candidates declaring none, a staler up segment through a deeper parent
// wins on hops — the reason every candidate enters the computation, not the
// freshest per core.
func TestProviderPrefersFewestHops(t *testing.T) {
	fresh := linePCB(t, time.Now(), iaCore, iaLeaf)
	stale := linePCB(t, time.Now().Add(-2*time.Minute), iaCore, iaMid, iaLeaf)
	down := linePCB(t, time.Now(), iaCore, iaMid, iaDest)
	db := &fakePathDB{}
	for _, up := range []*segment.PCB{fresh, stale} {
		if _, err := db.Insert(context.Background(), &pathdb.Segment{
			Type: pathdb.SegmentTypeUp,
			PCB:  up,
		}); err != nil {
			t.Fatal(err)
		}
	}
	p := &PathProvider{
		IA: iaLeaf,
		DB: db,
		Lookup: func(context.Context, addr.IA) []*pathdb.Segment {
			return []*pathdb.Segment{{Type: pathdb.SegmentTypeDown, PCB: down}}
		},
	}

	path, err := p.Path(context.Background(), iaDest)
	if err != nil {
		t.Fatal(err)
	}
	// The deeper meeting through the stale segment joins at the middle in
	// four hops; the fresh segment meets only at the core in five.
	if len(path.HopFields) != 4 {
		t.Fatalf("joined path = %d hops, want the shorter join's 4", len(path.HopFields))
	}
	checkHops(t, path, stale.Entries[2], stale.Entries[1], down.Entries[1], down.Entries[2])
}

// TestProviderPrefersFresherPair checks the tiebreak behind hop count: joins
// of equal hops resolve to the fresher pair, the meeting's own rule carried
// from segments to pairs.
func TestProviderPrefersFresherPair(t *testing.T) {
	staleUp := linePCB(t, time.Now().Add(-10*time.Minute), iaCore, iaLeaf)
	freshUp := linePCB(t, time.Now(), iaCore2, iaLeaf)
	db := &fakePathDB{}
	for _, up := range []*segment.PCB{staleUp, freshUp} {
		if _, err := db.Insert(context.Background(), &pathdb.Segment{
			Type: pathdb.SegmentTypeUp,
			PCB:  up,
		}); err != nil {
			t.Fatal(err)
		}
	}
	p := &PathProvider{
		IA: iaLeaf,
		DB: db,
		Lookup: func(context.Context, addr.IA) []*pathdb.Segment {
			return []*pathdb.Segment{
				{Type: pathdb.SegmentTypeDown, PCB: linePCB(t, time.Now(), iaCore, iaDest)},
				{Type: pathdb.SegmentTypeDown, PCB: linePCB(t, time.Now(), iaCore2, iaDest)},
			}
		},
	}

	path, err := p.Path(context.Background(), iaDest)
	if err != nil {
		t.Fatal(err)
	}
	if len(path.HopFields) != 4 {
		t.Fatalf("joined path = %d hops, want either pair's 4", len(path.HopFields))
	}
	if got, want := path.InfoFields[0].Timestamp, util.TimeToSecs(freshUp.Timestamp()); got != want {
		t.Errorf("fresher pair's segment = timestamp %d, want the fresh up's %d", got, want)
	}
}

// TestProviderFilterCountsTraversedHopsOnly checks the interface-down filter
// against the meeting rule: a signal on a stretch the join drops no longer
// disqualifies it, and a signal on the traversed stretch keeps the join only
// as the last resort behind every clean one.
func TestProviderFilterCountsTraversedHopsOnly(t *testing.T) {
	upMid := linePCB(t, time.Now(), iaCore, iaMid, iaLeaf)
	upOther := linePCB(t, time.Now(), iaCore2, iaLeaf)
	downMid := linePCB(t, time.Now(), iaCore, iaMid, iaDest)
	downOther := linePCB(t, time.Now(), iaCore2, iaBelow, iaDest)
	newProvider := func() *PathProvider {
		db := &fakePathDB{}
		for _, up := range []*segment.PCB{upMid, upOther} {
			if _, err := db.Insert(context.Background(), &pathdb.Segment{
				Type: pathdb.SegmentTypeUp,
				PCB:  up,
			}); err != nil {
				t.Fatal(err)
			}
		}
		return &PathProvider{
			IA:            iaLeaf,
			DB:            db,
			InterfaceDown: new(bus.Topic[bus.InterfaceDownState]),
			Lookup: func(context.Context, addr.IA) []*pathdb.Segment {
				return []*pathdb.Segment{
					{Type: pathdb.SegmentTypeDown, PCB: downMid},
					{Type: pathdb.SegmentTypeDown, PCB: downOther},
				}
			},
		}
	}

	// The middle join crosses the signaled interface on its traversed
	// stretch: the clean join through the other core wins even though it is
	// the longer one.
	p := newProvider()
	signal(p.InterfaceDown, iaMid, testIfID)
	path, err := p.Path(context.Background(), iaDest)
	if err != nil {
		t.Fatal(err)
	}
	if len(path.HopFields) != 5 {
		t.Fatalf("joined path = %d hops, want the clean join's 5", len(path.HopFields))
	}
	checkHops(t, path, upOther.Entries[1], upOther.Entries[0],
		downOther.Entries[0], downOther.Entries[1], downOther.Entries[2])

	// The signal on the other core's stretch — traversed only by the join
	// through it — leaves the middle join clean and shorter.
	p = newProvider()
	signal(p.InterfaceDown, iaCore2, testIfID)
	path, err = p.Path(context.Background(), iaDest)
	if err != nil {
		t.Fatal(err)
	}
	if len(path.HopFields) != 4 {
		t.Fatalf("joined path = %d hops, want the middle join's 4", len(path.HopFields))
	}
	checkHops(t, path, upMid.Entries[2], upMid.Entries[1], downMid.Entries[1], downMid.Entries[2])

	// A signal on the dropped core-ward stretch of the up segment — the
	// entry above the meeting — leaves its join clean.
	p = newProvider()
	signal(p.InterfaceDown, iaCore, testIfID)
	path, err = p.Path(context.Background(), iaDest)
	if err != nil {
		t.Fatal(err)
	}
	if len(path.HopFields) != 4 {
		t.Fatalf("joined path = %d hops, want the middle join's 4 past the dropped stretch",
			len(path.HopFields))
	}
}

// TestProviderBootstrapRoute checks the enrollment fallback: before any up
// segment is verified, the reversed unverified beacon — the node's own hop
// already extended — serves the founder route in both resolution variants,
// LocalPath's with no fetch, and a verified up segment takes over the moment
// one exists.
func TestProviderBootstrapRoute(t *testing.T) {
	beacon := linePCB(t, time.Now(), iaCore, iaLeaf)
	route := beacon.ReversePath()
	fetched := false
	db := &fakePathDB{}
	p := &PathProvider{
		IA: iaLeaf,
		DB: db,
		Lookup: func(context.Context, addr.IA) []*pathdb.Segment {
			fetched = true
			return nil
		},
		Bootstrap: func(core addr.IA) *spath.Decoded {
			if !core.Equal(iaCore) {
				return nil
			}
			return route
		},
	}

	for _, resolve := range []struct {
		name string
		call func() (*spath.Decoded, error)
	}{
		{"LocalPath", func() (*spath.Decoded, error) { return p.LocalPath(iaCore) }},
		{"Path", func() (*spath.Decoded, error) {
			return p.Path(context.Background(), iaCore)
		}},
	} {
		path, err := resolve.call()
		if err != nil {
			t.Fatalf("%s over the bootstrap route: %v", resolve.name, err)
		}
		if len(path.HopFields) != 2 || len(path.InfoFields) != 1 {
			t.Errorf("%s = %d hops / %d segments, want the beacon's 2/1",
				resolve.name, len(path.HopFields), len(path.InfoFields))
		}
		if path.InfoFields[0].ConsDir {
			t.Errorf("%s is forward, want the reversed beacon", resolve.name)
		}
		// Path asks the lookup first, which answers nothing for a core;
		// LocalPath never asks.
		if resolve.name == "LocalPath" && fetched {
			t.Error("LocalPath over the bootstrap route fetched down segments, want local state only")
		}
	}

	// A verified up segment takes over the moment one exists: the route
	// grows the middle hop the stored segment carries.
	up := linePCB(t, time.Now(), iaCore, iaMid, iaLeaf)
	if _, err := db.Insert(context.Background(), &pathdb.Segment{
		Type: pathdb.SegmentTypeUp,
		PCB:  up,
	}); err != nil {
		t.Fatal(err)
	}
	path, err := p.LocalPath(iaCore)
	if err != nil {
		t.Fatal(err)
	}
	if len(path.HopFields) != 3 {
		t.Fatalf("route with a stored up segment = %d hops, want its 3",
			len(path.HopFields))
	}
	checkHops(t, path, up.Entries[2], up.Entries[1], up.Entries[0])
}

// TestProviderNoPath checks that a destination nothing resolves to is an
// error, not a hang: ErrNoPath, naming the destination, by Path and by
// LocalPath alike. The local ISD-AS is another error: no retry reaches it.
func TestProviderNoPath(t *testing.T) {
	p := &PathProvider{
		IA:     iaLeaf,
		DB:     &fakePathDB{},
		Lookup: func(context.Context, addr.IA) []*pathdb.Segment { return nil },
	}
	for name, err := range map[string]error{
		"Path":      firstError(p.Path(context.Background(), iaDest)),
		"LocalPath": firstError(p.LocalPath(iaDest)),
	} {
		if !errors.Is(err, ErrNoPath) || !strings.Contains(err.Error(), iaDest.String()) {
			t.Errorf("%s of a destination without segments = %v, want ErrNoPath naming %s",
				name, err, iaDest)
		}
	}
	if err := firstError(p.Path(context.Background(), iaLeaf)); err == nil || errors.Is(err, ErrNoPath) {
		t.Errorf("Path of the local ISD-AS = %v, want an error ErrNoPath does not match", err)
	}
}

// firstError returns a resolution's error alone.
func firstError(_ *spath.Decoded, err error) error { return err }

// TestPathExpiry checks the send-side expiry of a composed path: the
// earliest hop-field expiration across both segments.
func TestPathExpiry(t *testing.T) {
	now := time.Now()
	db := &fakePathDB{}
	if _, err := db.Insert(context.Background(), &pathdb.Segment{
		Type: pathdb.SegmentTypeUp,
		PCB:  linePCB(t, now, iaCore, iaMid, iaLeaf),
	}); err != nil {
		t.Fatal(err)
	}
	p := &PathProvider{
		IA: iaLeaf,
		DB: db,
		Lookup: func(context.Context, addr.IA) []*pathdb.Segment {
			return []*pathdb.Segment{{
				Type: pathdb.SegmentTypeDown,
				PCB: linePCB(t, now.Add(-time.Hour),
					iaCore, iaDest),
			}}
		},
	}
	path, err := p.Path(context.Background(), iaDest)
	if err != nil {
		t.Fatal(err)
	}

	segTTL := time.Duration(segment.HopExpTime+1) * (24 * time.Hour / 256)
	want := util.SecsToTime(util.TimeToSecs(now.Add(-time.Hour))).Add(segTTL)
	if got := PathExpiry(path); !got.Equal(want) {
		t.Errorf("path expiry = %v, want the older segment's %v", got, want)
	}
}

// testSigner signs by wrapping the body unsigned — the enumeration tests
// read entries, never verify them.
type testSigner struct{}

func (testSigner) Sign(
	_ context.Context, msg []byte, _ ...[]byte,
) (*cryptopb.SignedMessage, error) {

	return &cryptopb.SignedMessage{HeaderAndBody: msg}, nil
}

// linkHop names one AS entry of a test segment: the AS, its construction
// ingress and egress interface IDs — distinct, so a link-set reading can
// drop no pair unnoticed — and its egress link's declared one-way delay.
type linkHop struct {
	ia      addr.IA
	in, eg  uint16
	latency time.Duration
}

// signedLine builds a signed-entry segment crossing the given hops.
func signedLine(t *testing.T, now time.Time, hops ...linkHop) *segment.PCB {
	t.Helper()
	pcb, err := segment.PCBWithID(now, 0x111)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hops {
		if err := pcb.AppendEntry(context.Background(), h.ia, segment.EntryOptions{
			IngressIfID:   h.in,
			EgressIfID:    h.eg,
			EgressLatency: h.latency,
		}, testMACHasher, testSigner{}); err != nil {
			t.Fatal(err)
		}
	}
	return pcb
}

// TestEnumerateFacts checks the candidate's facts against hand-computed
// values: the link pairs of the traversed stretch alone — both interface
// IDs of each entry — the staler piece's timestamp as Fresh, and the rank
// fields the wrapper sorts by.
func TestEnumerateFacts(t *testing.T) {
	up := signedLine(t, time.Now(),
		linkHop{ia: iaCore, eg: 11},
		linkHop{ia: iaMid, in: 12, eg: 13},
		linkHop{ia: iaLeaf, in: 14},
	)
	stale := time.Now().Add(-time.Hour)
	down := signedLine(t, stale,
		linkHop{ia: iaCore, eg: 21},
		linkHop{ia: iaDest, in: 22},
	)
	db := &fakePathDB{}
	if _, err := db.Insert(context.Background(), &pathdb.Segment{
		Type: pathdb.SegmentTypeUp,
		PCB:  up,
	}); err != nil {
		t.Fatal(err)
	}
	p := &PathProvider{
		IA: iaLeaf,
		DB: db,
		Lookup: func(context.Context, addr.IA) []*pathdb.Segment {
			return []*pathdb.Segment{{Type: pathdb.SegmentTypeDown, PCB: down}}
		},
	}

	candidates, err := p.Enumerate(context.Background(), iaDest)
	if err != nil {
		t.Fatal(err)
	}
	if len(candidates) != 1 {
		t.Fatalf("candidates = %d, want the single join", len(candidates))
	}
	c := candidates[0]
	if c.Hops != 5 || len(c.Path.HopFields) != 5 || len(c.Path.InfoFields) != 2 {
		t.Fatalf("candidate = %d hops / %d segments, want the join's 5/2",
			c.Hops, len(c.Path.InfoFields))
	}
	if !c.Fresh.Equal(down.Timestamp()) {
		t.Errorf("candidate freshness = %v, want the staler down piece's %v",
			c.Fresh, down.Timestamp())
	}
	if !c.Stale {
		t.Errorf("candidate over an hour-old piece reads fresh, want stale past %v", StaleAfter)
	}
	if c.Entries != 5 {
		t.Errorf("candidate entries = %d, want the pair's 5", c.Entries)
	}
	// The traversed stretch alone: both of the middle entry's interface IDs
	// present, the zero interfaces of the segment ends absent, the dropped
	// core-ward stretch of the up segment contributing nothing (there is
	// none here — the meeting is the core — so the down core's egress
	// beside the up's own).
	want := []segment.LinkID{
		{IA: iaCore, IfID: 11},
		{IA: iaMid, IfID: 12},
		{IA: iaMid, IfID: 13},
		{IA: iaLeaf, IfID: 14},
		{IA: iaCore, IfID: 21},
		{IA: iaDest, IfID: 22},
	}
	if !slices.Equal(c.Links, want) {
		t.Errorf("candidate links = %v, want %v", c.Links, want)
	}
}

// TestEnumerateTruncatedFacts checks truncation against the facts: entries
// above the meeting on the up side and beyond it on the down side cross
// nothing the candidate travels, the meeting's core-ward interfaces no
// packet, and Fresh still reads the staler piece.
func TestEnumerateTruncatedFacts(t *testing.T) {
	up := signedLine(t, time.Now(),
		linkHop{ia: iaCore, eg: 11},
		linkHop{ia: iaMid, in: 12, eg: 13},
		linkHop{ia: iaLeaf, in: 14},
	)
	stale := time.Now().Add(-time.Hour)
	down := signedLine(t, stale,
		linkHop{ia: iaCore, eg: 21},
		linkHop{ia: iaMid, in: 22, eg: 23},
		linkHop{ia: iaDest, in: 24},
	)
	db := &fakePathDB{}
	if _, err := db.Insert(context.Background(), &pathdb.Segment{
		Type: pathdb.SegmentTypeUp,
		PCB:  up,
	}); err != nil {
		t.Fatal(err)
	}
	p := &PathProvider{
		IA: iaLeaf,
		DB: db,
		Lookup: func(context.Context, addr.IA) []*pathdb.Segment {
			return []*pathdb.Segment{{Type: pathdb.SegmentTypeDown, PCB: down}}
		},
	}

	candidates, err := p.Enumerate(context.Background(), iaDest)
	if err != nil {
		t.Fatal(err)
	}
	if len(candidates) != 1 {
		t.Fatalf("candidates = %d, want the single join at the middle", len(candidates))
	}
	c := candidates[0]
	if c.Hops != 4 {
		t.Fatalf("candidate = %d hops, want the truncated join's 4", c.Hops)
	}
	// The core's entries — the up's origin above the meeting, the down's
	// origin beyond it — cross nothing the candidate travels; the meeting
	// contributes its entry on each side, both interface IDs of each.
	want := []segment.LinkID{
		{IA: iaMid, IfID: 12},
		{IA: iaMid, IfID: 13},
		{IA: iaLeaf, IfID: 14},
		{IA: iaMid, IfID: 22},
		{IA: iaMid, IfID: 23},
		{IA: iaDest, IfID: 24},
	}
	if !slices.Equal(c.Links, want) {
		t.Errorf("candidate links = %v, want %v", c.Links, want)
	}
	// The pairs its packets cross, in travel order, leave out the meeting's
	// core-ward interface on each side.
	crossed := []segment.LinkID{
		{IA: iaLeaf, IfID: 14},
		{IA: iaMid, IfID: 13},
		{IA: iaMid, IfID: 23},
		{IA: iaDest, IfID: 24},
	}
	if !slices.Equal(c.Crossed, crossed) {
		t.Errorf("candidate crossed pairs = %v, want %v", c.Crossed, crossed)
	}
	if !c.Fresh.Equal(down.Timestamp()) {
		t.Errorf("candidate freshness = %v, want the staler down piece's %v",
			c.Fresh, down.Timestamp())
	}
}

// TestEnumerateCoverage checks the containing branch beside the joins: a
// destination both serve yields one candidate per containing up segment,
// the pair meeting at the destination composing nothing beside it.
func TestEnumerateCoverage(t *testing.T) {
	up := linePCB(t, time.Now(), iaCore, iaMid, iaLeaf)
	down := linePCB(t, time.Now(), iaCore, iaMid)
	db := &fakePathDB{}
	if _, err := db.Insert(context.Background(), &pathdb.Segment{
		Type: pathdb.SegmentTypeUp,
		PCB:  up,
	}); err != nil {
		t.Fatal(err)
	}
	p := &PathProvider{
		IA: iaLeaf,
		DB: db,
		Lookup: func(context.Context, addr.IA) []*pathdb.Segment {
			return []*pathdb.Segment{{Type: pathdb.SegmentTypeDown, PCB: down}}
		},
	}

	// The containing up segment's truncated reversal: the join at the
	// middle would travel the same two hops, the down part idle.
	candidates, err := p.Enumerate(context.Background(), iaMid)
	if err != nil {
		t.Fatal(err)
	}
	if len(candidates) != 1 {
		t.Fatalf("candidates = %d, want the containing reversal alone", len(candidates))
	}
	c := candidates[0]
	if c.Entries != len(up.Entries) || c.Path.InfoFields[0].ConsDir {
		t.Errorf("candidate = %d entries (consDir %v), want the up segment's reversal",
			c.Entries, c.Path.InfoFields[0].ConsDir)
	}
	checkHops(t, c.Path, up.Entries[2], up.Entries[1])
}

// TestEnumerateIdlePartsComposeNothing checks the meetings that leave a part
// no travel against a store of many originations per route: from the middle
// of a line, down segments through the node enumerate one candidate apiece
// whatever its up segments number, and from below the middle, up segments
// through the destination one candidate apiece whatever the destination's
// down segments number — never a candidate per pair.
func TestEnumerateIdlePartsComposeNothing(t *testing.T) {
	const originations = 7
	now := time.Now()
	segments := func(typ pathdb.SegmentType, n int, ias ...addr.IA) []*pathdb.Segment {
		segs := make([]*pathdb.Segment, n)
		for i := range segs {
			segs[i] = &pathdb.Segment{
				Type: typ,
				PCB:  linePCB(t, now.Add(-time.Duration(i)*time.Minute), ias...),
			}
		}
		return segs
	}
	for _, tc := range []struct {
		name     string
		local    addr.IA
		dst      addr.IA
		ups      []*pathdb.Segment
		downs    []*pathdb.Segment
		want     int
		reversed bool
	}{{
		// The middle's up segments end at it, the destination's down
		// segments cross it: each down segment's tail, once.
		name:  "meeting at the local node",
		local: iaMid,
		dst:   iaDest,
		ups:   segments(pathdb.SegmentTypeUp, originations, iaCore, iaMid),
		downs: segments(pathdb.SegmentTypeDown, originations-2, iaCore, iaMid, iaDest),
		want:  originations - 2,
	}, {
		// The leaf's up segments cross the middle, the middle's down
		// segments end at it: each up segment's reversal, once.
		name:     "meeting at the destination",
		local:    iaLeaf,
		dst:      iaMid,
		ups:      segments(pathdb.SegmentTypeUp, originations, iaCore, iaMid, iaLeaf),
		downs:    segments(pathdb.SegmentTypeDown, originations-2, iaCore, iaMid),
		want:     originations,
		reversed: true,
	}} {
		t.Run(tc.name, func(t *testing.T) {
			p := &PathProvider{
				IA: tc.local,
				DB: &fakePathDB{segs: tc.ups},
				Lookup: func(context.Context, addr.IA) []*pathdb.Segment {
					return tc.downs
				},
			}
			candidates, err := p.Enumerate(context.Background(), tc.dst)
			if err != nil {
				t.Fatal(err)
			}
			if len(candidates) != tc.want {
				t.Fatalf("candidates = %d, want %d: one per segment of the travelling part",
					len(candidates), tc.want)
			}
			for i, c := range candidates {
				if c.Hops != 2 || c.Path.InfoFields[0].ConsDir == tc.reversed {
					t.Errorf("candidate %d = %d hops (consDir %v), want the truncated 2 "+
						"in the travelling part's direction", i, c.Hops, c.Path.InfoFields[0].ConsDir)
				}
			}
		})
	}
}

// TestEnumerateLastResortAndBounds checks a signaled interface and the
// enumeration's bounds: a signaled interface on the traversed stretch yields
// a suspect candidate — the last resort — never a filtered one; the local
// ISD-AS errors, and an unreachable destination enumerates empty.
func TestEnumerateLastResortAndBounds(t *testing.T) {
	up := linePCB(t, time.Now(), iaCore, iaMid, iaLeaf)
	down := linePCB(t, time.Now(), iaCore, iaDest)
	db := &fakePathDB{}
	if _, err := db.Insert(context.Background(), &pathdb.Segment{
		Type: pathdb.SegmentTypeUp,
		PCB:  up,
	}); err != nil {
		t.Fatal(err)
	}
	p := &PathProvider{
		IA:            iaLeaf,
		DB:            db,
		InterfaceDown: new(bus.Topic[bus.InterfaceDownState]),
		Lookup: func(context.Context, addr.IA) []*pathdb.Segment {
			return []*pathdb.Segment{{Type: pathdb.SegmentTypeDown, PCB: down}}
		},
	}
	signal(p.InterfaceDown, iaMid, testIfID)
	candidates, err := p.Enumerate(context.Background(), iaDest)
	if err != nil {
		t.Fatal(err)
	}
	if len(candidates) != 1 || candidates[0].Health != HealthSuspect {
		t.Fatalf("candidates past the signal = %d (suspect %v), want one suspect",
			len(candidates), len(candidates) == 1 && candidates[0].Health == HealthSuspect)
	}

	if _, err := p.Enumerate(context.Background(), iaLeaf); err == nil {
		t.Error("enumerating to the local ISD-AS succeeded, want error")
	}
	empty := &PathProvider{
		IA:     iaLeaf,
		DB:     &fakePathDB{},
		Lookup: func(context.Context, addr.IA) []*pathdb.Segment { return nil },
	}
	candidates, err = empty.Enumerate(context.Background(), iaDest)
	if err != nil || len(candidates) != 0 {
		t.Errorf("enumerating an unreachable destination = %d, %v, want empty", len(candidates), err)
	}
}

// TestEnumerateDeclaredLatency checks the one-way sum: the traversed
// inter-AS edges' declarations added, an up part's edges priced from the
// upstream entries' declarations — a per-hop-field reading keys the wrong
// entry's map there — both ends of an edge declaring resolving to the
// higher, and one undeclared edge making the fact absent.
func TestEnumerateDeclaredLatency(t *testing.T) {
	up := signedLine(t, time.Now(),
		linkHop{ia: iaCore, eg: 11, latency: 5 * time.Millisecond},
		linkHop{ia: iaMid, in: 12, eg: 13, latency: 7 * time.Millisecond},
		linkHop{ia: iaLeaf, in: 14},
	)
	down := signedLine(t, time.Now(),
		linkHop{ia: iaCore, eg: 21, latency: 11 * time.Millisecond},
		linkHop{ia: iaDest, in: 22},
	)
	db := &fakePathDB{}
	if _, err := db.Insert(context.Background(), &pathdb.Segment{
		Type: pathdb.SegmentTypeUp,
		PCB:  up,
	}); err != nil {
		t.Fatal(err)
	}
	p := &PathProvider{
		IA: iaLeaf,
		DB: db,
		Lookup: func(context.Context, addr.IA) []*pathdb.Segment {
			return []*pathdb.Segment{{Type: pathdb.SegmentTypeDown, PCB: down}}
		},
	}

	candidates, err := p.Enumerate(context.Background(), iaDest)
	if err != nil {
		t.Fatal(err)
	}
	if len(candidates) != 1 || candidates[0].Latency == nil {
		t.Fatalf("candidates = %d, want one with a declared sum", len(candidates))
	}
	// The up part's core-to-middle edge is declared on the core entry's
	// egress — the adjacent upstream entry — which a reading keyed on the
	// hop field at hand would miss.
	if got := *candidates[0].Latency; got != 23*time.Millisecond {
		t.Errorf("declared sum = %v, want the traversed edges' 23ms", got)
	}

	// The destination declaring its ingress end of the same edge — the
	// richer instance another implementation speaks — loses to the core's
	// higher declaration and displaces a lower one.
	down.Entries[1].Latency = map[segment.LinkID]time.Duration{
		{IA: iaDest, IfID: 22}: 4 * time.Millisecond,
	}
	candidates, err = p.Enumerate(context.Background(), iaDest)
	if err != nil {
		t.Fatal(err)
	}
	if got := *candidates[0].Latency; got != 23*time.Millisecond {
		t.Errorf("declared sum with the lower conflict = %v, want 23ms", got)
	}
	down.Entries[1].Latency = map[segment.LinkID]time.Duration{
		{IA: iaDest, IfID: 22}: 20 * time.Millisecond,
	}
	candidates, err = p.Enumerate(context.Background(), iaDest)
	if err != nil {
		t.Fatal(err)
	}
	if got := *candidates[0].Latency; got != 32*time.Millisecond {
		t.Errorf("declared sum with the higher conflict = %v, want 32ms", got)
	}

	// One undeclared edge makes the fact absent: unknown, not free.
	undeclared := signedLine(t, time.Now(),
		linkHop{ia: iaCore, eg: 11, latency: 5 * time.Millisecond},
		linkHop{ia: iaMid, in: 12, eg: 13},
		linkHop{ia: iaLeaf, in: 14},
	)
	db = &fakePathDB{}
	if _, err := db.Insert(context.Background(), &pathdb.Segment{
		Type: pathdb.SegmentTypeUp,
		PCB:  undeclared,
	}); err != nil {
		t.Fatal(err)
	}
	p.DB = db
	candidates, err = p.Enumerate(context.Background(), iaDest)
	if err != nil {
		t.Fatal(err)
	}
	if len(candidates) != 1 || candidates[0].Latency != nil {
		t.Errorf("declared sum over an undeclared edge = %v, want absent",
			candidates[0].Latency)
	}
}

// TestEnumerateSkipsRetiredInterfaces checks the live filter: a candidate
// naming one of the node's own interfaces the usable links lack never
// composes — the interface the up part arrives on, or either interface of
// the node's entry on a down segment — while the candidates over live
// interfaces compose as before, and a topic nothing has published on
// filters nothing.
func TestEnumerateSkipsRetiredInterfaces(t *testing.T) {
	up := signedLine(t, time.Now(),
		linkHop{ia: iaCore, eg: 11},
		linkHop{ia: iaLeaf, in: 14},
	)
	down := signedLine(t, time.Now(),
		linkHop{ia: iaCore, eg: 21},
		linkHop{ia: iaDest, in: 22},
	)
	// The node sits mid-segment on a second down segment: its entry names
	// the interface toward the core and the one toward the destination.
	through := signedLine(t, time.Now(),
		linkHop{ia: iaCore, eg: 31},
		linkHop{ia: iaLeaf, in: 32, eg: 33},
		linkHop{ia: iaDest, in: 34},
	)
	db := &fakePathDB{}
	if _, err := db.Insert(context.Background(), &pathdb.Segment{
		Type: pathdb.SegmentTypeUp,
		PCB:  up,
	}); err != nil {
		t.Fatal(err)
	}
	live := tableTopic(nil)
	p := &PathProvider{
		IA: iaLeaf,
		DB: db,
		Lookup: func(context.Context, addr.IA) []*pathdb.Segment {
			return []*pathdb.Segment{
				{Type: pathdb.SegmentTypeDown, PCB: down},
				{Type: pathdb.SegmentTypeDown, PCB: through},
			}
		},
		Links: live,
	}
	naming := func(candidates []Candidate, ifID uint16) int {
		n := 0
		for _, c := range candidates {
			if slices.Contains(c.Links, segment.LinkID{IA: iaLeaf, IfID: ifID}) {
				n++
			}
		}
		return n
	}

	// The join over the up segment leaves through 14; the meeting at the
	// node's entry on the second down segment — the down-only meeting, the
	// up segment's pair there composing nothing beside it — through 33.
	for _, tc := range []struct {
		name          string
		live          map[uint16]addr.IA
		join, meeting int
	}{
		{"every interface live", map[uint16]addr.IA{14: iaCore, 32: iaCore, 33: iaDest}, 1, 1},
		{"the up part's interface retired", map[uint16]addr.IA{32: iaCore, 33: iaDest}, 0, 1},
		{"the entry's core-ward interface retired", map[uint16]addr.IA{14: iaCore, 33: iaDest}, 1, 0},
		{"the entry's onward interface retired", map[uint16]addr.IA{14: iaCore, 32: iaCore}, 1, 0},
		{"nothing published", nil, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			live.Publish(tableState(tc.live))
			candidates, err := p.Enumerate(context.Background(), iaDest)
			if err != nil {
				t.Fatal(err)
			}
			if len(candidates) != tc.join+tc.meeting {
				t.Errorf("candidates = %d, want %d", len(candidates), tc.join+tc.meeting)
			}
			if got := naming(candidates, 14); got != tc.join {
				t.Errorf("candidates leaving through 14 = %d, want %d", got, tc.join)
			}
			if got := naming(candidates, 33); got != tc.meeting {
				t.Errorf("candidates leaving through 33 = %d, want %d", got, tc.meeting)
			}
		})
	}
}

// TestProviderLocalPathSkipsRetiredInterface checks the live filter on the
// local resolution: LocalPath and Path pass over the freshest up segment
// the node terminated on a retired interface for a staler one on a live
// interface, and resolve nothing when every containing segment arrived on
// a retired one.
func TestProviderLocalPathSkipsRetiredInterface(t *testing.T) {
	fresh := signedLine(t, time.Now(),
		linkHop{ia: iaCore, eg: 11},
		linkHop{ia: iaLeaf, in: 14},
	)
	stale := signedLine(t, time.Now().Add(-time.Hour),
		linkHop{ia: iaCore, eg: 21},
		linkHop{ia: iaLeaf, in: 24},
	)
	db := &fakePathDB{}
	for _, pcb := range []*segment.PCB{fresh, stale} {
		if _, err := db.Insert(context.Background(), &pathdb.Segment{
			Type: pathdb.SegmentTypeUp,
			PCB:  pcb,
		}); err != nil {
			t.Fatal(err)
		}
	}
	p := &PathProvider{
		IA:     iaLeaf,
		DB:     db,
		Lookup: func(context.Context, addr.IA) []*pathdb.Segment { return nil },
		Links:  tableTopic(map[uint16]addr.IA{24: iaCore}),
	}

	path, err := p.LocalPath(iaCore)
	if err != nil {
		t.Fatal(err)
	}
	checkHops(t, path, stale.Entries[1], stale.Entries[0])
	path, err = p.Path(context.Background(), iaCore)
	if err != nil {
		t.Fatal(err)
	}
	checkHops(t, path, stale.Entries[1], stale.Entries[0])

	// Without the filter the freshest segment serves, retired or not.
	p.Links = nil
	path, err = p.LocalPath(iaCore)
	if err != nil {
		t.Fatal(err)
	}
	checkHops(t, path, fresh.Entries[1], fresh.Entries[0])

	// Every containing segment arrived on a retired interface: no route.
	p.Links = tableTopic(map[uint16]addr.IA{})
	if _, err := p.LocalPath(iaCore); err == nil {
		t.Error("LocalPath over retired interfaces only succeeded, want no path")
	}
}

// TestProviderBootstrapRouteNeedsItsInterface checks the usable-link filter
// on the bootstrap route: it serves while the interface it leaves through
// is usable, and resolves nothing once the interface is not — a link the
// node retired or can no longer send over.
func TestProviderBootstrapRouteNeedsItsInterface(t *testing.T) {
	beacon := signedLine(t, time.Now(),
		linkHop{ia: iaCore, eg: 11},
		linkHop{ia: iaLeaf, in: 14},
	)
	route := beacon.ReversePath()
	live := tableTopic(map[uint16]addr.IA{14: iaCore})
	p := &PathProvider{
		IA:     iaLeaf,
		DB:     &fakePathDB{},
		Lookup: func(context.Context, addr.IA) []*pathdb.Segment { return nil },
		Bootstrap: func(addr.IA) *spath.Decoded {
			return route
		},
		Links: live,
	}

	if _, err := p.LocalPath(iaCore); err != nil {
		t.Fatalf("LocalPath over the bootstrap route's live interface: %v", err)
	}
	live.Publish(tableState(map[uint16]addr.IA{}))
	if _, err := p.LocalPath(iaCore); err == nil {
		t.Error("LocalPath took the bootstrap route through an interface the usable links lack")
	}
	if _, err := p.Path(context.Background(), iaCore); err == nil {
		t.Error("Path took the bootstrap route through an interface the usable links lack")
	}
}

// TestProviderEntriesTiebreak checks the rank's third tiebreak: two joins
// tied on hops and timestamp resolve to the pair with fewer entries.
func TestProviderEntriesTiebreak(t *testing.T) {
	ts := time.Now()
	upShort := linePCB(t, ts, iaCore, iaLeaf)
	downShort := linePCB(t, ts, iaCore, iaDest)
	upLong := linePCB(t, ts, iaCore2, iaMid, iaLeaf)
	downLong := linePCB(t, ts, iaCore2, iaMid, iaDest)
	db := &fakePathDB{}
	for _, up := range []*segment.PCB{upShort, upLong} {
		if _, err := db.Insert(context.Background(), &pathdb.Segment{
			Type: pathdb.SegmentTypeUp,
			PCB:  up,
		}); err != nil {
			t.Fatal(err)
		}
	}
	p := &PathProvider{
		IA: iaLeaf,
		DB: db,
		Lookup: func(context.Context, addr.IA) []*pathdb.Segment {
			return []*pathdb.Segment{
				{Type: pathdb.SegmentTypeDown, PCB: downShort},
				{Type: pathdb.SegmentTypeDown, PCB: downLong},
			}
		},
	}

	path, err := p.Path(context.Background(), iaDest)
	if err != nil {
		t.Fatal(err)
	}
	// Both joins tie on four hops and one timestamp; the shorter pair's
	// four entries beat the deeper meeting's six.
	if len(path.HopFields) != 4 {
		t.Fatalf("joined path = %d hops, want either tie's 4", len(path.HopFields))
	}
	checkHops(t, path, upShort.Entries[1], upShort.Entries[0],
		downShort.Entries[0], downShort.Entries[1])
}

// TestProviderLastResortRanks checks the last resort: with every candidate
// through a signaled interface, the best-ranked one serves.
func TestProviderLastResortRanks(t *testing.T) {
	up := linePCB(t, time.Now(), iaCore, iaLeaf)
	downLong := linePCB(t, time.Now(), iaCore, iaMid, iaDest)
	downShort := linePCB(t, time.Now(), iaCore, iaDest)
	db := &fakePathDB{}
	if _, err := db.Insert(context.Background(), &pathdb.Segment{
		Type: pathdb.SegmentTypeUp,
		PCB:  up,
	}); err != nil {
		t.Fatal(err)
	}
	p := &PathProvider{
		IA:            iaLeaf,
		DB:            db,
		InterfaceDown: new(bus.Topic[bus.InterfaceDownState]),
		Lookup: func(context.Context, addr.IA) []*pathdb.Segment {
			return []*pathdb.Segment{
				{Type: pathdb.SegmentTypeDown, PCB: downLong},
				{Type: pathdb.SegmentTypeDown, PCB: downShort},
			}
		},
	}
	// Every join leaves through the signaled core interface, so every
	// candidate is suspect, and the shorter join, emitted second, ranks
	// first.
	signal(p.InterfaceDown, iaCore, testIfID)

	path, err := p.Path(context.Background(), iaDest)
	if err != nil {
		t.Fatal(err)
	}
	if len(path.HopFields) != 4 {
		t.Fatalf("last-resort path = %d hops, want the shorter join's 4",
			len(path.HopFields))
	}
	checkHops(t, path, up.Entries[1], up.Entries[0],
		downShort.Entries[0], downShort.Entries[1])
}

// TestProviderChoose checks the choice Path makes as Choose returns it: on
// every branch — the containing up segment, the bootstrap route, a meeting,
// a down-only meeting, and the crossing last resort — Choose's candidate
// carries Path's path and names the segments it joins, the bootstrap route
// none.
func TestProviderChoose(t *testing.T) {
	now := time.Now()
	up := linePCB(t, now, iaCore, iaMid, iaLeaf)
	upShort := linePCB(t, now, iaCore, iaLeaf)
	down := linePCB(t, now, iaCore, iaMid, iaDest)
	downShort := linePCB(t, now, iaCore, iaDest)
	beacon := linePCB(t, now, iaCore, iaLeaf)
	provider := func(local addr.IA, ups []*segment.PCB, downs []*segment.PCB) *PathProvider {
		db := &fakePathDB{}
		for _, pcb := range ups {
			seg := &pathdb.Segment{Type: pathdb.SegmentTypeUp, PCB: pcb}
			if _, err := db.Insert(context.Background(), seg); err != nil {
				t.Fatal(err)
			}
		}
		return &PathProvider{
			IA: local,
			DB: db,
			Lookup: func(context.Context, addr.IA) []*pathdb.Segment {
				var segs []*pathdb.Segment
				for _, pcb := range downs {
					segs = append(segs, &pathdb.Segment{Type: pathdb.SegmentTypeDown, PCB: pcb})
				}
				return segs
			},
		}
	}
	bootstrapped := provider(iaLeaf, nil, nil)
	bootstrapped.Bootstrap = func(core addr.IA) *spath.Decoded {
		if !core.Equal(iaCore) {
			return nil
		}
		return beacon.ReversePath()
	}
	crossing := provider(iaLeaf, []*segment.PCB{upShort}, []*segment.PCB{down, downShort})
	crossing.InterfaceDown = new(bus.Topic[bus.InterfaceDownState])
	signal(crossing.InterfaceDown, iaCore, testIfID)

	for _, tc := range []struct {
		name string
		p    *PathProvider
		dst  addr.IA
		want []*segment.PCB
	}{
		{"containing branch", provider(iaLeaf, []*segment.PCB{up}, nil), iaMid, []*segment.PCB{up}},
		{"bootstrap route", bootstrapped, iaCore, nil},
		{"meeting", provider(iaLeaf, []*segment.PCB{up}, []*segment.PCB{down}), iaDest, []*segment.PCB{up, down}},
		{"down-only meeting", provider(iaMid, nil, []*segment.PCB{down}), iaDest, []*segment.PCB{down}},
		{"crossing last resort", crossing, iaDest, []*segment.PCB{upShort, downShort}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := tc.p.Choose(context.Background(), tc.dst)
			if err != nil {
				t.Fatal(err)
			}
			path, err := tc.p.Path(context.Background(), tc.dst)
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(path, c.Path); diff != "" {
				t.Errorf("Choose's path differs from Path's (-Path +Choose):\n%s", diff)
			}
			var got []*segment.PCB
			for _, seg := range c.Segments {
				got = append(got, seg.PCB)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("Choose joins %d segments %v, want %d %v", len(got), got, len(tc.want), tc.want)
			}
		})
	}
}

// rankFixture holds three up segments from the leaf to the core — direct at
// 40ms, through the middle at 5ms a link, and direct declaring nothing — and
// a down segment from the core to the destination at 5ms.
type rankFixture struct {
	upDirect, upMid, upUndeclared, down *segment.PCB
}

func newRankFixture(t *testing.T, midAge time.Duration) rankFixture {
	t.Helper()
	now := time.Now()
	ms := time.Millisecond
	return rankFixture{
		upDirect: signedLine(t, now,
			linkHop{ia: iaCore, eg: 11, latency: 40 * ms},
			linkHop{ia: iaLeaf, in: 12}),
		upMid: signedLine(t, now.Add(-midAge),
			linkHop{ia: iaCore, eg: 21, latency: 5 * ms},
			linkHop{ia: iaMid, in: 22, eg: 23, latency: 5 * ms},
			linkHop{ia: iaLeaf, in: 24}),
		upUndeclared: signedLine(t, now,
			linkHop{ia: iaCore, eg: 41},
			linkHop{ia: iaLeaf, in: 42}),
		down: signedLine(t, now,
			linkHop{ia: iaCore, eg: 31, latency: 5 * ms},
			linkHop{ia: iaDest, in: 32}),
	}
}

// provider returns the leaf's provider over the given up segments, the down
// segment answering the destination's lookups.
func (f rankFixture) provider(t *testing.T, ups ...*segment.PCB) *PathProvider {
	t.Helper()
	db := &fakePathDB{}
	for _, up := range ups {
		if _, err := db.Insert(context.Background(), &pathdb.Segment{
			Type: pathdb.SegmentTypeUp,
			PCB:  up,
		}); err != nil {
			t.Fatal(err)
		}
	}
	return &PathProvider{
		IA: iaLeaf,
		DB: db,
		Lookup: func(_ context.Context, dst addr.IA) []*pathdb.Segment {
			if !dst.Equal(iaDest) {
				return nil
			}
			return []*pathdb.Segment{{Type: pathdb.SegmentTypeDown, PCB: f.down}}
		},
	}
}

// TestProviderRanksFreshThenFast checks the rank Choose picks with: of fresh
// candidates, the lowest declared sum wins over fewer hops, and an undeclared
// sum ranks after every declared one; a candidate whose staler piece is
// older than StaleAfter ranks after every fresh one whatever its sum, and
// serves when nothing fresh composes.
func TestProviderRanksFreshThenFast(t *testing.T) {
	for _, tc := range []struct {
		name   string
		midAge time.Duration
		ups    func(f rankFixture) []*segment.PCB
		want   func(f rankFixture) *segment.PCB
	}{{
		name:   "the lowest declared sum over fewer hops",
		midAge: time.Minute,
		ups:    func(f rankFixture) []*segment.PCB { return []*segment.PCB{f.upDirect, f.upMid} },
		want:   func(f rankFixture) *segment.PCB { return f.upMid },
	}, {
		name:   "a declared sum over an undeclared one",
		midAge: time.Minute,
		ups:    func(f rankFixture) []*segment.PCB { return []*segment.PCB{f.upUndeclared, f.upDirect} },
		want:   func(f rankFixture) *segment.PCB { return f.upDirect },
	}, {
		name:   "a fresh candidate over a stale one",
		midAge: StaleAfter + time.Minute,
		ups:    func(f rankFixture) []*segment.PCB { return []*segment.PCB{f.upDirect, f.upMid} },
		want:   func(f rankFixture) *segment.PCB { return f.upDirect },
	}, {
		name:   "a stale candidate when nothing fresh composes",
		midAge: StaleAfter + time.Minute,
		ups:    func(f rankFixture) []*segment.PCB { return []*segment.PCB{f.upMid} },
		want:   func(f rankFixture) *segment.PCB { return f.upMid },
	}} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRankFixture(t, tc.midAge)
			c, err := f.provider(t, tc.ups(f)...).Choose(context.Background(), iaDest)
			if err != nil {
				t.Fatal(err)
			}
			if len(c.Segments) != 2 || c.Segments[0].PCB != tc.want(f) || c.Segments[1].PCB != f.down {
				t.Errorf("Choose joins %v, want the up segment %v with the down segment",
					c.Segments, tc.want(f))
			}
		})
	}
}

// TestProviderContainingBranchRanks checks the containing branch by the same
// rank: of the up segments containing the core, the route LocalPath
// resolves is the one declaring the lower sum while both are fresh, and the
// fresh one once the faster has gone stale.
func TestProviderContainingBranchRanks(t *testing.T) {
	for _, tc := range []struct {
		name   string
		midAge time.Duration
		want   func(f rankFixture) *segment.PCB
	}{
		{"the lower declared sum", time.Minute, func(f rankFixture) *segment.PCB { return f.upMid }},
		{"the fresh segment", StaleAfter + time.Minute, func(f rankFixture) *segment.PCB { return f.upDirect }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRankFixture(t, tc.midAge)
			p := f.provider(t, f.upDirect, f.upMid)
			c, err := p.Choose(context.Background(), iaCore)
			if err != nil {
				t.Fatal(err)
			}
			if len(c.Segments) != 1 || c.Segments[0].PCB != tc.want(f) {
				t.Fatalf("containing branch joins %v, want the up segment %v", c.Segments, tc.want(f))
			}
			path, err := p.LocalPath(iaCore)
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(c.Path, path); diff != "" {
				t.Errorf("LocalPath differs from Choose's containing branch (-Choose +LocalPath):\n%s", diff)
			}
		})
	}
}

// TestProviderChooseRanksContainingBranchesWithTheRest checks that a
// containing branch competes with every other candidate: a destination only a
// stale up segment contains takes the fresh meeting that serves it, while
// LocalPath, which composes from local state alone, still resolves the
// containing branch.
func TestProviderChooseRanksContainingBranchesWithTheRest(t *testing.T) {
	now := time.Now()
	ms := time.Millisecond
	// The stale up segment crosses the destination on its way to the leaf.
	staleUp := signedLine(t, now.Add(-StaleAfter-time.Minute),
		linkHop{ia: iaCore, eg: 11, latency: ms},
		linkHop{ia: iaDest, in: 12, eg: 13, latency: ms},
		linkHop{ia: iaLeaf, in: 14})
	freshUp := signedLine(t, now,
		linkHop{ia: iaCore, eg: 21, latency: 20 * ms},
		linkHop{ia: iaLeaf, in: 22})
	down := signedLine(t, now,
		linkHop{ia: iaCore, eg: 31, latency: 20 * ms},
		linkHop{ia: iaDest, in: 32})
	db := &fakePathDB{}
	for _, up := range []*segment.PCB{staleUp, freshUp} {
		if _, err := db.Insert(context.Background(), &pathdb.Segment{
			Type: pathdb.SegmentTypeUp,
			PCB:  up,
		}); err != nil {
			t.Fatal(err)
		}
	}
	p := &PathProvider{
		IA: iaLeaf,
		DB: db,
		Lookup: func(_ context.Context, dst addr.IA) []*pathdb.Segment {
			if !dst.Equal(iaDest) {
				return nil
			}
			return []*pathdb.Segment{{Type: pathdb.SegmentTypeDown, PCB: down}}
		},
	}

	c, err := p.Choose(context.Background(), iaDest)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Segments) != 2 || c.Segments[0].PCB != freshUp || c.Segments[1].PCB != down {
		t.Errorf("Choose joins %v, want the fresh meeting over the stale containing branch", c.Segments)
	}
	local, err := p.local(iaDest)
	if err != nil {
		t.Fatal(err)
	}
	if len(local.Segments) != 1 || local.Segments[0].PCB != staleUp {
		t.Errorf("LocalPath resolves %v, want the containing branch", local.Segments)
	}
}

// tableState returns the link state of an up link to each of the table's
// neighbors, by interface ID; a nil table returns the state of a topic
// nothing has published on, which filters nothing.
func tableState(table map[uint16]addr.IA) bus.LinkState {
	if table == nil {
		return bus.LinkState{}
	}
	ls := make([]bus.Link, 0, len(table))
	for ifID, ia := range table {
		ls = append(ls, bus.Link{Entry: links.Link{IfID: ifID, NeighborIA: ia}})
	}
	return bus.NewLinkState(ls...)
}

// tableTopic returns a link state topic holding tableState(table).
func tableTopic(table map[uint16]addr.IA) *bus.Topic[bus.LinkState] {
	t := new(bus.Topic[bus.LinkState])
	t.Publish(tableState(table))
	return t
}

// heardAt returns samples answered at now, one per round trip, in order.
func heardAt(now time.Time, rtts []time.Duration) []bus.PathSample {
	samples := make([]bus.PathSample, len(rtts))
	for i, rtt := range rtts {
		samples[i] = bus.PathSample{At: now, RTT: rtt}
	}
	return samples
}

// TestReadingEstimate checks the reading of round trips: their 80th
// percentile by nearest rank — the highest of up to four, then one a fifth
// of the others may exceed — none for no round trip, and the samples left
// in their order.
func TestReadingEstimate(t *testing.T) {
	ms := time.Millisecond
	now := time.Now()
	of := func(low, high int) []time.Duration {
		return append(slices.Repeat([]time.Duration{30 * ms}, high), slices.Repeat([]time.Duration{10 * ms}, low)...)
	}
	for _, tc := range []struct {
		name string
		rtts []time.Duration
		want time.Duration
	}{
		{"none", nil, 0},
		{"one", of(1, 0), 10 * ms},
		{"the highest of two", of(1, 1), 30 * ms},
		{"the highest of four", of(3, 1), 30 * ms},
		{"one high in five", of(4, 1), 10 * ms},
		{"one low in five", of(1, 4), 30 * ms},
		{"two high in five", of(3, 2), 30 * ms},
		{"two high in ten", of(8, 2), 10 * ms},
		{"three high in ten", of(7, 3), 30 * ms},
		{"six high in thirty", of(24, 6), 10 * ms},
		{"seven high in thirty", of(23, 7), 30 * ms},
	} {
		samples := heardAt(now, tc.rtts)
		in := slices.Clone(samples)
		if got := ReadingEstimate(samples, now); got.Value != tc.want || got.Answered != len(tc.rtts) {
			t.Errorf("%s: reading %v over %d, want %v over %d", tc.name, got.Value, got.Answered, tc.want, len(tc.rtts))
		}
		if !slices.Equal(samples, in) {
			t.Errorf("%s: the reading reordered the samples", tc.name)
		}
	}
}

// TestBoundsEstimate checks the bounds of the 80th percentile the round
// trips sample: the order statistics the binomial count reaches with
// BoundConfidence, the lower from two round trips and the upper from
// fourteen, a few ranks either side of the reading, in whatever order the
// round trips come; none for too few; and over the last BoundSamples alone.
func TestBoundsEstimate(t *testing.T) {
	ms := time.Millisecond
	now := time.Now()
	// ranks returns 1ms, 2ms, ... up to n, shuffled, so each bound names
	// its rank.
	ranks := func(n int) []time.Duration {
		rtts := make([]time.Duration, n)
		for i := range rtts {
			rtts[i] = time.Duration((i*11)%n+1) * ms
		}
		return rtts
	}
	for _, tc := range []struct {
		n      int
		lo, hi time.Duration
	}{
		{0, 0, 0},
		{1, 0, 0},
		{2, ms, 0},
		{13, 8 * ms, 0},
		{14, 9 * ms, 14 * ms},
		{30, 20 * ms, 28 * ms},
	} {
		samples := heardAt(now, ranks(tc.n))
		in := slices.Clone(samples)
		e := BoundsEstimate(samples, now)
		if e.HasLo != (tc.lo > 0) || e.Lo != tc.lo || e.HasHi != (tc.hi > 0) || e.Hi != tc.hi {
			t.Errorf("%d round trips: bounds %v (%v), %v (%v), want %v, %v", tc.n, e.Lo, e.HasLo, e.Hi, e.HasHi,
				tc.lo, tc.hi)
		}
		if !slices.Equal(samples, in) {
			t.Errorf("%d round trips: the bounds reordered the samples", tc.n)
		}
	}
	// Sixty slow round trips before the thirty: the bounds read the thirty.
	samples := append(heardAt(now, slices.Repeat([]time.Duration{time.Second}, 60)), heardAt(now, ranks(30))...)
	if e := BoundsEstimate(samples, now); e.Lo != 20*ms || e.Hi != 28*ms || e.Answered != BoundSamples {
		t.Errorf("ninety round trips: bounds %v, %v over %d, want 20ms, 28ms over the last %d",
			e.Lo, e.Hi, e.Answered, BoundSamples)
	}
}

// TestTroughEstimate checks the trough round trip: the 20th percentile by
// nearest rank of the last TroughSamples answered, divided by their
// delivery, its bounds at its value; none for no answered sample. Two round
// trips through a drained queue among lifted ones set it, and one does not.
func TestTroughEstimate(t *testing.T) {
	ms := time.Millisecond
	now := time.Now()
	if e := TroughEstimate(nil, now); e.Answered != 0 || e.HasLo || e.HasHi {
		t.Errorf("no samples: %+v, want none", e)
	}
	// A queue that drains as it fills: all but two round trips lifted.
	twice := append(slices.Repeat([]time.Duration{60 * ms}, TroughSamples-2), 20*ms, 20*ms)
	e := TroughEstimate(heardAt(now, twice), now)
	if e.Value != 20*ms || e.Lo != 20*ms || e.Hi != 20*ms || !e.HasLo || !e.HasHi || e.Answered != TroughSamples {
		t.Errorf("two drained in %d: %+v, want 20ms at both bounds over %d", TroughSamples, e, TroughSamples)
	}
	// All but one lifted: the one drained round trip lies below the
	// percentile's rank.
	once := append(slices.Repeat([]time.Duration{60 * ms}, TroughSamples-1), 20*ms)
	if e := TroughEstimate(heardAt(now, once), now); e.Value != 60*ms {
		t.Errorf("one drained in %d: %v, want 60ms", TroughSamples, e.Value)
	}
	// Older, shorter round trips before the last TroughSamples: the trough
	// reads the last.
	samples := append(heardAt(now, []time.Duration{5 * ms, 5 * ms}), heardAt(now, once)...)
	if e := TroughEstimate(samples, now); e.Value != 60*ms || e.Answered != TroughSamples {
		t.Errorf("two older 5ms before the last %d: %v over %d, want 60ms over %d", TroughSamples, e.Value,
			e.Answered, TroughSamples)
	}
	// Half the last TroughSamples lost: the trough read over its delivery.
	halved := heardAt(now, slices.Repeat([]time.Duration{20 * ms}, TroughSamples))
	for i := range TroughSamples / 2 {
		halved[i] = bus.PathSample{At: now, Lost: true}
	}
	if e := TroughEstimate(halved, now); e.Value != 40*ms {
		t.Errorf("half lost: %v, want 40ms", e.Value)
	}
}

// TestPublishedEstimate checks the estimate a published round trip states:
// the values published, of the bounds' own kind, so that it weighs against
// a bounds estimate read from samples.
func TestPublishedEstimate(t *testing.T) {
	ms := time.Millisecond
	now := time.Now()
	got := PublishedEstimate(20*ms, 18*ms, 25*ms)
	want := evidence.Published(BoundsEstimate(nil, now).Kind, 20*ms, 18*ms, 25*ms)
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("PublishedEstimate (-want +got):\n%s", diff)
	}
	measured := BoundsEstimate(heardAt(now, slices.Repeat([]time.Duration{10 * ms}, 30)), now)
	if v := evidence.Beats(measured, got, 0); v != evidence.Better {
		t.Errorf("a measured 10ms against a published 20ms: %v, want better", v)
	}
}
