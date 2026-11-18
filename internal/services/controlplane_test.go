package services

import (
	"context"
	"errors"
	"hash"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/scrypto"
	spath "github.com/scionproto/scion/pkg/slayers/path/scion"
	"go.etcd.io/bbolt"

	"github.com/fancl20/cion/internal/supervise"
	"github.com/fancl20/cion/pkg/libs/scion"
	"github.com/fancl20/cion/pkg/libs/segment"
	"github.com/fancl20/cion/pkg/modules/pathdb"
)

// TestOpenStateRefusesHeldDatabase checks a database another process holds
// fails the boot at the lock's bound, the state directory named in use,
// rather than waiting on the lock — for each of the node's databases, the
// first to open and the ones after it.
func TestOpenStateRefusesHeldDatabase(t *testing.T) {
	for _, name := range []string{"trust.db", "path.db", "links.db"} {
		t.Run(name, func(t *testing.T) {
			state := t.TempDir()
			held, err := bbolt.Open(filepath.Join(state, name), 0o600, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = held.Close() }()
			synctest.Test(t, func(t *testing.T) {
				group, _ := supervise.New(t.Context())
				defer func() { _ = group.Stop() }()
				n := &node{cfg: resolvedConfig{NodeConfig: NodeConfig{State: state}}, group: group}
				err := n.openState(t.Context())
				if err == nil {
					t.Fatal("the held state directory opened")
				}
				want := "the state directory " + state + " is in use: another process holds " + name
				if !strings.Contains(err.Error(), want) {
					t.Errorf("the refusal = %q, want it to carry %q", err, want)
				}
			})
		})
	}
}

// TestOrderIssuerRoutes checks the order a renewal asks the issuers in: the
// issuers a usable link reaches first, by ISD-AS, over the link — a
// neighbor that issues nothing passed over — then the others by the
// freshness of their up segments over the composed path, an issuer no path
// reaches left out.
func TestOrderIssuerRoutes(t *testing.T) {
	ia := func(as addr.AS) addr.IA { return addr.MustIAFrom(20, as) }
	issuers := map[addr.IA]bool{ia(1): true, ia(2): true, ia(3): true, ia(4): true, ia(5): true}
	usable := map[uint16]addr.IA{7: ia(3), 8: ia(9), 9: ia(1)}
	composed := &spath.Decoded{}
	localPath := func(dst addr.IA) (*spath.Decoded, error) {
		if dst == ia(5) {
			return nil, errors.New("no path")
		}
		return composed, nil
	}

	got := orderIssuerRoutes(issuers, usable, []addr.IA{ia(4), ia(3), ia(5), ia(2)}, localPath)
	want := []*scion.Addr{
		{IA: ia(1), Service: addr.SvcCS, IfID: 9},
		{IA: ia(3), Service: addr.SvcCS, IfID: 7},
		{IA: ia(4), Service: addr.SvcCS, Path: composed},
		{IA: ia(2), Service: addr.SvcCS, Path: composed},
	}
	if diff := cmp.Diff(want, got, cmpopts.EquateComparable(netip.AddrPort{})); diff != "" {
		t.Errorf("the issuer routes (-want +got):\n%s", diff)
	}
}

// segmentsDB is an in-memory path database.
type segmentsDB struct{ segs []*pathdb.Segment }

func (d *segmentsDB) Insert(_ context.Context, seg *pathdb.Segment) (bool, error) {
	d.segs = append(d.segs, seg)
	return true, nil
}

func (d *segmentsDB) Get(_ context.Context, q pathdb.Query) ([]*pathdb.Segment, error) {
	var out []*pathdb.Segment
	for _, s := range d.segs {
		if (q.Type == pathdb.SegmentTypeUnspecified || q.Type == s.Type) &&
			(q.SrcIA.IsZero() || q.SrcIA.Equal(s.FirstIA())) && (q.DstIA.IsZero() || q.DstIA.Equal(s.LastIA())) {
			out = append(out, s)
		}
	}
	return out, nil
}

func (d *segmentsDB) DeleteExpired(context.Context, time.Time) (int, error) { return 0, nil }
func (d *segmentsDB) Close() error                                          { return nil }

// TestFreshestUpCoresReadsTheSegmentsEndingAtTheNode checks the cores a
// renewal's issuer order stands behind: the origins of the segments that end
// at the node, the freshest first — a core's core segments as a non-core's
// up segments — and not the origin of a down segment registered with the
// node, which ends below it.
func TestFreshestUpCoresReadsTheSegmentsEndingAtTheNode(t *testing.T) {
	ia := func(as addr.AS) addr.IA { return addr.MustIAFrom(20, as) }
	local, older, newer, below := ia(1), ia(2), ia(3), ia(4)
	mac := func() hash.Hash {
		h, err := scrypto.InitMac(make([]byte, 16))
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	route := func(ts time.Time, ias ...addr.IA) *segment.PCB {
		pcb, err := segment.PCBWithID(ts, 0x111)
		if err != nil {
			t.Fatal(err)
		}
		for i, ia := range ias {
			var opts segment.EntryOptions
			if i > 0 {
				opts.IngressIfID = 1
			}
			if i < len(ias)-1 {
				opts.EgressIfID = 2
			}
			if _, err := pcb.AppendRouteHop(ia, opts, mac); err != nil {
				t.Fatal(err)
			}
		}
		return pcb
	}
	now := time.Now()
	db := &segmentsDB{segs: []*pathdb.Segment{
		{Type: pathdb.SegmentTypeCore, PCB: route(now.Add(-time.Minute), older, newer, local)},
		{Type: pathdb.SegmentTypeCore, PCB: route(now, newer, local)},
		{Type: pathdb.SegmentTypeDown, PCB: route(now.Add(time.Minute), local, below)},
	}}
	n := &node{pathDB: db, ident: identity{ia: local}}
	got := n.freshestUpCores(map[addr.IA]bool{local: true, older: true, newer: true})
	if diff := cmp.Diff([]addr.IA{newer, older}, got); diff != "" {
		t.Errorf("the cores behind the node's segments (-want +got):\n%s", diff)
	}
}
