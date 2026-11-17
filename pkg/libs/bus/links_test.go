package bus

import (
	"net/netip"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/scionproto/scion/pkg/addr"

	"github.com/fancl20/cion/pkg/modules/links"
)

// TestLinkState asserts the derivations: the table names every live entry's
// neighbor, the usable links leave the down ones out, an interface no entry
// holds is up, observed nowhere, not established, and dormant; each entry
// reports its mode, and only an active one reads active.
func TestLinkState(t *testing.T) {
	a, b := addr.MustIAFrom(1, 0xff0000000001), addr.MustIAFrom(1, 0xff0000000002)
	c, d := addr.MustIAFrom(1, 0xff0000000003), addr.MustIAFrom(1, 0xff0000000004)
	seen := netip.MustParseAddrPort("192.0.2.1:30000")
	s := NewLinkState(
		Link{Entry: links.Link{IfID: 1, NeighborIA: a, State: links.StateEstablished}, Observed: seen},
		Link{Entry: links.Link{IfID: 2, NeighborIA: b, State: links.StateCandidate}, Down: true},
		Link{Entry: links.Link{IfID: 3, NeighborIA: c, State: links.StateEstablished,
			Mode: links.ModeProposed}},
		Link{Entry: links.Link{IfID: 4, NeighborIA: d, State: links.StateEstablished,
			Mode: links.ModeActive}},
	)
	if diff := cmp.Diff(map[uint16]addr.IA{1: a, 2: b, 3: c, 4: d}, s.Table()); diff != "" {
		t.Errorf("Table() mismatch (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff(map[uint16]addr.IA{1: a, 3: c, 4: d}, s.Usable()); diff != "" {
		t.Errorf("Usable() mismatch (-want +got):\n%s", diff)
	}
	for _, tc := range []struct {
		ifID        uint16
		up          bool
		observed    netip.AddrPort
		established bool
		mode        links.Mode
	}{
		{ifID: 1, up: true, observed: seen, established: true},
		{ifID: 2, up: false},
		{ifID: 3, up: true, established: true, mode: links.ModeProposed},
		{ifID: 4, up: true, established: true, mode: links.ModeActive},
		{ifID: 5, up: true},
	} {
		if got := s.Up(tc.ifID); got != tc.up {
			t.Errorf("Up(%d) = %v, want %v", tc.ifID, got, tc.up)
		}
		if got := s.Established(tc.ifID); got != tc.established {
			t.Errorf("Established(%d) = %v, want %v", tc.ifID, got, tc.established)
		}
		if got := s.Observed(tc.ifID); got != tc.observed {
			t.Errorf("Observed(%d) = %v, want %v", tc.ifID, got, tc.observed)
		}
		if got := s.Mode(tc.ifID); got != tc.mode {
			t.Errorf("Mode(%d) = %v, want %v", tc.ifID, got, tc.mode)
		}
		if got := s.Active(tc.ifID); got != (tc.mode == links.ModeActive) {
			t.Errorf("Active(%d) = %v, want %v", tc.ifID, got, tc.mode == links.ModeActive)
		}
	}
}

// TestZeroLinkState asserts that the state before the node's first publish
// holds no table and filters nothing, while a published state of no links
// filters every interface out.
func TestZeroLinkState(t *testing.T) {
	var zero LinkState
	if zero.Table() != nil || zero.Usable() != nil {
		t.Errorf("zero state: Table() = %v, Usable() = %v, want nil", zero.Table(), zero.Usable())
	}
	if !zero.Up(1) {
		t.Error("zero state: Up(1) = false, want true")
	}
	empty := NewLinkState()
	if empty.Usable() == nil {
		t.Error("NewLinkState(): Usable() = nil, want an empty filter")
	}
}
