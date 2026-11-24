package controlplane

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/quic-go/quic-go/http3"
	"github.com/scionproto/scion/pkg/addr"
	cppb "github.com/scionproto/scion/pkg/proto/control_plane"
	spath "github.com/scionproto/scion/pkg/slayers/path/scion"

	"github.com/fancl20/cion/pkg/core/trust"
	"github.com/fancl20/cion/pkg/libs/peeria"
	"github.com/fancl20/cion/pkg/libs/scion"
	"github.com/fancl20/cion/pkg/libs/segment"
)

// TestArrivalInterface checks the beacon handler's read of the arrival
// interface: the interface the one-hop path recorded, and a refusal where
// the request carries no remote address, or one without an interface.
func TestArrivalInterface(t *testing.T) {
	from := func(remote *scion.Addr) context.Context {
		return context.WithValue(t.Context(), http3.RemoteAddrContextKey, remote)
	}
	peer := netip.MustParseAddrPort("198.51.100.7:41234")

	got, err := arrivalInterface(from(&scion.Addr{IA: nodeIATest, Addr: peer, IfID: 7}))
	if err != nil || got != 7 {
		t.Errorf("arrivalInterface = %d, %v; want 7", got, err)
	}
	if _, err := arrivalInterface(from(&scion.Addr{IA: nodeIATest, Addr: peer})); err == nil {
		t.Error("a remote address without an arrival interface was accepted")
	}
	if _, err := arrivalInterface(t.Context()); err == nil {
		t.Error("a request without a remote address was accepted")
	}
}

// TestRegistrantServer checks where a registration's missing trust material
// is asked: the registrant's control service over the reverse of the path
// the request arrived on, over the arrival link when it came one hop, and a
// refusal where the request carries no remote address.
func TestRegistrantServer(t *testing.T) {
	from := func(remote *scion.Addr) context.Context {
		return context.WithValue(t.Context(), http3.RemoteAddrContextKey, remote)
	}
	peer := netip.MustParseAddrPort("198.51.100.7:41234")
	reversed := &spath.Decoded{}

	for _, tc := range []struct {
		name   string
		remote *scion.Addr
		want   *scion.Addr
	}{
		{
			name:   "over a path",
			remote: &scion.Addr{IA: coreIATest, Addr: peer, Path: reversed},
			want:   &scion.Addr{IA: nodeIATest, Service: addr.SvcCS, Path: reversed},
		},
		{
			name:   "one hop",
			remote: &scion.Addr{IA: coreIATest, Addr: peer, IfID: 7},
			want:   &scion.Addr{IA: nodeIATest, Service: addr.SvcCS, IfID: 7},
		},
	} {
		got, err := registrantServer(from(tc.remote), nodeIATest)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if diff := cmp.Diff(tc.want, got, cmpopts.EquateComparable(netip.AddrPort{}),
			cmp.Comparer(func(a, b *spath.Decoded) bool { return a == b })); diff != "" {
			t.Errorf("%s: registrant server (-want +got):\n%s", tc.name, diff)
		}
	}
	if _, err := registrantServer(t.Context(), nodeIATest); err == nil {
		t.Error("a request without a remote address was accepted")
	}
	if _, err := registrantServer(from(&scion.Addr{IA: nodeIATest, Addr: peer, IfID: 7}), 0); err == nil {
		t.Error("an unauthenticated registrant was accepted")
	}
}

// TestSegmentServiceEnforcesPeerIdentity verifies that Beacon,
// SegmentsRegistration, and Segments require an authenticated peer on a
// TRC-pinned node and bind the authenticated ISD-AS to pcb.LastIA().
func TestSegmentServiceEnforcesPeerIdentity(t *testing.T) {
	f := newBeaconFixture(t)
	coreBeaconer, err := NewBeaconer(BeaconerConfig{
		IA:     coreIATest,
		Engine: f.engines[coreIATest],
		MACKey: []byte(testMACKey),
		Store:  NewBeaconStore(),
		DB:     f.pathDB,
		Links:  tableTopic(map[uint16]addr.IA{1: nodeIATest}),
		Policy: &askRecorder{},
		Sender: &fakeSender{},
	})
	if err != nil {
		t.Fatal(err)
	}

	nodeSvc := &SegmentService{
		Beaconer: f.beaconer,
		Lookup:   NewLookupService(LookupConfig{IA: nodeIATest, DB: f.pathDB, IsCore: true}),
	}
	coreSvc := &SegmentService{
		Beaconer: coreBeaconer,
		Lookup:   NewLookupService(LookupConfig{IA: coreIATest, DB: f.pathDB, IsCore: true}),
	}

	reqCtx := func(peer addr.IA, remote *scion.Addr) context.Context {
		ctx := t.Context()
		if remote != nil {
			ctx = context.WithValue(ctx, http3.RemoteAddrContextKey, remote)
		}
		if !peer.IsZero() {
			ctx = context.WithValue(ctx, peeria.AuthenticatedIAContextKey(), peer)
		}
		return ctx
	}

	peerHost := netip.MustParseAddrPort("198.51.100.7:41234")
	pcb := lineBeacon(t, f, time.Now())

	// 1. Beacon on pinned node: unauthenticated, empty entries, and mismatched
	//    LastIA refused; matching peer accepted. On an unpinned node,
	//    unauthenticated Beacon records only a bootstrap route (no store entry).
	remoteCore := &scion.Addr{IA: coreIATest, Addr: peerHost, IfID: 1}
	if _, err := nodeSvc.Beacon(reqCtx(0, remoteCore), connect.NewRequest(&cppb.BeaconRequest{Segment: pcb.PB})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("unauthenticated Beacon on pinned node = %v, want PermissionDenied", err)
	}
	unpinnedDB := openTrustDB(t, t.TempDir())
	unpinnedEngine := trust.NewEngine(nodeIATest, f.engines[nodeIATest].Key, &trust.NetworkProvider{DB: unpinnedDB}, nil)
	unpinnedStore := NewBeaconStore()
	unpinnedBeaconer, err := NewBeaconer(BeaconerConfig{
		IA:     nodeIATest,
		Engine: unpinnedEngine,
		MACKey: []byte(testMACKey),
		Store:  unpinnedStore,
		DB:     f.pathDB,
		Links:  tableTopic(map[uint16]addr.IA{1: coreIATest}),
		Policy: &askRecorder{},
		Sender: &fakeSender{},
	})
	if err != nil {
		t.Fatal(err)
	}
	unpinnedSvc := &SegmentService{Beaconer: unpinnedBeaconer}
	if _, err := unpinnedSvc.Beacon(reqCtx(0, remoteCore), connect.NewRequest(&cppb.BeaconRequest{Segment: pcb.PB})); err != nil {
		t.Errorf("unauthenticated Beacon on unpinned node = %v, want nil", err)
	}
	if unpinnedBeaconer.BootstrapRoute(coreIATest) == nil {
		t.Error("unpinned Beacon did not record bootstrap route")
	}
	if unpinnedStore.Len() != 0 {
		t.Error("unpinned Beacon unexpectedly inserted into candidate store")
	}
	if _, err := nodeSvc.Beacon(reqCtx(iaLineC, remoteCore), connect.NewRequest(&cppb.BeaconRequest{Segment: pcb.PB})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("Beacon with AuthenticatedIA != LastIA = %v, want PermissionDenied", err)
	}
	if _, err := nodeSvc.Beacon(reqCtx(coreIATest, remoteCore), connect.NewRequest(&cppb.BeaconRequest{Segment: &cppb.PathSegment{SegmentInfo: pcb.PB.SegmentInfo}})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("empty-entries Beacon = %v, want PermissionDenied", err)
	}
	if _, err := nodeSvc.Beacon(reqCtx(coreIATest, remoteCore), connect.NewRequest(&cppb.BeaconRequest{Segment: pcb.PB})); err != nil {
		t.Errorf("authentic Beacon = %v, want nil", err)
	}

	// 2. SegmentsRegistration: unauthenticated, empty entries, and mismatched LastIA refused; matching registrant accepted.
	downSeg := lineBeacon(t, f, time.Now())
	if err := downSeg.AppendEntry(t.Context(), nodeIATest, segment.EntryOptions{
		IngressIfID: 1,
	}, macFactory(), f.engines[nodeIATest]); err != nil {
		t.Fatal(err)
	}
	regReq := &cppb.SegmentsRegistrationRequest{
		Segments: map[int32]*cppb.SegmentsRegistrationRequest_Segments{
			int32(cppb.SegmentType_SEGMENT_TYPE_DOWN): {Segments: []*cppb.PathSegment{downSeg.PB}},
		},
	}
	remoteNode := &scion.Addr{IA: nodeIATest, Addr: peerHost, IfID: 1}
	if _, err := coreSvc.SegmentsRegistration(reqCtx(0, remoteNode), connect.NewRequest(regReq)); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("unauthenticated SegmentsRegistration = %v, want PermissionDenied", err)
	}
	emptySegReq := &cppb.SegmentsRegistrationRequest{
		Segments: map[int32]*cppb.SegmentsRegistrationRequest_Segments{
			int32(cppb.SegmentType_SEGMENT_TYPE_DOWN): {Segments: []*cppb.PathSegment{{SegmentInfo: downSeg.PB.SegmentInfo}}},
		},
	}
	if _, err := coreSvc.SegmentsRegistration(reqCtx(nodeIATest, remoteNode), connect.NewRequest(emptySegReq)); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("empty-entries SegmentsRegistration = %v, want PermissionDenied", err)
	}
	if _, err := coreSvc.SegmentsRegistration(reqCtx(iaLineC, remoteNode), connect.NewRequest(regReq)); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("SegmentsRegistration with AuthenticatedIA != LastIA = %v, want PermissionDenied", err)
	}
	if _, err := coreSvc.SegmentsRegistration(reqCtx(nodeIATest, remoteNode), connect.NewRequest(regReq)); err != nil {
		t.Errorf("authentic SegmentsRegistration = %v, want nil", err)
	}

	// 3. Segments lookup: unauthenticated refused; authenticated accepted.
	lookupReq := &cppb.SegmentsRequest{SrcIsdAs: uint64(nodeIATest), DstIsdAs: uint64(coreIATest)}
	if _, err := coreSvc.Segments(reqCtx(0, remoteNode), connect.NewRequest(lookupReq)); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("unauthenticated Segments = %v, want PermissionDenied", err)
	}
	if _, err := coreSvc.Segments(reqCtx(nodeIATest, remoteNode), connect.NewRequest(lookupReq)); err != nil {
		t.Errorf("authenticated Segments = %v, want nil", err)
	}
}
