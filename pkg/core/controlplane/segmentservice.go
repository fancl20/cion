package controlplane

import (
	"context"
	"errors"

	"connectrpc.com/connect"
	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/private/serrors"
	cppb "github.com/scionproto/scion/pkg/proto/control_plane"
	"github.com/scionproto/scion/pkg/proto/control_plane/v1/control_planeconnect"

	"github.com/fancl20/cion/pkg/libs/peeria"
	"github.com/fancl20/cion/pkg/libs/scion"
	"github.com/fancl20/cion/pkg/libs/scionrpc"
	"github.com/fancl20/cion/pkg/libs/segment"
)

// SegmentService implements the segment RPCs of the control endpoint: beacon
// reception on SegmentCreationService, down-segment registration on
// SegmentRegistrationService, and the source-AS segment-request handler on
// SegmentLookupService.
type SegmentService struct {
	// Beaconer receives and verifies beacons and registrations.
	Beaconer *Beaconer
	// Lookup serves segment requests.
	Lookup *LookupService
}

var _ control_planeconnect.SegmentCreationServiceHandler = (*SegmentService)(nil)
var _ control_planeconnect.SegmentRegistrationServiceHandler = (*SegmentService)(nil)
var _ control_planeconnect.SegmentLookupServiceHandler = (*SegmentService)(nil)

// Beacon receives a propagated PCB (draft Section 2.3.5.1), applying the
// reception checks of Section 2.3.1 before anything is stored. Once this node
// has pinned its TRC, the channel must carry an authenticated peer matching
// the beacon's sender (which checkBeacon binds to the arrival link's
// neighbor); before the pin, only unverified bootstrap routes are recorded.
func (s *SegmentService) Beacon(
	ctx context.Context,
	req *connect.Request[cppb.BeaconRequest],
) (*connect.Response[cppb.BeaconResponse], error) {

	if req.Msg.Segment == nil {
		return nil, connect.NewError(connect.CodeInvalidArgument,
			serrors.New("beacon request carries no segment"))
	}
	pcb, err := segment.ParsePCB(req.Msg.Segment)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument,
			serrors.Wrap("parsing beacon", err))
	}
	ingress, err := arrivalInterface(ctx)
	if err != nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, err)
	}
	sender := peeria.AuthenticatedIA(ctx)
	if sender.IsZero() {
		if err := s.Beaconer.HandleBootstrapBeacon(pcb, ingress); err != nil {
			if errors.Is(err, ErrPinnedRequiresAuth) {
				return nil, connect.NewError(connect.CodePermissionDenied, err)
			}
			return nil, connect.NewError(connect.CodeInvalidArgument, err)
		}
		return connect.NewResponse(&cppb.BeaconResponse{}), nil
	}
	if len(pcb.Entries) == 0 {
		return nil, connect.NewError(connect.CodePermissionDenied,
			serrors.New("beacon carries no AS entries", "authenticated", sender))
	}
	if !sender.Equal(pcb.LastIA()) {
		return nil, connect.NewError(connect.CodePermissionDenied,
			serrors.New("authenticated peer does not match beacon sender",
				"authenticated", sender, "sender", pcb.LastIA()))
	}
	if err := s.Beaconer.HandleBeacon(ctx, pcb, ingress); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	return connect.NewResponse(&cppb.BeaconResponse{}), nil
}

// SegmentsRegistration receives down segments registered by an authenticated
// non-core (Sections 3.1.3 and 3.3); each segment's terminal AS must match
// the authenticated peer, and missing trust material is asked of that
// authenticated registrant alone.
func (s *SegmentService) SegmentsRegistration(
	ctx context.Context,
	req *connect.Request[cppb.SegmentsRegistrationRequest],
) (*connect.Response[cppb.SegmentsRegistrationResponse], error) {

	peer := peeria.AuthenticatedIA(ctx)
	if peer.IsZero() {
		return nil, connect.NewError(connect.CodePermissionDenied,
			serrors.New("no authenticated ISD-AS; the channel verified no chain"))
	}
	downs, ok := req.Msg.Segments[int32(cppb.SegmentType_SEGMENT_TYPE_DOWN)]
	if !ok {
		return connect.NewResponse(&cppb.SegmentsRegistrationResponse{}), nil
	}
	registrant, err := registrantServer(ctx, peer)
	if err != nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, err)
	}
	for _, pb := range downs.Segments {
		pcb, err := segment.ParsePCB(pb)
		if err != nil {
			return nil, connect.NewError(connect.CodeInvalidArgument,
				serrors.Wrap("parsing registered segment", err))
		}
		if len(pcb.Entries) == 0 || !pcb.LastIA().Equal(peer) {
			return nil, connect.NewError(connect.CodePermissionDenied,
				serrors.New("authenticated peer does not match segment destination",
					"authenticated", peer))
		}
		if err := s.Beaconer.HandleRegistration(ctx, pb, registrant); err != nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, err)
		}
	}
	return connect.NewResponse(&cppb.SegmentsRegistrationResponse{}), nil
}

// Segments serves a segment request (Section 5) to an authenticated peer.
func (s *SegmentService) Segments(
	ctx context.Context,
	req *connect.Request[cppb.SegmentsRequest],
) (*connect.Response[cppb.SegmentsResponse], error) {

	if peeria.AuthenticatedIA(ctx).IsZero() {
		return nil, connect.NewError(connect.CodePermissionDenied,
			serrors.New("no authenticated ISD-AS; the channel verified no chain"))
	}
	return s.Lookup.Segments(ctx, req)
}

// arrivalInterface extracts the interface a beacon arrived on from the
// connection's remote address: the router recorded it in the one-hop path's
// second hop when the packet entered this AS.
func arrivalInterface(ctx context.Context) (uint16, error) {
	remote := scionrpc.RemoteAddr(ctx)
	if remote == nil {
		return 0, serrors.New("peer address unavailable in request context")
	}
	if remote.IfID == 0 {
		return 0, serrors.New("arrival interface unknown",
			"peer", remote.IA, "addr", remote.Addr)
	}
	return remote.IfID, nil
}

// registrantServer returns the control service of an authenticated
// registrant, which holds every chain its segments reference (control plane
// draft, Section 1.6): the verified ISD-AS's control service over the reverse
// of the arrival path, or over the arrival link when it came one hop.
func registrantServer(ctx context.Context, peer addr.IA) (*scion.Addr, error) {
	if peer.IsZero() {
		return nil, serrors.New("unauthenticated registrant")
	}
	remote := scionrpc.RemoteAddr(ctx)
	if remote == nil {
		return nil, serrors.New("peer address unavailable in request context")
	}
	return &scion.Addr{
		IA:      peer,
		Service: addr.SvcCS,
		IfID:    remote.IfID,
		Path:    remote.Path,
	}, nil
}
