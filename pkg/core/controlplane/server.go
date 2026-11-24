// Package controlplane implements the node core's control service:
// beaconing and the drafts' services — segment creation, registration, and
// lookup, trust material and chain renewal — with the server that composes
// the services and the peer client that calls its peers', every protocol
// the core speaks the drafts' own. Both ride the SCION-native channel of
// pkg/libs/scionrpc, which carries the drafts' RPC over SCION paths and
// answers their service resolution, as it does any application's.
package controlplane

import (
	"net/http"

	"github.com/scionproto/scion/pkg/proto/control_plane/v1/control_planeconnect"

	"github.com/fancl20/cion/pkg/libs/peeria"
	"github.com/fancl20/cion/pkg/libs/scionrpc"
)

// ControlPlane covers all control plane RPCs.
type ControlPlane interface {
	control_planeconnect.SegmentCreationServiceHandler
	control_planeconnect.TrustMaterialServiceHandler
	control_planeconnect.SegmentRegistrationServiceHandler
	control_planeconnect.SegmentLookupServiceHandler
	control_planeconnect.ChainRenewalServiceHandler
}

// Services composes the trust and segment services into one ControlPlane;
// the segment service's methods take precedence over the trust service's
// unimplemented embeds. Mounts are the handlers a loaded application — the
// topology provider, /metrics, and the voting application among them — serves
// on the verified-member mux alone; empty when none loads.
type Services struct {
	*TrustService
	*SegmentService
	// Mounts are the verified-member application mounts the endpoint serves.
	Mounts []scionrpc.Mount
}

var _ ControlPlane = (*Services)(nil)

// Server partitions the control plane's HTTP muxes by handshake regime:
// Handler serves verified members (every service and mount behind fail-closed
// peeria.Authenticate), Bootstrap serves the founding core's WebPKI channel
// (TrustMaterialService and ChainRenewalService alone), and Unpinned serves a
// joining node before it pins its first TRC (SegmentCreationService alone).
type Server struct {
	Handler   http.Handler
	Bootstrap http.Handler
	Unpinned  http.Handler
}

// Endpoint returns the regime-partitioned muxes for scionrpc.ServeEndpoint.
func (s *Server) Endpoint() scionrpc.Endpoint {
	return scionrpc.Endpoint{
		Verified:  s.Handler,
		Bootstrap: s.Bootstrap,
		Unpinned:  s.Unpinned,
	}
}

// NewServer creates a new control plane server, isolating the WebPKI
// bootstrap and pre-TRC unpinned muxes from the fail-closed verified-member
// mux.
func NewServer(svc ControlPlane) *Server {
	compression := scionrpc.HandlerCompressionV1()

	verified := http.NewServeMux()
	verified.Handle(control_planeconnect.NewSegmentCreationServiceHandler(svc, compression))
	verified.Handle(control_planeconnect.NewTrustMaterialServiceHandler(svc, compression))
	verified.Handle(control_planeconnect.NewSegmentRegistrationServiceHandler(svc, compression))
	verified.Handle(control_planeconnect.NewSegmentLookupServiceHandler(svc, compression))
	verified.Handle(control_planeconnect.NewChainRenewalServiceHandler(svc, compression))
	if s, ok := svc.(*Services); ok {
		for _, m := range s.Mounts {
			verified.Handle(m.Pattern, m.Handler)
		}
	}

	bootstrap := http.NewServeMux()
	bootstrap.Handle(control_planeconnect.NewTrustMaterialServiceHandler(svc, compression))
	bootstrap.Handle(control_planeconnect.NewChainRenewalServiceHandler(svc, compression))

	unpinned := http.NewServeMux()
	unpinned.Handle(control_planeconnect.NewSegmentCreationServiceHandler(svc, compression))

	return &Server{
		Handler:   peeria.Authenticate(verified),
		Bootstrap: bootstrap,
		Unpinned:  unpinned,
	}
}
