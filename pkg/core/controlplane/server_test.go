package controlplane

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"connectrpc.com/connect"
	"github.com/scionproto/scion/pkg/addr"
	cppb "github.com/scionproto/scion/pkg/proto/control_plane"
	"google.golang.org/protobuf/proto"

	"github.com/fancl20/cion/pkg/libs/peeria"
	"github.com/fancl20/cion/pkg/libs/scionrpc"
)

// answerStub answers segment lookups with its segments and every other call
// of the drafts' services with an empty answer.
type answerStub struct {
	segments *cppb.SegmentsResponse
}

func (s answerStub) Segments(context.Context, *connect.Request[cppb.SegmentsRequest]) (
	*connect.Response[cppb.SegmentsResponse], error) {

	return connect.NewResponse(s.segments), nil
}

func (answerStub) Beacon(context.Context, *connect.Request[cppb.BeaconRequest]) (
	*connect.Response[cppb.BeaconResponse], error) {

	return connect.NewResponse(&cppb.BeaconResponse{}), nil
}

func (answerStub) Chains(context.Context, *connect.Request[cppb.ChainsRequest]) (
	*connect.Response[cppb.ChainsResponse], error) {

	return connect.NewResponse(&cppb.ChainsResponse{}), nil
}

func (answerStub) TRC(context.Context, *connect.Request[cppb.TRCRequest]) (
	*connect.Response[cppb.TRCResponse], error) {

	return connect.NewResponse(&cppb.TRCResponse{}), nil
}

func (answerStub) SegmentsRegistration(context.Context, *connect.Request[cppb.SegmentsRegistrationRequest]) (
	*connect.Response[cppb.SegmentsRegistrationResponse], error) {

	return connect.NewResponse(&cppb.SegmentsRegistrationResponse{}), nil
}

func (answerStub) ChainRenewal(context.Context, *connect.Request[cppb.ChainRenewalRequest]) (
	*connect.Response[cppb.ChainRenewalResponse], error) {

	return connect.NewResponse(&cppb.ChainRenewalResponse{}), nil
}

var _ ControlPlane = answerStub{}

// TestServerCompressesForItsClient serves the drafts' services to the
// control plane's own client in process and reads the encoding of each
// answer: a segment lookup of a kilobyte or more comes back in snappy, and
// an empty answer of each service uncompressed.
func TestServerCompressesForItsClient(t *testing.T) {
	segments := &cppb.SegmentsResponse{Segments: map[int32]*cppb.SegmentsResponse_Segments{
		1: {Segments: []*cppb.PathSegment{{SegmentInfo: bytes.Repeat([]byte("segment "), 256)}}},
	}}
	if size := proto.Size(segments); size < 1024 {
		t.Fatalf("segments of %d bytes, want a kilobyte or more", size)
	}
	handler := NewServer(answerStub{segments: segments}).Handler
	unauth := httptest.NewRecorder()
	handler.ServeHTTP(unauth, httptest.NewRequest("POST", "/", nil))
	if unauth.Code != http.StatusForbidden {
		t.Fatalf("unauthenticated request status = %d, want %d", unauth.Code, http.StatusForbidden)
	}
	peerIA := addr.MustIAFrom(20, 0xff0000000002)
	var encoding string
	clt := NewClient(&http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		r = r.WithContext(context.WithValue(r.Context(), peeria.AuthenticatedIAContextKey(), peerIA))
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		resp := w.Result()
		encoding = resp.Header.Get("Content-Encoding")
		return resp, nil
	})}, "https://core")

	resp, err := clt.Segments(t.Context(), connect.NewRequest(&cppb.SegmentsRequest{}))
	if err != nil {
		t.Fatalf("segment lookup: %v", err)
	}
	if !proto.Equal(resp.Msg, segments) {
		t.Error("segment lookup answered other segments than the server's")
	}
	if encoding != "snappy" {
		t.Errorf("segment lookup encoded %q, want snappy", encoding)
	}

	for _, call := range []struct {
		name string
		call func(context.Context) error
	}{
		{"beacon", func(ctx context.Context) error {
			_, err := clt.Beacon(ctx, connect.NewRequest(&cppb.BeaconRequest{}))
			return err
		}},
		{"chains", func(ctx context.Context) error {
			_, err := clt.Chains(ctx, connect.NewRequest(&cppb.ChainsRequest{}))
			return err
		}},
		{"TRC", func(ctx context.Context) error {
			_, err := clt.TRC(ctx, connect.NewRequest(&cppb.TRCRequest{}))
			return err
		}},
		{"segment registration", func(ctx context.Context) error {
			_, err := clt.SegmentsRegistration(ctx, connect.NewRequest(&cppb.SegmentsRegistrationRequest{}))
			return err
		}},
		{"chain renewal", func(ctx context.Context) error {
			_, err := clt.ChainRenewal(ctx, connect.NewRequest(&cppb.ChainRenewalRequest{}))
			return err
		}},
	} {
		if err := call.call(t.Context()); err != nil {
			t.Fatalf("%s: %v", call.name, err)
		}
		if encoding != "" {
			t.Errorf("empty %s answer encoded %q, want none", call.name, encoding)
		}
	}
}

// roundTripFunc adapts a function to http.RoundTripper.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestEndpointPartitionsServices verifies that Bootstrap exposes only trust
// material and chain renewal, Unpinned exposes only beacon delivery, and
// Verified mounts all control-plane services and additional mounts behind
// fail-closed peer authentication.
func TestEndpointPartitionsServices(t *testing.T) {
	ep := NewServer(answerStub{}).Endpoint()
	mntEP := NewServer(&Services{
		TrustService:   &TrustService{},
		SegmentService: &SegmentService{},
		Mounts: []scionrpc.Mount{{
			Pattern: "/metrics",
			Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			}),
		}},
	}).Endpoint()

	probe := func(h http.Handler, method, path string, peer addr.IA) int {
		t.Helper()
		var body []byte
		if method == http.MethodPost {
			body = []byte("{}")
		}
		req := httptest.NewRequest(method, "https://core"+path, bytes.NewReader(body))
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/json")
		}
		if !peer.IsZero() {
			req = req.WithContext(context.WithValue(req.Context(), peeria.AuthenticatedIAContextKey(), peer))
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}

	routes := []struct {
		target    scionrpc.Endpoint
		method    string
		path      string
		bootstrap bool
		unpinned  bool
	}{
		{ep, http.MethodPost, "/proto.control_plane.v1.TrustMaterialService/TRC", true, false},
		{ep, http.MethodPost, "/proto.control_plane.v1.TrustMaterialService/Chains", true, false},
		{ep, http.MethodPost, "/proto.control_plane.v1.ChainRenewalService/ChainRenewal", true, false},
		{ep, http.MethodPost, "/proto.control_plane.v1.SegmentCreationService/Beacon", false, true},
		{ep, http.MethodPost, "/proto.control_plane.v1.SegmentRegistrationService/SegmentsRegistration", false, false},
		{ep, http.MethodPost, "/proto.control_plane.v1.SegmentLookupService/Segments", false, false},
		{mntEP, http.MethodGet, "/metrics", false, false},
	}

	authPeer := addr.MustIAFrom(20, 0xff0000000002)
	for _, rt := range routes {
		wantBoot := http.StatusNotFound
		if rt.bootstrap {
			wantBoot = http.StatusOK
		}
		if got := probe(rt.target.Bootstrap, rt.method, rt.path, 0); got != wantBoot {
			t.Errorf("Bootstrap %s = %d, want %d", rt.path, got, wantBoot)
		}

		wantUnpinned := http.StatusNotFound
		if rt.unpinned {
			wantUnpinned = http.StatusOK
		}
		if got := probe(rt.target.Unpinned, rt.method, rt.path, 0); got != wantUnpinned {
			t.Errorf("Unpinned %s = %d, want %d", rt.path, got, wantUnpinned)
		}

		if got := probe(rt.target.Verified, rt.method, rt.path, 0); got != http.StatusForbidden {
			t.Errorf("unauthenticated Verified %s = %d, want 403", rt.path, got)
		}
		if got := probe(rt.target.Verified, rt.method, rt.path, authPeer); got != http.StatusOK {
			t.Errorf("authenticated Verified %s = %d, want 200", rt.path, got)
		}
	}
}
