package controlplane

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"connectrpc.com/connect"
	cppb "github.com/scionproto/scion/pkg/proto/control_plane"
	"google.golang.org/protobuf/proto"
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
	var encoding string
	clt := NewClient(&http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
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
