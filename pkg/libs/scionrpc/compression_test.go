package scionrpc

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync"
	"testing"
	"weak"

	"connectrpc.com/connect"
	connectv2 "connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/wrapperspb"

	votingv1 "github.com/fancl20/cion/proto/voting/v1"
	"github.com/fancl20/cion/proto/voting/v1/votingv1connect"
)

// encodingRecorder serves every request with the handler in process, the
// connect machinery's round trip with no network beneath it, and records
// the encoding of each response.
type encodingRecorder struct {
	handler http.Handler

	mtx       sync.Mutex
	encodings []string
}

func (r *encodingRecorder) RoundTrip(req *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	r.handler.ServeHTTP(w, req)
	resp := w.Result()
	r.mtx.Lock()
	defer r.mtx.Unlock()
	r.encodings = append(r.encodings, resp.Header.Get("Content-Encoding"))
	return resp, nil
}

// last returns the encoding of the last response.
func (r *encodingRecorder) last() string {
	r.mtx.Lock()
	defer r.mtx.Unlock()
	return r.encodings[len(r.encodings)-1]
}

// sized returns bytes whose message, as a field of bytes in a protobuf
// message of one field, marshals to size bytes: a tag, a two-byte length,
// and the bytes.
func sized(t *testing.T, size int, fill byte) []byte {
	t.Helper()
	value := bytes.Repeat([]byte{fill}, size-3)
	if got := proto.Size(wrapperspb.Bytes(value)); got != size {
		t.Fatalf("message of %d bytes for a value of %d, want %d", got, len(value), size)
	}
	return value
}

// negotiation is a case of the encoding a response of a size takes between
// a client and a handler, each with the channel's compression or without.
type negotiation struct {
	name            string
	handler, client bool
	size            int
	wantEncoding    string
}

var negotiations = []negotiation{
	{"snappy from a kilobyte", true, true, 1024, "snappy"},
	{"nothing below a kilobyte", true, true, 1023, ""},
	{"gzip to a client without snappy", true, false, 1024, "gzip"},
	{"gzip from a handler without snappy", false, true, 1024, "gzip"},
}

// TestCompressionV1 runs each negotiation over a connect v1 echo handler,
// three responses in a row so that the pools recycle their writers and
// readers.
func TestCompressionV1(t *testing.T) {
	const procedure = "/scionrpc.test.Echo/Echo"
	for _, tc := range negotiations {
		t.Run(tc.name, func(t *testing.T) {
			var handlerOpts []connect.HandlerOption
			if tc.handler {
				handlerOpts = append(handlerOpts, HandlerCompressionV1())
			}
			var clientOpts []connect.ClientOption
			if tc.client {
				clientOpts = append(clientOpts, ClientCompressionV1())
			}
			rec := &encodingRecorder{handler: connect.NewUnaryHandler(procedure,
				func(_ context.Context, req *connect.Request[wrapperspb.BytesValue]) (
					*connect.Response[wrapperspb.BytesValue], error) {

					return connect.NewResponse(req.Msg), nil
				}, handlerOpts...)}
			clt := connect.NewClient[wrapperspb.BytesValue, wrapperspb.BytesValue](
				&http.Client{Transport: rec}, "https://node"+procedure, clientOpts...)
			for _, fill := range []byte("abc") {
				value := sized(t, tc.size, fill)
				resp, err := clt.CallUnary(t.Context(), connect.NewRequest(wrapperspb.Bytes(value)))
				if err != nil {
					t.Fatalf("call: %v", err)
				}
				if !bytes.Equal(resp.Msg.GetValue(), value) {
					t.Errorf("response of %q differs from the %d bytes sent",
						fill, len(value))
				}
				if got := rec.last(); got != tc.wantEncoding {
					t.Errorf("response encoded %q, want %q", got, tc.wantEncoding)
				}
			}
		})
	}
}

// echoVoting answers a submission with the TRC submitted.
type echoVoting struct{}

func (echoVoting) Submit(_ context.Context, req *votingv1.SubmitRequest) (*votingv1.SubmitResponse, error) {
	return &votingv1.SubmitResponse{Trc: req.GetTrc()}, nil
}

// TestCompressionV2 runs each negotiation over a connect v2 service that
// echoes its request, three responses in a row so that the pools recycle
// their writers and readers.
func TestCompressionV2(t *testing.T) {
	for _, tc := range negotiations {
		t.Run(tc.name, func(t *testing.T) {
			var handlerOpts, clientOpts []connecthttp.Option
			if tc.handler {
				handlerOpts = CompressionV2()
			}
			if tc.client {
				clientOpts = CompressionV2()
			}
			server := connectv2.NewServer()
			votingv1connect.RegisterVotingServiceHandler(server, echoVoting{})
			mux := http.NewServeMux()
			connecthttp.Mount(mux, server, handlerOpts...)
			rec := &encodingRecorder{handler: mux}
			clt := votingv1connect.NewVotingServiceClient(connectv2.NewClient(
				connecthttp.NewTransport(&http.Client{Transport: rec}, "https://node", clientOpts...)))
			for _, fill := range []byte("abc") {
				value := sized(t, tc.size, fill)
				resp, err := clt.Submit(t.Context(), &votingv1.SubmitRequest{Trc: value})
				if err != nil {
					t.Fatalf("call: %v", err)
				}
				if !bytes.Equal(resp.GetTrc(), value) {
					t.Errorf("response of %q differs from the %d bytes sent",
						fill, len(value))
				}
				if got := rec.last(); got != tc.wantEncoding {
					t.Errorf("response encoded %q, want %q", got, tc.wantEncoding)
				}
			}
		})
	}
}

// messages returns messages of different contents and sizes, one of them
// longer than a snappy chunk's 64 KiB.
func messages() [][]byte {
	return [][]byte{
		bytes.Repeat([]byte("first "), 400),
		bytes.Repeat([]byte("second, longer than a chunk "), 3000),
		bytes.Repeat([]byte("third "), 900),
	}
}

// TestSnappyV1Recycles runs messages through one writer and one reader as
// connect v1's pools recycle them: pointed at a message, closed, and pointed
// at nothing until the next.
func TestSnappyV1Recycles(t *testing.T) {
	w := newSnappyWriterV1()
	r := newSnappyReaderV1()
	for i, msg := range messages() {
		var stream bytes.Buffer
		w.Reset(&stream)
		if _, err := w.Write(msg); err != nil {
			t.Fatalf("message %d: write: %v", i, err)
		}
		if err := w.Close(); err != nil {
			t.Fatalf("message %d: close the writer: %v", i, err)
		}
		w.Reset(io.Discard)
		if err := r.Reset(&stream); err != nil {
			t.Fatalf("message %d: reset the reader: %v", i, err)
		}
		got, err := io.ReadAll(r)
		if err != nil {
			t.Fatalf("message %d: read: %v", i, err)
		}
		if !bytes.Equal(got, msg) {
			t.Errorf("message %d: read %d bytes differing from the %d written", i, len(got), len(msg))
		}
		if err := r.Close(); err != nil {
			t.Fatalf("message %d: close the reader: %v", i, err)
		}
		if err := r.Reset(http.NoBody); err != nil {
			t.Fatalf("message %d: reset the reader to no body: %v", i, err)
		}
	}
}

// roundTrip compresses msg into stream and decompresses it into out through
// the codec, closing the writer and the reader.
func roundTrip(t *testing.T, c *snappyCompressor, msg []byte, stream, out *bytes.Buffer) {
	t.Helper()
	stream.Reset()
	out.Reset()
	w, err := c.Compress(stream)
	if err != nil {
		t.Fatalf("compress: %v", err)
	}
	if _, err := w.Write(msg); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close the writer: %v", err)
	}
	r, err := c.Decompress(stream)
	if err != nil {
		t.Fatalf("decompress: %v", err)
	}
	if _, err := out.ReadFrom(r); err != nil {
		t.Fatalf("read: %v", err)
	}
	if err := r.Close(); err != nil {
		t.Fatalf("close the reader: %v", err)
	}
}

// TestSnappyCompressorRecycles runs messages through the connect v2 codec,
// whose pools take back each writer and reader as it closes.
func TestSnappyCompressorRecycles(t *testing.T) {
	c := &snappyCompressor{}
	var stream, out bytes.Buffer
	for i, msg := range messages() {
		roundTrip(t, c, msg, &stream, &out)
		if !bytes.Equal(out.Bytes(), msg) {
			t.Errorf("message %d: read %d bytes differing from the %d written", i, out.Len(), len(msg))
		}
	}
}

// closeRoundTrip runs a message through the codec into a fresh buffer and
// from a fresh reader of it, and returns weak pointers to both.
func closeRoundTrip(t *testing.T, c *snappyCompressor) (weak.Pointer[bytes.Buffer], weak.Pointer[bytes.Reader]) {
	t.Helper()
	stream := new(bytes.Buffer)
	w, err := c.Compress(stream)
	if err != nil {
		t.Fatalf("compress: %v", err)
	}
	if _, err := w.Write(bytes.Repeat([]byte("released "), 200)); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close the writer: %v", err)
	}
	src := bytes.NewReader(stream.Bytes())
	r, err := c.Decompress(src)
	if err != nil {
		t.Fatalf("decompress: %v", err)
	}
	if _, err := io.Copy(io.Discard, r); err != nil {
		t.Fatalf("read: %v", err)
	}
	if err := r.Close(); err != nil {
		t.Fatalf("close the reader: %v", err)
	}
	return weak.Make(stream), weak.Make(src)
}

// TestSnappyCompressorReleases checks that the connect v2 codec's pooled
// writers and readers hold no message: once closed, the stream a writer
// wrote and the source a reader read are collected, while the pool keeps
// the writer and the reader through the collection.
func TestSnappyCompressorReleases(t *testing.T) {
	c := &snappyCompressor{}
	stream, src := closeRoundTrip(t, c)
	runtime.GC()
	if stream.Value() != nil {
		t.Error("a pooled writer holds the stream it wrote")
	}
	if src.Value() != nil {
		t.Error("a pooled reader holds the source it read")
	}
}

// TestSnappyCompressorPools checks that a warmed connect v2 codec reuses its
// writers and readers: a writer or a reader made afresh allocates two
// buffers of about 64 KiB, and a round trip through the pools less than one.
func TestSnappyCompressorPools(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector drops a share of what a pool takes back")
	}
	c := &snappyCompressor{}
	msg := bytes.Repeat([]byte("pooled "), 1000)
	var stream, out bytes.Buffer
	roundTrip(t, c, msg, &stream, &out)
	const rounds = 100
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for range rounds {
		roundTrip(t, c, msg, &stream, &out)
	}
	runtime.ReadMemStats(&after)
	if perRound := (after.TotalAlloc - before.TotalAlloc) / rounds; perRound >= 64<<10 {
		t.Errorf("a round trip allocates %d bytes, want less than %d", perRound, 64<<10)
	}
}
