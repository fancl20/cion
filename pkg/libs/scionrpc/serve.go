package scionrpc

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/scionproto/scion/pkg/proto/control_plane"
	"github.com/scionproto/scion/pkg/scrypto/cppki"
	"google.golang.org/protobuf/proto"

	"github.com/fancl20/cion/pkg/libs/peeria"
	"github.com/fancl20/cion/pkg/libs/scion"
)

// quicConfig caps the packet size so a QUIC datagram wrapped in a SCION
// header still fits a standard 1500-byte MTU; the SCION conn does not
// support the don't-fragment capability, so QUIC never grows beyond the
// initial size.
var quicConfig = &quic.Config{InitialPacketSize: 1200}

// Endpoint partitions an HTTP/3 control endpoint's muxes by TLS handshake
// regime: Verified serves mutually TRC-authenticated members (enforcing
// peeria.Authenticate and matching the SCION source ISD-AS to the verified
// certificate's ISD-AS), Bootstrap serves the founding core's WebPKI channel
// (nil elsewhere), and Unpinned serves a joining node's pre-TRC bootstrap
// window (closed once a TRC is pinned; nil elsewhere).
type Endpoint struct {
	Verified  http.Handler
	Bootstrap http.Handler
	Unpinned  http.Handler
}

// ServeHTTP3 serves a verified-member HTTP/3 (QUIC) handler on conn,
// answering the drafts' service resolution beside it (control plane draft,
// Section 5) and rejecting every request whose connection did not complete a
// TRC- and membership-verified mTLS handshake matching the packet's source
// ISD-AS.
func ServeHTTP3(
	ctx context.Context,
	conn *scion.Conn,
	handler http.Handler,
	tlsConf *tls.Config,
) error {

	return ServeEndpoint(ctx, conn, Endpoint{Verified: handler}, tlsConf)
}

// ServeEndpoint serves the regime-partitioned HTTP/3 (QUIC) muxes of ep on
// conn, answering the drafts' service resolution beside it, until the context
// ends or conn fails, and returns with conn closed and every request's
// handler returned. A connection accepted before a TRC was pinned or with the
// ephemeral server certificate closes at its first request once the node pins
// a TRC or holds a chain.
func ServeEndpoint(
	ctx context.Context,
	conn *scion.Conn,
	ep Endpoint,
	tlsConf *tls.Config,
) error {

	release := sync.OnceValue(conn.Close)
	stop := context.AfterFunc(ctx, func() { _ = release() })
	defer func() {
		stop()
		_ = release()
	}()
	transport := &quic.Transport{
		Conn: &resolutionConn{conn: conn},
		// Each connection carries the record of its handshake, which
		// EndpointTLS marks.
		ConnContext: func(ctx context.Context, _ *quic.ClientInfo) (context.Context, error) {
			return context.WithValue(ctx, handshakeKey{}, &handshake{}), nil
		},
	}
	ln, err := transport.Listen(tlsConf, quicConfig)
	if err != nil {
		return err
	}
	server := &http3.Server{
		Handler:    retireOutlived(withholdUnverified(dispatchEndpoint(ep))),
		TLSConfig:  tlsConf,
		QUICConfig: quicConfig,
		ConnContext: func(ctx context.Context, c *quic.Conn) context.Context {
			if h := handshakeOf(ctx); h != nil {
				h.conn.Store(c)
			}
			return ctx
		},
	}
	err = server.ServeListener(ln)
	// Close fails only on listeners the server opened itself, and it opened
	// none.
	_ = server.Close()
	return err
}

// dispatchEndpoint routes each request to the mux matching its connection's
// verified handshake regime, failing closed with 403 Forbidden whenever a
// regime carries no handler or a verified handler lacks an authenticated peer.
func dispatchEndpoint(ep Endpoint) http.Handler {
	var verified http.Handler
	if ep.Verified != nil {
		verified = peeria.Authenticate(ep.Verified)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := handshakeOf(r.Context())
		switch {
		case h != nil && h.bootstrap.Load():
			if ep.Bootstrap == nil {
				http.Error(w, "bootstrap channel disabled", http.StatusForbidden)
				return
			}
			ep.Bootstrap.ServeHTTP(w, r)
		case h != nil && h.unpinned.Load() != nil:
			if ep.Unpinned == nil {
				http.Error(w, "unauthenticated peer", http.StatusForbidden)
				return
			}
			ep.Unpinned.ServeHTTP(w, r)
		case h != nil && h.verified.Load():
			if verified == nil {
				http.Error(w, "no verified handler", http.StatusForbidden)
				return
			}
			verified.ServeHTTP(w, r)
		default:
			http.Error(w, "unauthenticated peer", http.StatusForbidden)
		}
	})
}

// handshakeKey is the context key of a served connection's handshake record.
type handshakeKey struct{}

// handshake records what a served connection's handshake verified and
// presented, beside the connection itself.
type handshake struct {
	// verified marks a handshake that verified the client's chain against
	// the pinned TRC, the credentials accepting it.
	verified atomic.Bool
	// bootstrap marks a handshake served on the founding core's WebPKI
	// bootstrap channel.
	bootstrap atomic.Bool
	// unpinned holds the credentials of a SCION-native handshake accepted
	// before any TRC was pinned; nil for every other handshake.
	unpinned atomic.Pointer[Credentials]
	// chainless holds the credentials of a SCION-native handshake that
	// presented the ephemeral certificate, whose chain outlives it; nil for
	// every other handshake.
	chainless atomic.Pointer[Credentials]
	conn      atomic.Pointer[quic.Conn]
}

// outlived reports whether a pre-pin or ephemeral-cert handshake has been
// superseded by a pinned TRC or an issued local chain.
func (h *handshake) outlived(ctx context.Context) (string, bool) {
	if creds := h.unpinned.Load(); creds != nil {
		if pool, err := (*creds).AnchorPool(); err != nil || len(pool) > 0 {
			return "the node pinned a TRC", true
		}
	}
	if creds := h.chainless.Load(); creds != nil && holdsChain(ctx, *creds) {
		return "the node holds a chain", true
	}
	return "", false
}

// handshakeOf returns the handshake record the context carries, nil when it
// carries none or there is no context.
func handshakeOf(ctx context.Context) *handshake {
	if ctx == nil {
		return nil
	}
	h, _ := ctx.Value(handshakeKey{}).(*handshake)
	return h
}

// withholdUnverified hands the handler a request's client certificates only
// when its connection's handshake verified them and the SCION source ISD-AS
// matches the leaf subject's ISD-AS, so a handler reads a peer's identity
// from a verified, header-consistent chain alone.
func withholdUnverified(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			h := handshakeOf(r.Context())
			verified := h != nil && h.verified.Load()
			if verified {
				ia, err := cppki.ExtractIA(r.TLS.PeerCertificates[0].Subject)
				remote := RemoteAddr(r.Context())
				if err != nil || remote == nil || !remote.IA.Equal(ia) {
					verified = false
				}
			}
			if !verified {
				state := *r.TLS
				state.PeerCertificates = nil
				r = r.WithContext(r.Context())
				r.TLS = &state
			}
		}
		next.ServeHTTP(w, r)
	})
}

// retireOutlived closes a connection accepted before the node pinned a TRC or
// while presenting the ephemeral certificate at its first request once the
// node pins a TRC or holds a chain, refusing the request unprocessed with
// H3_REQUEST_REJECTED so the client retries on a freshly authenticated
// connection.
func retireOutlived(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h := handshakeOf(r.Context()); h != nil {
			if reason, ok := h.outlived(r.Context()); ok {
				if conn := h.conn.Load(); conn != nil {
					_ = conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeRequestRejected),
						reason)
				}
				http.Error(w, reason, http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// resolutionConn demuxes the endpoint's socket: QUIC datagrams pass to the
// transport reading them, and everything else arriving at the registered
// control service — a resolution request is an empty UDP payload — is
// answered on the spot. The endpoint socket is the registered control
// service the data plane's service routing delivers to, so the drafts'
// exchange rides beside the endpoint's own protocol on the one socket.
type resolutionConn struct {
	conn *scion.Conn
}

// ReadFrom returns the next QUIC datagram, answering resolution requests as
// they surface instead of returning them to the transport that cannot parse
// them.
func (c *resolutionConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, from, err := c.conn.ReadFrom(b)
		if err != nil {
			return 0, nil, err
		}
		if isQUICDatagram(b[:n]) {
			return n, from, nil
		}
		c.answer(from)
	}
}

func (c *resolutionConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	return c.conn.WriteTo(b, addr)
}

func (c *resolutionConn) LocalAddr() net.Addr                { return c.conn.LocalAddr() }
func (c *resolutionConn) Close() error                       { return c.conn.Close() }
func (c *resolutionConn) SetDeadline(t time.Time) error      { return c.conn.SetDeadline(t) }
func (c *resolutionConn) SetReadDeadline(t time.Time) error  { return c.conn.SetReadDeadline(t) }
func (c *resolutionConn) SetWriteDeadline(t time.Time) error { return c.conn.SetWriteDeadline(t) }

// answer replies to one resolution request with the endpoint's QUIC
// transport address: the socket the request arrived on, the address the
// registered service maps to — the wildcard host at its port when the bind
// names no host a peer could dial, and nothing while none has resolved, the
// requester's retry re-asking.
func (c *resolutionConn) answer(from net.Addr) {
	local, ok := c.conn.SourceAddr()
	if !ok {
		slog.Debug("Answering service resolution without a host", "peer", from)
		return
	}
	resp, err := proto.Marshal(&control_plane.ServiceResolutionResponse{
		Transports: map[string]*control_plane.Transport{
			TransportQUIC: {Address: local.String()},
		},
	})
	if err != nil {
		slog.Debug("Marshaling the resolution reply", "peer", from, "err", err)
		return
	}
	if _, err := c.conn.WriteTo(resp, from); err != nil {
		slog.Debug("Answering service resolution", "peer", from, "err", err)
	}
}

// isQUICDatagram reports whether the datagram begins as a QUIC packet — the
// two header-form bits set, the same discrimination quic-go's own transport
// applies. The empty request of the resolution exchange and every other
// non-QUIC payload fail it.
func isQUICDatagram(b []byte) bool {
	return len(b) > 0 && b[0]&0xc0 != 0
}
