// Package peeria is the fail-closed peer-identity middleware of the
// SCION-native channel: the piece both sides of the node's boundary speak —
// the core's endpoint, the topology module's services, and the WireGuard
// directory all authenticate their peers with it. A shared library: no loops
// of its own, no policy, only the verified chain's ISD-AS.
package peeria

import (
	"context"
	"crypto/x509"
	"net/http"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/scrypto/cppki"
)

// authenticatedIAKey is the context key carrying the verified peer.
type authenticatedIAKey struct{}

// AuthenticatedIAContextKey returns the context key Authenticate peers the
// verified ISD-AS in by; tests of handlers inject the identity with it.
func AuthenticatedIAContextKey() any { return authenticatedIAKey{} }

// AuthenticatedIA returns the ISD-AS of the peer whose certificate chain the
// SCION-native channel verified, or the zero ISD-AS when the request carries
// none.
func AuthenticatedIA(ctx context.Context) addr.IA {
	ia, ok := ctx.Value(authenticatedIAKey{}).(addr.IA)
	if !ok {
		return addr.IA(0)
	}
	return ia
}

// Authenticate peers the verified chain's ISD-AS into the request context and
// refuses any request without one with 403 Forbidden before calling next. The
// transport hands over only the client certificates its handshake verified
// (and matched against the packet's source ISD-AS); a request without them, or
// with a chain naming no non-zero ISD-AS, never reaches next.
func Authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ia := AuthenticatedIA(r.Context())
		if ia.IsZero() && r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			if parsed, err := peerIA(r.TLS.PeerCertificates); err == nil {
				ia = parsed
				r = r.WithContext(context.WithValue(r.Context(), authenticatedIAKey{}, ia))
			}
		}
		if ia.IsZero() {
			http.Error(w, "unauthenticated peer", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// peerIA extracts the ISD-AS a verified chain's leaf names.
func peerIA(chain []*x509.Certificate) (addr.IA, error) {
	return cppki.ExtractIA(chain[0].Subject)
}
