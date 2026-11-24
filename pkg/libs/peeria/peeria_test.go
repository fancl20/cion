package peeria

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/scrypto/cppki"
)

// TestAuthenticateMiddleware checks the middleware peers the verified
// chain's ISD-AS into the request context (or preserves a test-injected one)
// for the handlers to read.
func TestAuthenticateMiddleware(t *testing.T) {
	ia := addr.MustIAFrom(20, 0xff0000000141)
	var seen addr.IA
	h := Authenticate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = AuthenticatedIA(r.Context())
		w.WriteHeader(http.StatusNoContent)
	}))

	r := httptest.NewRequest("POST", "/", nil)
	r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{
		iaSubjectCert(t, ia),
	}}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != http.StatusNoContent || !seen.Equal(ia) {
		t.Errorf("TLS cert request: code = %d, ISD-AS = %s, want 204 and %s", rec.Code, seen, ia)
	}

	seen = 0
	injected := httptest.NewRequest("POST", "/", nil)
	injected = injected.WithContext(context.WithValue(injected.Context(), AuthenticatedIAContextKey(), ia))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, injected)
	if rec.Code != http.StatusNoContent || !seen.Equal(ia) {
		t.Errorf("context-injected request: code = %d, ISD-AS = %s, want 204 and %s", rec.Code, seen, ia)
	}
}

// TestAuthenticateRefusesUnidentified checks fail-closed rejection: a request
// carrying no TLS state, no peer chain, a chain naming no ISD-AS, or a zero
// ISD-AS answers 403 Forbidden and never invokes the wrapped handler.
func TestAuthenticateRefusesUnidentified(t *testing.T) {
	served := false
	h := Authenticate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		served = true
	}))

	for _, tc := range []struct {
		name  string
		state *tls.ConnectionState
	}{
		{name: "no TLS state", state: nil},
		{name: "empty peer certificates", state: &tls.ConnectionState{}},
		{name: "certificate without ISD-AS", state: &tls.ConnectionState{
			PeerCertificates: []*x509.Certificate{selfSignedCert(t, pkix.Name{})},
		}},
		{name: "certificate with zero ISD-AS", state: &tls.ConnectionState{
			PeerCertificates: []*x509.Certificate{iaSubjectCert(t, 0)},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "/", nil)
			r.TLS = tc.state
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			if rec.Code != http.StatusForbidden {
				t.Errorf("status = %d, want %d", rec.Code, http.StatusForbidden)
			}
			if served {
				t.Fatal("an unidentified request reached the wrapped handler")
			}
		})
	}
}

// iaSubjectCert builds a certificate whose subject names the ISD-AS the way
// SCION chains do: the IA in the subject's dedicated RDN.
func iaSubjectCert(t *testing.T, ia addr.IA) *x509.Certificate {
	t.Helper()
	return selfSignedCert(t, pkix.Name{
		ExtraNames: []pkix.AttributeTypeAndValue{{Type: cppki.OIDNameIA, Value: ia.String()}},
	})
}

// selfSignedCert mints one self-signed certificate of the given subject.
func selfSignedCert(t *testing.T, subject pkix.Name) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      subject,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}
