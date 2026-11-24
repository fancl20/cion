package trust_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/scrypto/cppki"
	"github.com/scionproto/scion/pkg/scrypto/signed"

	"github.com/fancl20/cion/pkg/core/trust"
	"github.com/fancl20/cion/pkg/core/trust/trusttest"
	"github.com/fancl20/cion/pkg/modules/membership"
	"github.com/fancl20/cion/pkg/modules/trustdb"
	"github.com/fancl20/cion/pkg/modules/trustdb/impl/bbolt"
)

var (
	iaCore       = addr.MustIAFrom(20, 0xff0000000001)
	iaNode       = addr.MustIAFrom(20, 0xff0000000002)
	joinerCoreIA = addr.MustIAFrom(20, 0xff0000000f01)
)

// engineFixture is a trust engine with a genesis TRC and an issued chain.
type engineFixture struct {
	db     trustdb.DB
	keys   trust.CoreKeys
	issuer *trust.Issuer
	trc    cppki.SignedTRC
	engine *trust.Engine
	asKey  *ecdsa.PrivateKey
	chain  []*x509.Certificate
}

func newEngineFixture(t *testing.T) *engineFixture {
	t.Helper()
	db, err := bbolt.New(filepath.Join(t.TempDir(), "trust.db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	founder := trusttest.NewFounder(t, db, iaCore)
	asKey, chain := founder.Enroll(t, iaNode)
	engine := trust.NewEngine(iaNode, asKey, &trust.NetworkProvider{DB: db}, trusttest.Unchecked{})
	return &engineFixture{
		db: db, keys: founder.Keys, issuer: founder.Issuer, trc: founder.TRC,
		engine: engine,
		asKey:  asKey, chain: chain,
	}
}

// TestEngineSigner checks that the engine builds its signer from the DB
// chains: the algorithm selected for the P-256 key, the TRC ID from the ISD's
// base TRC, and the LastExpiring chain picked.
func TestEngineSigner(t *testing.T) {
	f := newEngineFixture(t)

	s, err := f.engine.Signer(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if s.Algorithm != signed.ECDSAWithSHA256 {
		t.Errorf("algorithm = %v, want ECDSAWithSHA256", s.Algorithm)
	}
	if s.TRCID != f.trc.TRC.ID {
		t.Errorf("TRC ID = %v, want %v", s.TRCID, f.trc.TRC.ID)
	}
	if !s.IA.Equal(iaNode) {
		t.Errorf("IA = %v, want %v", s.IA, iaNode)
	}
	if string(s.SubjectKeyID) != string(f.chain[0].SubjectKeyId) {
		t.Error("subject key ID does not match the chain")
	}
	if !s.Expiration.Equal(f.chain[0].NotAfter) {
		t.Errorf("expiration = %v, want %v", s.Expiration, f.chain[0].NotAfter)
	}
}

// TestEngineSignerPicksLastExpiring checks the LastExpiring selection: with
// an older and a newer chain, the signer uses the later expiration.
func TestEngineSignerPicksLastExpiring(t *testing.T) {
	f := newEngineFixture(t)

	// Issue a second chain; the issuer's CA cert is fresh, so both chains
	// are valid now.
	csr, err := trust.CreateCSR(iaNode, f.asKey)
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := f.issuer.IssueChain(csr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.InsertChain(context.Background(), fresh); err != nil {
		t.Fatal(err)
	}
	s, err := f.engine.Signer(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !s.Expiration.Equal(fresh[0].NotAfter) {
		t.Errorf("signer expiration = %v, want the newest chain's %v",
			s.Expiration, fresh[0].NotAfter)
	}
}

// TestEngineSignVerify checks the sign/verify round trip with associated
// data, and that tampering fails.
func TestEngineSignVerify(t *testing.T) {
	f := newEngineFixture(t)
	ctx := context.Background()

	msg := []byte("ping")
	ad := [][]byte{[]byte("associated"), []byte("data")}
	signedMsg, err := f.engine.Sign(ctx, msg, ad...)
	if err != nil {
		t.Fatal(err)
	}
	m, err := f.engine.Verify(ctx, signedMsg, ad...)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if string(m.Body) != "ping" {
		t.Errorf("body = %q, want %q", m.Body, "ping")
	}

	if _, err := f.engine.Verify(ctx, signedMsg, []byte("other")); err == nil {
		t.Error("verification with wrong associated data succeeded")
	}
	signedMsg.HeaderAndBody[len(signedMsg.HeaderAndBody)-1] ^= 0xff
	if _, err := f.engine.Verify(ctx, signedMsg, ad...); err == nil {
		t.Error("verification of tampered body succeeded")
	}
}

// TestEngineVerifyForeignSignature checks the bound verifier: a signature
// from another IA fails even though its chain verifies against the TRC.
func TestEngineVerifyForeignSignature(t *testing.T) {
	f := newEngineFixture(t)
	ctx := context.Background()

	foreignKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := trust.CreateCSR(iaCore, foreignKey)
	if err != nil {
		t.Fatal(err)
	}
	foreignChain, err := f.issuer.IssueChain(csr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.InsertChain(ctx, foreignChain); err != nil {
		t.Fatal(err)
	}
	foreign := trust.NewEngine(iaCore, foreignKey, &trust.NetworkProvider{DB: f.db},
		trusttest.Unchecked{})
	signedMsg, err := foreign.Sign(ctx, []byte("foreign"))
	if err != nil {
		t.Fatal(err)
	}

	v := trust.Verifier{BoundIA: iaNode, Engine: &trust.NetworkProvider{DB: f.db}}
	if _, err := v.Verify(ctx, signedMsg); err == nil {
		t.Error("bound verifier accepted a foreign-IA signature")
	}
	unbound := trust.Verifier{Engine: &trust.NetworkProvider{DB: f.db}}
	if _, err := unbound.Verify(ctx, signedMsg); err != nil {
		t.Errorf("unbound verifier rejected a TRC-anchored signature: %v", err)
	}
}

// TestEngineVerifyBound checks the bound form: a signature from another IA
// fails against the bound identity — the mismatch naming both — even though
// its chain verifies against the TRC, and passes against its own.
func TestEngineVerifyBound(t *testing.T) {
	f := newEngineFixture(t)
	ctx := context.Background()

	foreignKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := trust.CreateCSR(iaCore, foreignKey)
	if err != nil {
		t.Fatal(err)
	}
	foreignChain, err := f.issuer.IssueChain(csr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.InsertChain(ctx, foreignChain); err != nil {
		t.Fatal(err)
	}
	foreign := trust.NewEngine(iaCore, foreignKey, &trust.NetworkProvider{DB: f.db},
		trusttest.Unchecked{})
	signedMsg, err := foreign.Sign(ctx, []byte("foreign"))
	if err != nil {
		t.Fatal(err)
	}

	if _, err := f.engine.VerifyBound(ctx, iaNode, nil, signedMsg); err == nil {
		t.Error("bound verification accepted another IA's signature")
	} else if msg := err.Error(); !strings.Contains(msg, iaNode.String()) ||
		!strings.Contains(msg, iaCore.String()) {

		t.Errorf("error = %q, want both the bound and the signing identity", msg)
	}
	if _, err := f.engine.VerifyBound(ctx, iaCore, nil, signedMsg); err != nil {
		t.Errorf("bound verification rejected the signer's own IA: %v", err)
	}
}

// countingRemote serves a trust database's TRCs and chains as the founder's
// channel would, counting the fetches it answers, and renews nothing.
type countingRemote struct {
	db      trustdb.DB
	fetches atomic.Int64
}

func (r *countingRemote) TRC(ctx context.Context, id cppki.TRCID) (cppki.SignedTRC, error) {
	r.fetches.Add(1)
	return r.db.SignedTRC(ctx, id)
}

func (r *countingRemote) Chains(
	ctx context.Context, q trustdb.ChainQuery) ([][]*x509.Certificate, error) {

	r.fetches.Add(1)
	return r.db.Chains(ctx, q)
}

func (r *countingRemote) RenewChain(context.Context, *x509.CertificateRequest,
	crypto.Signer, []*x509.Certificate) ([]*x509.Certificate, error) {

	return nil, errors.New("the remote renews nothing")
}

// TestEngineVerifyRefusesAnotherISD checks the engine's ISD bound: a message
// signed in another ISD, the signer's chain anchored in that ISD's own base
// TRC and both served by the node's remote, is refused by every form of
// verification before anything is fetched.
func TestEngineVerifyRefusesAnotherISD(t *testing.T) {
	f := newEngineFixture(t)
	ctx := context.Background()
	foreignDB := openTrustDB(t, t.TempDir())
	foreignIA := addr.MustIAFrom(21, 0xff0000000002)
	signer := trusttest.NewFounder(t, foreignDB, addr.MustIAFrom(21, 0xff0000000001)).
		Engine(t, foreignIA)
	signedMsg, err := signer.Sign(ctx, []byte("foreign"))
	if err != nil {
		t.Fatal(err)
	}
	remote := &countingRemote{db: foreignDB}
	engine := trust.NewEngine(iaNode, f.asKey, &trust.NetworkProvider{DB: f.db, Remote: remote},
		trusttest.Unchecked{})

	for name, verify := range map[string]func() error{
		"Verify": func() error {
			_, err := engine.Verify(ctx, signedMsg)
			return err
		},
		"VerifyBound": func() error {
			_, err := engine.VerifyBound(ctx, foreignIA, nil, signedMsg)
			return err
		},
		"VerifyBoundAt": func() error {
			_, err := engine.VerifyBoundAt(ctx, foreignIA, nil, signedMsg, time.Now())
			return err
		},
	} {
		if err := verify(); err == nil {
			t.Errorf("%s accepted a signature of another ISD", name)
		}
	}
	if n := remote.fetches.Load(); n != 0 {
		t.Errorf("the remote answered %d fetches, want none", n)
	}
}

// TestEngineSignerIgnoresExtendingName checks the chain selection's exactness:
// a chain held under a name that extends the node's own — 20-ff00:0:1f beside
// 20-ff00:0:1, the AS numbers sharing their rendered prefix — never serves as
// the node's chain.
func TestEngineSignerIgnoresExtendingName(t *testing.T) {
	f := newEngineFixture(t)
	ctx := context.Background()

	// The extending name holds a chain for the node's own key.
	extending := addr.MustIAFrom(20, 0xff000000001f)
	csr, err := trust.CreateCSR(extending, f.asKey)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := f.issuer.IssueChain(csr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.InsertChain(ctx, chain); err != nil {
		t.Fatal(err)
	}

	// iaNode renders 20-ff00:0:2, which no stored name extends; iaCore
	// renders 20-ff00:0:1, which the extending name does.
	if _, err := f.engine.Signer(ctx); err != nil {
		t.Errorf("the node's own signer disturbed: %v", err)
	}
	core := trust.NewEngine(iaCore, f.asKey, &trust.NetworkProvider{DB: f.db},
		trusttest.Unchecked{})
	if _, err := core.Signer(ctx); err == nil {
		t.Error("signer built from a chain held under an extending name")
	}
}

// TestEngineVerifyUnanchored checks that signatures whose chains are unknown
// to the TRC-anchored database fail.
func TestEngineVerifyUnanchored(t *testing.T) {
	f := newEngineFixture(t)
	ctx := context.Background()

	rogueKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signedMsg, err := signed.Sign(signed.Header{
		SignatureAlgorithm: signed.ECDSAWithSHA256,
	}, []byte("rogue"), rogueKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.engine.Verify(ctx, signedMsg); err == nil {
		t.Error("verification of an unanchored signature succeeded")
	}
}

// TestEngineChainWithoutEnrollment checks that a node without a chain cannot
// sign: the engine demands enrollment.
func TestEngineChainWithoutEnrollment(t *testing.T) {
	f := newEngineFixture(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fresh := trust.NewEngine(addr.MustIAFrom(20, 0xff0000000007), key,
		&trust.NetworkProvider{DB: f.db}, trusttest.Unchecked{})
	if _, err := fresh.Signer(context.Background()); err == nil {
		t.Error("signer built without enrollment")
	}
	chain, err := fresh.Chain(context.Background())
	if err != nil {
		t.Fatalf("Chain: %v", err)
	}
	if chain != nil {
		t.Errorf("chain = %v, want nil without enrollment", chain[0].Subject)
	}
}

// TestNewestChain checks the newest-chain helper the lifecycle loop reads.
func TestNewestChain(t *testing.T) {
	f := newEngineFixture(t)
	ctx := context.Background()

	chain, err := trust.NewestChain(ctx, f.db, iaNode, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if chain == nil {
		t.Fatal("newest chain = nil, want the issued chain")
	}
	if !chain[0].Equal(f.chain[0]) {
		t.Error("newest chain is not the issued one")
	}
	chain, err = trust.NewestChain(ctx, f.db, iaNode, time.Now().Add(72*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if chain != nil {
		t.Errorf("chain valid past its expiry = %v, want nil", chain[0].NotAfter)
	}
}

// countingProvider counts the chain queries and TRC reports that reach the
// wrapped provider.
type countingProvider struct {
	trust.Provider
	chains   int
	notifies int
}

func (p *countingProvider) GetChains(ctx context.Context, q trustdb.ChainQuery,
	opts ...trust.Option) ([][]*x509.Certificate, error) {

	p.chains++
	return p.Provider.GetChains(ctx, q, opts...)
}

func (p *countingProvider) NotifyTRC(ctx context.Context, id cppki.TRCID,
	opts ...trust.Option) error {

	p.notifies++
	return p.Provider.NotifyTRC(ctx, id, opts...)
}

// TestEngineVerifyCaches checks the engine's caches from the outside: a second
// verification of the same message within the window asks the provider for its
// chains once, and the notify window deduplicates the repeated TRC report.
func TestEngineVerifyCaches(t *testing.T) {
	f := newEngineFixture(t)
	ctx := context.Background()
	provider := &countingProvider{Provider: &trust.NetworkProvider{DB: f.db}}
	engine := trust.NewEngine(iaNode, f.asKey, provider, trusttest.Unchecked{})

	signedMsg, err := f.engine.Sign(ctx, []byte("ping"))
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := engine.Verify(ctx, signedMsg); err != nil {
			t.Fatalf("verify: %v", err)
		}
	}
	if provider.chains != 1 {
		t.Errorf("provider asked for chains %d times, want once", provider.chains)
	}
	if provider.notifies != 1 {
		t.Errorf("provider notified of the TRC %d times, want once", provider.notifies)
	}
}

// TestVerifierUncached checks a bare verifier, built without the engine's
// caches: its provider is asked on every verification.
func TestVerifierUncached(t *testing.T) {
	f := newEngineFixture(t)
	ctx := context.Background()
	provider := &countingProvider{Provider: &trust.NetworkProvider{DB: f.db}}

	signedMsg, err := f.engine.Sign(ctx, []byte("ping"))
	if err != nil {
		t.Fatal(err)
	}
	v := trust.Verifier{Engine: provider}
	for range 2 {
		if _, err := v.Verify(ctx, signedMsg); err != nil {
			t.Fatalf("verify: %v", err)
		}
	}
	if provider.chains != 2 {
		t.Errorf("provider asked for chains %d times, want once per verification",
			provider.chains)
	}
	if provider.notifies != 2 {
		t.Errorf("provider notified of the TRC %d times, want once per verification",
			provider.notifies)
	}
}

// TestVerifierRefusesExpiredChain checks the verifier's validity bound: a
// signature that verified while its chain was valid stops verifying once the
// chain expires, though the store holds the chain until its sweep.
func TestVerifierRefusesExpiredChain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newEngineFixture(t)
		ctx := context.Background()
		signedMsg, err := f.engine.Sign(ctx, []byte("ping"))
		if err != nil {
			t.Fatal(err)
		}
		v := trust.Verifier{Engine: &trust.NetworkProvider{DB: f.db}}
		if _, err := v.Verify(ctx, signedMsg); err != nil {
			t.Fatalf("verify while the chain is valid: %v", err)
		}

		// A fake-time sleep in the bubble past the chain's expiry.
		time.Sleep(time.Until(f.chain[0].NotAfter) + time.Second)
		chains, err := f.db.Chains(ctx, trustdb.ChainQuery{IA: iaNode})
		if err != nil || len(chains) != 1 {
			t.Fatalf("the store holds %d chains of the signer (%v), want the expired one",
				len(chains), err)
		}
		_, err = v.Verify(ctx, signedMsg)
		if err == nil {
			t.Fatal("a signature verified under an expired chain")
		}
		if want := "no chain in database can verify signature"; !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal = %q, want it to carry %q", err, want)
		}
	})
}

// TestEngineVerifyBoundAt checks the verification at a given time: a
// signature whose chain has expired since verifies at its signing time,
// though neither now nor at a time past the chain's expiry.
func TestEngineVerifyBoundAt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newEngineFixture(t)
		ctx := context.Background()
		signedMsg, err := f.engine.Sign(ctx, []byte("ping"))
		if err != nil {
			t.Fatal(err)
		}
		signedAt := time.Now()

		// A fake-time sleep in the bubble past the chain's expiry.
		time.Sleep(time.Until(f.chain[0].NotAfter) + time.Second)
		if _, err := f.engine.VerifyBound(ctx, iaNode, nil, signedMsg); err == nil {
			t.Error("a signature verified now under an expired chain")
		}
		if _, err := f.engine.VerifyBoundAt(ctx, iaNode, nil, signedMsg, signedAt); err != nil {
			t.Errorf("verifying at the signing time: %v", err)
		}
		if _, err := f.engine.VerifyBoundAt(ctx, iaNode, nil, signedMsg, time.Now()); err == nil {
			t.Error("a signature verified at a time past its chain's expiry")
		}
	})
}

// newOnboardedFixture is an engine fixture whose ISD has onboarding behind
// it: the successor TRC naming a second core, with its root, is pinned
// beside the base, and the node's chain still verifies against the
// successor's carried root.
func newOnboardedFixture(t *testing.T) *engineFixture {
	t.Helper()
	f := newEngineFixture(t)
	state := t.TempDir()
	votingKey, err := trust.LoadOrCreateVotingKey(state)
	if err != nil {
		t.Fatal(err)
	}
	votingCert, err := trust.LoadOrCreateVotingCert(state, joinerCoreIA, votingKey)
	if err != nil {
		t.Fatal(err)
	}
	issuerKeys, err := trust.LoadOrCreateIssuerKeys(state)
	if err != nil {
		t.Fatal(err)
	}
	rootCert, err := trust.LoadOrCreateRootCert(state, joinerCoreIA, issuerKeys.Root)
	if err != nil {
		t.Fatal(err)
	}
	pred := f.trc
	trc, err := trust.AssembleOnboarding(pred, joinerCoreIA, votingCert, rootCert)
	if err != nil {
		t.Fatal(err)
	}
	partial, err := trust.SignUpdate(trc,
		trust.KeyCert{Key: votingKey, Cert: votingCert},
		trust.KeyCert{Key: issuerKeys.Root, Cert: rootCert})
	if err != nil {
		t.Fatal(err)
	}
	sensitiveCert, err := trust.SignerCert(pred.TRC, cppki.Sensitive)
	if err != nil {
		t.Fatal(err)
	}
	completed, err := trust.CoSign(partial, f.keys.Sensitive, sensitiveCert)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.InsertTRC(context.Background(), completed); err != nil {
		t.Fatal(err)
	}
	return f
}

// TestEngineSignerCitesNewest checks that the signer cites the newest pinned
// TRC, not the base: a node that discovered the successor signs under its ID.
func TestEngineSignerCitesNewest(t *testing.T) {
	f := newOnboardedFixture(t)

	s, err := f.engine.Signer(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := cppki.TRCID{ISD: iaCore.ISD(), Base: 1, Serial: 2}
	if s.TRCID != want {
		t.Errorf("signer cites TRC %v, want the successor %v", s.TRCID, want)
	}
}

// TestEngineCoreASesReadNewest checks that the core lists read the newest
// pinned TRC: onboarding is where the enumeration becomes visible.
func TestEngineCoreASesReadNewest(t *testing.T) {
	f := newOnboardedFixture(t)

	cores, err := f.engine.CoreASes(iaCore.ISD())
	if err != nil {
		t.Fatal(err)
	}
	if len(cores) != 2 {
		t.Fatalf("core ASes = %v, want the founder and the on-boarded core", cores)
	}
	set := map[addr.IA]bool{}
	for _, ia := range cores {
		set[ia] = true
	}
	if !set[iaCore] || !set[joinerCoreIA] {
		t.Errorf("core ASes = %v, want %v and %v among them", cores, iaCore, joinerCoreIA)
	}
}

// TestEngineIssuerASes checks the issuer signal: the ASes a root certificate
// in the newest pinned TRC names as its subject — the founder and the
// on-boarded core, whose root the onboarding carried — and the founder
// signal: the founder alone, the holder of the sensitive voting
// certificate.
func TestEngineIssuerASes(t *testing.T) {
	f := newOnboardedFixture(t)

	issuers, err := f.engine.IssuerASes(iaCore.ISD())
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff([]addr.IA{iaCore, joinerCoreIA}, issuers, cmpopts.SortSlices(
		func(a, b addr.IA) bool { return a < b })); diff != "" {

		t.Errorf("issuer ASes (-want +got):\n%s", diff)
	}
	if founder, err := f.engine.FounderAS(iaCore.ISD()); err != nil || !founder.Equal(iaCore) {
		t.Errorf("founder AS = %v (%v), want %v", founder, err, iaCore)
	}

	// Without a pinned TRC there is no signal at all.
	fresh, err := bbolt.New(filepath.Join(t.TempDir(), "trust.db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fresh.Close() })
	engine := trust.NewEngine(iaNode, f.asKey, &trust.NetworkProvider{DB: fresh},
		trusttest.Unchecked{})
	if issuers, err := engine.IssuerASes(iaCore.ISD()); err != nil || len(issuers) != 0 {
		t.Errorf("issuer ASes without a pinned TRC = %v (%v), want none", issuers, err)
	}
	if founder, err := engine.FounderAS(iaCore.ISD()); err != nil || !founder.IsZero() {
		t.Errorf("founder AS without a pinned TRC = %v (%v), want none", founder, err)
	}
}

// insertCountingDB counts the chain inserts that reach the trust database
// beneath it.
type insertCountingDB struct {
	trustdb.DB
	inserts atomic.Int32
}

func (d *insertCountingDB) InsertChain(ctx context.Context, chain []*x509.Certificate) (bool, error) {
	d.inserts.Add(1)
	return d.DB.InsertChain(ctx, chain)
}

// TestEngineRecordsAPeersChain checks the engine's recording of a peer's
// chain: the chain lands in the trust database, and the same chain recorded
// again writes nothing.
func TestEngineRecordsAPeersChain(t *testing.T) {
	f := newEngineFixture(t)
	ctx := context.Background()
	fresh, err := bbolt.New(filepath.Join(t.TempDir(), "trust.db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fresh.Close() })
	db := &insertCountingDB{DB: fresh}
	engine := trust.NewEngine(iaCore, f.asKey, &trust.NetworkProvider{DB: db},
		trusttest.Unchecked{})

	engine.RecordChain(f.chain)
	engine.RecordChain(f.chain)
	if got := db.inserts.Load(); got != 1 {
		t.Errorf("chain inserts = %d, want the one", got)
	}
	recorded, err := fresh.Chains(ctx, trustdb.ChainQuery{IA: iaNode})
	if err != nil {
		t.Fatal(err)
	}
	if len(recorded) != 1 || !recorded[0][0].Equal(f.chain[0]) || !recorded[0][1].Equal(f.chain[1]) {
		t.Errorf("recorded chains = %d, want the peer's one", len(recorded))
	}
}

// judging is a membership double: it records the facts each decision read
// and what Present was asked, refuses every chain with refuse when it is
// set, and presents beside.
type judging struct {
	refuse error
	beside []*x509.Certificate

	mtx   sync.Mutex
	facts []membership.Facts
}

func (j *judging) Admit(_ context.Context, f membership.Facts) error {
	j.mtx.Lock()
	defer j.mtx.Unlock()
	j.facts = append(j.facts, f)
	return j.refuse
}

func (j *judging) Present(context.Context, []*x509.Certificate) ([]*x509.Certificate, error) {
	return j.beside, nil
}

// decided returns the facts of every decision so far.
func (j *judging) decided() []membership.Facts {
	j.mtx.Lock()
	defer j.mtx.Unlock()
	return slices.Clone(j.facts)
}

// TestEngineAcceptChainAsksTheMembership checks the handshake's decision: the
// membership decides the peer's chain at the handshake boundary with what
// the peer presented beside it, an admitted chain is recorded, and a refused
// one is not.
func TestEngineAcceptChainAsksTheMembership(t *testing.T) {
	f := newEngineFixture(t)
	presented := []*x509.Certificate{f.chain[0], f.chain[1]}
	for _, tc := range []struct {
		name     string
		refuse   error
		recorded int
	}{{"admitted", nil, 1}, {"refused", errors.New("refused"), 0}} {
		t.Run(tc.name, func(t *testing.T) {
			db, err := bbolt.New(filepath.Join(t.TempDir(), "trust.db"), nil)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = db.Close() })
			members := &judging{refuse: tc.refuse}
			engine := trust.NewEngine(iaCore, f.asKey, &trust.NetworkProvider{DB: db}, members)

			if err := engine.AcceptChain(f.chain, presented); (err != nil) != (tc.refuse != nil) {
				t.Errorf("AcceptChain = %v, want the membership's decision", err)
			}
			facts := members.decided()
			if len(facts) != 1 || facts[0].Boundary != membership.BoundaryHandshake ||
				!facts[0].Chain[0].Equal(f.chain[0]) || len(facts[0].Presented) != 2 {

				t.Errorf("the membership decided %+v, want the handshake's chain beside what "+
					"the peer presented", facts)
			}
			recorded, err := db.Chains(t.Context(), trustdb.ChainQuery{IA: iaNode})
			if err != nil {
				t.Fatal(err)
			}
			if len(recorded) != tc.recorded {
				t.Errorf("recorded %d chains, want %d", len(recorded), tc.recorded)
			}
		})
	}
}

// TestEngineBesideIsTheMembershipsPresent checks that the engine presents
// beside its chain what the membership presents.
func TestEngineBesideIsTheMembershipsPresent(t *testing.T) {
	f := newEngineFixture(t)
	engine := trust.NewEngine(iaNode, f.asKey, &trust.NetworkProvider{DB: f.db},
		&judging{beside: f.chain})
	got, err := engine.Beside(t.Context(), f.chain)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || !got[0].Equal(f.chain[0]) {
		t.Error("the engine presents another beside its chain than the membership")
	}
}
