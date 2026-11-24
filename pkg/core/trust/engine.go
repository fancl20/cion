package trust

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"log/slog"
	"net"
	"time"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/private/serrors"
	cryptopb "github.com/scionproto/scion/pkg/proto/crypto"
	"github.com/scionproto/scion/pkg/scrypto/cppki"
	"github.com/scionproto/scion/pkg/scrypto/signed"

	"github.com/fancl20/cion/pkg/libs/expiring"
	"github.com/fancl20/cion/pkg/modules/membership"
	"github.com/fancl20/cion/pkg/modules/trustdb"
)

// ChainRenewalThreshold is the remaining validity below which the enrollment
// loop re-enrolls: roughly one day, against the three-day ASValidity. A node
// crossing it still holds a valid chain while the renewal round trip runs.
const ChainRenewalThreshold = 24 * time.Hour

// RotationThreshold is the remaining validity below which a core's rotation
// watch rolls the trust material it holds: thirty days, the counterpart of
// the chain renewal threshold's one day against the three-day chain validity.
// Long enough to tolerate a month of failed casts, short enough that the
// successor's validity stays comfortable.
const RotationThreshold = 30 * 24 * time.Hour

// Engine composes the signer, verifier, and provider into the node's trust
// interface: it signs control-plane messages with a signer backed by the
// node's own chains, and verifies signatures against TRC-anchored chains
// resolved through the provider. Its verifications admit signers of the
// node's own ISD alone: no chain of another ISD anchors in the TRC the node
// pinned, so a signer claiming one is refused before the provider fetches
// that ISD's TRC.
type Engine struct {
	// IA is the node's ISD-AS.
	IA addr.IA
	// Key is the AS private key certifying the node's messages.
	Key crypto.Signer
	// Provider resolves the node's chains and TRCs; DB-first, network-backed
	// on the nodes that enroll.
	Provider Provider
	// Membership admits the chains peers present in the SCION-native
	// channel's handshakes once the TRC verified them, and names what the
	// node presents beside its own.
	Membership Membership

	// chains and notifies cache the verifiers' recently used chains and
	// deduplicate their TRC reports.
	chains   *expiring.Map[string, [][]*x509.Certificate]
	notifies *expiring.Map[string, struct{}]
	// recorded remembers the peers' chains recorded within
	// recordedChainTTL, by digest, so a handshake writes only a chain new
	// to the engine.
	recorded *expiring.Map[[sha256.Size]byte, struct{}]
}

// Membership is the membership module's seam the engine calls.
type Membership interface {
	// Admit decides a chain the TRC verified: nil admits it, an error
	// refuses it.
	Admit(ctx context.Context, facts membership.Facts) error
	// Present returns the certificates the node presents beside chain, its
	// own newest, empty when the chain stands alone.
	Present(ctx context.Context, chain []*x509.Certificate) ([]*x509.Certificate, error)
}

// recordedChainTTL is how long the engine remembers a peer's chain it
// recorded.
const recordedChainTTL = time.Hour

// NewEngine returns an engine for the node's IA, AS key, provider, and
// membership.
func NewEngine(ia addr.IA, key crypto.Signer, provider Provider, members Membership) *Engine {
	return &Engine{
		IA:         ia,
		Key:        key,
		Provider:   provider,
		Membership: members,
		chains:     expiring.New[string, [][]*x509.Certificate](),
		notifies:   expiring.New[string, struct{}](),
		recorded:   expiring.New[[sha256.Size]byte, struct{}](),
	}
}

// Signer returns a signer backed by the node's newest chain valid now: the
// algorithm is selected for the AS key, the TRC ID cites the newest TRC held
// locally, and validity and subject come from the chain.
func (e *Engine) Signer(ctx context.Context) (Signer, error) {
	now := time.Now()
	chains, err := e.Provider.GetChains(ctx, trustdb.ChainQuery{
		IA:       e.IA,
		Validity: cppki.Validity{NotBefore: now, NotAfter: now},
	})
	if err != nil {
		return Signer{}, serrors.Wrap("querying own chains", err)
	}
	if len(chains) == 0 {
		return Signer{}, serrors.New("no valid chain for signing; enrollment required",
			"isd_as", e.IA)
	}
	trc, err := e.newestTRC(ctx)
	if err != nil {
		return Signer{}, err
	}
	algorithm, err := signed.SelectSignatureAlgorithm(e.Key.Public())
	if err != nil {
		return Signer{}, serrors.Wrap("selecting signature algorithm", err)
	}
	candidates := make([]Signer, 0, len(chains))
	for _, chain := range chains {
		candidates = append(candidates, Signer{
			PrivateKey:    e.Key,
			Algorithm:     algorithm,
			IA:            e.IA,
			Subject:       chain[0].Subject,
			Chain:         chain,
			SubjectKeyID:  chain[0].SubjectKeyId,
			Expiration:    chain[0].NotAfter,
			TRCID:         trc.TRC.ID,
			ChainValidity: cppki.Validity{NotBefore: chain[0].NotBefore, NotAfter: chain[0].NotAfter},
		})
	}
	return LastExpiring(candidates, cppki.Validity{NotBefore: now, NotAfter: now})
}

// Sign signs the message with the associated data using the current signer
// (control plane draft, Section 2.2.2.6).
func (e *Engine) Sign(
	ctx context.Context,
	msg []byte,
	associatedData ...[]byte,
) (*cryptopb.SignedMessage, error) {

	s, err := e.Signer(ctx)
	if err != nil {
		return nil, err
	}
	return s.Sign(ctx, msg, associatedData...)
}

// Verify verifies the signed message against chains resolved through the
// engine's provider, with the engine's certificate cache.
func (e *Engine) Verify(
	ctx context.Context,
	signedMsg *cryptopb.SignedMessage,
	associatedData ...[]byte,
) (*signed.Message, error) {

	v := Verifier{Engine: e.Provider, chains: e.chains, notifies: e.notifies,
		BoundISD: e.IA.ISD()}
	return v.Verify(ctx, signedMsg, associatedData...)
}

// VerifyBound verifies the signed message with the signer bound to ia: a
// signature whose verification key names another ISD-AS fails with the
// mismatch named. The signed bytes of a beacon's AS entry claim the entry's
// own ISD-AS; this form reads the claim back to the signer and refuses the
// difference. Missing material is asked of server — the message's sender,
// which holds what verifies it — before the provider's own source once the
// node has pinned its ISD's TRC, and of the provider's own source alone
// before that or with a nil server.
func (e *Engine) VerifyBound(
	ctx context.Context,
	ia addr.IA,
	server net.Addr,
	signedMsg *cryptopb.SignedMessage,
	associatedData ...[]byte,
) (*signed.Message, error) {

	v := Verifier{Engine: e.Provider, chains: e.chains, notifies: e.notifies,
		BoundIA: ia, BoundISD: e.IA.ISD(), BoundServer: server}
	return v.Verify(ctx, signedMsg, associatedData...)
}

// VerifyBoundAt verifies the signed message as VerifyBound does, against a
// chain of the signer valid at the given time rather than now, anchored by
// the TRCs active now: a message whose acceptance must not depend on the
// verifier's clock verifies at the time its signer signed it.
func (e *Engine) VerifyBoundAt(
	ctx context.Context,
	ia addr.IA,
	server net.Addr,
	signedMsg *cryptopb.SignedMessage,
	at time.Time,
	associatedData ...[]byte,
) (*signed.Message, error) {

	v := Verifier{Engine: e.Provider, notifies: e.notifies,
		BoundIA: ia, BoundISD: e.IA.ISD(), BoundServer: server, At: at}
	return v.Verify(ctx, signedMsg, associatedData...)
}

// Chain returns the node's anchored chain, for the SCION-native TLS
// channel's certificates: the newest of its chains valid now that verifies
// against its anchor pool, so a chain whose root left the TRC gives way to
// another, the membership the founder issued among them. It reads local
// state only: a TLS handshake must not spawn trust fetches, and an
// un-enrolled node simply has none.
func (e *Engine) Chain(ctx context.Context) ([]*x509.Certificate, error) {
	now := time.Now()
	q := trustdb.ChainQuery{IA: e.IA, Validity: cppki.Validity{NotBefore: now, NotAfter: now}}
	db, ok := e.Provider.(DBProvider)
	if !ok {
		chains, err := e.Provider.GetChains(ctx, q)
		if err != nil {
			return nil, serrors.Wrap("querying own chains", err)
		}
		return newest(chains, now)
	}
	chains, err := db.LocalChains(ctx, q)
	if err != nil {
		return nil, serrors.Wrap("querying own chains", err)
	}
	pool, err := e.AnchorPool()
	if err != nil {
		return nil, serrors.Wrap("reading the anchor pool", err)
	}
	verified, _ := verifiedChains(chains, cppki.VerifyOptions{TRC: pool, CurrentTime: now})
	return newest(verified, now)
}

// Beside returns the certificates the node presents beside chain, its own
// newest, in the SCION-native channel's handshakes: what its membership
// adds, empty when the chain stands alone.
func (e *Engine) Beside(ctx context.Context, chain []*x509.Certificate) ([]*x509.Certificate, error) {
	return e.Membership.Present(ctx, chain)
}

// AcceptChain decides a peer's chain once it verified against the anchor
// pool, presented carrying what the peer presented beside it: the
// membership admits it on local state alone, and an admitted chain is
// recorded.
func (e *Engine) AcceptChain(chain, presented []*x509.Certificate) error {
	if err := e.Membership.Admit(context.Background(), membership.Facts{
		Boundary:  membership.BoundaryHandshake,
		Chain:     chain,
		Presented: presented,
	}); err != nil {
		return err
	}
	e.RecordChain(chain)
	return nil
}

// BaseTRC returns the ISD's base TRC as pinned in the provider, without
// fetching it over the network. The zero TRC means the node has not pinned
// the TRC yet.
func (e *Engine) BaseTRC() (cppki.SignedTRC, error) {
	db, ok := e.Provider.(DBProvider)
	if !ok {
		return cppki.SignedTRC{}, serrors.New("provider holds no local database")
	}
	return db.LocalTRC(cppki.TRCID{ISD: e.IA.ISD(), Base: 1, Serial: 1})
}

// AnchorPool returns the active TRCs that anchor chain verification, as
// activePool reads them: the newest pinned TRC and, inside its grace period,
// its predecessor. Local state only, like BaseTRC: a TLS handshake must not
// spawn trust fetches. An empty pool means the node has not pinned the TRC
// yet.
func (e *Engine) AnchorPool() ([]*cppki.TRC, error) {
	db, ok := e.Provider.(DBProvider)
	if !ok {
		return nil, serrors.New("provider holds no local database")
	}
	newest, err := db.LocalTRC(NewestTRCID(e.IA.ISD()))
	if err != nil {
		return nil, err
	}
	if newest.IsZero() {
		return nil, nil
	}
	return activePool(newest, db.LocalTRC)
}

// DBProvider is implemented by providers that hold a local trust database.
type DBProvider interface {
	LocalTRC(id cppki.TRCID) (cppki.SignedTRC, error)
	LocalChains(ctx context.Context, q trustdb.ChainQuery) ([][]*x509.Certificate, error)
	// StoreChain stores a chain in the local database.
	StoreChain(ctx context.Context, chain []*x509.Certificate) error
}

// RecordChain stores the chain a peer presented in a handshake, once the
// handshake accepted it, in the trust database, as the provider stores a
// chain it fetched: a later verification of the peer's signed messages
// finds it there, and the founder's database comes to hold the current
// chain of every node that talks to it, whichever core issued it. A chain
// recorded within recordedChainTTL is not written again. A failed store is
// logged: the chain verified, and recording it is a cache.
func (e *Engine) RecordChain(chain []*x509.Certificate) {
	db, ok := e.Provider.(DBProvider)
	if !ok {
		return
	}
	digest := sha256.New()
	for _, cert := range chain {
		digest.Write(cert.Raw)
	}
	var key [sha256.Size]byte
	digest.Sum(key[:0])
	if _, ok := e.recorded.Get(key); ok {
		return
	}
	if err := db.StoreChain(context.Background(), chain); err != nil {
		slog.Warn("Recording a peer's chain", "subject", chain[0].Subject, "err", err)
		return
	}
	e.recorded.Set(key, struct{}{}, time.Now().Add(recordedChainTTL))
}

// newestTRC resolves the ISD's newest TRC through the provider: the newest
// pinned one, fetched when nothing is pinned at all.
func (e *Engine) newestTRC(ctx context.Context) (cppki.SignedTRC, error) {
	trc, err := e.Provider.GetSignedTRC(ctx, NewestTRCID(e.IA.ISD()))
	if err != nil {
		return cppki.SignedTRC{}, serrors.Wrap("resolving newest TRC", err)
	}
	if trc.IsZero() {
		return cppki.SignedTRC{}, serrors.New("no TRC of the ISD is available", "isd", e.IA.ISD())
	}
	return trc, nil
}

// newestLocalTRC returns the newest TRC pinned in the provider, without
// fetching over the network. The zero TRC means none is pinned.
func (e *Engine) newestLocalTRC() (cppki.SignedTRC, error) {
	db, ok := e.Provider.(DBProvider)
	if !ok {
		return cppki.SignedTRC{}, serrors.New("provider holds no local database")
	}
	return db.LocalTRC(NewestTRCID(e.IA.ISD()))
}

// CoreASes returns the core ASes of the given ISD named by the newest pinned
// TRC, with the ISD substituted. An empty result means the TRC is not pinned.
func (e *Engine) CoreASes(isd addr.ISD) ([]addr.IA, error) {
	trc, err := e.newestLocalTRC()
	if err != nil {
		return nil, err
	}
	if trc.IsZero() {
		return nil, nil
	}
	cores := make([]addr.IA, 0, len(trc.TRC.CoreASes))
	for _, as := range trc.TRC.CoreASes {
		cores = append(cores, addr.MustIAFrom(isd, as))
	}
	return cores, nil
}

// IssuerASes returns the ASes of the given ISD a root certificate in the
// newest pinned TRC names as its subject — exactly the nodes that can serve
// a chain renewal, the signal renewal's issuer routes select by. An empty
// result means the TRC is not pinned.
func (e *Engine) IssuerASes(isd addr.ISD) ([]addr.IA, error) {
	trc, err := e.newestLocalTRC()
	if err != nil {
		return nil, err
	}
	if trc.IsZero() {
		return nil, nil
	}
	roots, err := trc.TRC.RootCerts()
	if err != nil {
		return nil, err
	}
	issuers := make([]addr.IA, 0, len(roots))
	for _, root := range roots {
		ia, err := cppki.ExtractIA(root.Subject)
		if err != nil {
			return nil, serrors.Wrap("extracting the root certificate's ISD-AS", err)
		}
		issuers = append(issuers, addr.MustIAFrom(isd, ia.AS()))
	}
	return issuers, nil
}

// FounderAS returns the founding core of the given ISD: the AS the newest
// pinned TRC's sensitive voting certificate names as its subject, the one
// core that serves first issuance and decides TRC submissions. Zero means
// the TRC is not pinned.
func (e *Engine) FounderAS(isd addr.ISD) (addr.IA, error) {
	trc, err := e.newestLocalTRC()
	if err != nil {
		return 0, err
	}
	if trc.IsZero() {
		return 0, nil
	}
	sensitive, err := SignerCert(trc.TRC, cppki.Sensitive)
	if err != nil {
		return 0, err
	}
	ia, err := cppki.ExtractIA(sensitive.Subject)
	if err != nil {
		return 0, serrors.Wrap("extracting the sensitive voting certificate's ISD-AS", err)
	}
	return addr.MustIAFrom(isd, ia.AS()), nil
}

// NewestChain returns the chain for ia with the latest expiration among the
// chains valid at now, or nil when none is valid.
func NewestChain(
	ctx context.Context,
	db trustdb.DB,
	ia addr.IA,
	now time.Time,
) ([]*x509.Certificate, error) {

	chains, err := db.Chains(ctx, trustdb.ChainQuery{
		IA:       ia,
		Validity: cppki.Validity{NotBefore: now, NotAfter: now},
	})
	if err != nil {
		return nil, fmt.Errorf("querying chains: %w", err)
	}
	return newest(chains, now)
}

// AnchoredChain returns the chain for ia with the latest expiration among the
// chains valid at now that verify against the anchor pool pinned in the DB,
// or nil when none does: the chain a node presents and rests its renewals
// on, which passes over a chain whose root left the TRC.
func AnchoredChain(
	ctx context.Context,
	db trustdb.DB,
	ia addr.IA,
	now time.Time,
) ([]*x509.Certificate, error) {

	chains, err := db.Chains(ctx, trustdb.ChainQuery{
		IA:       ia,
		Validity: cppki.Validity{NotBefore: now, NotAfter: now},
	})
	if err != nil {
		return nil, fmt.Errorf("querying chains: %w", err)
	}
	pool, err := PinnedPool(ctx, db, ia.ISD())
	if err != nil {
		return nil, err
	}
	verified, _ := verifiedChains(chains, cppki.VerifyOptions{TRC: pool, CurrentTime: now})
	return newest(verified, now)
}

// newest picks the valid chain with the latest expiration.
func newest(chains [][]*x509.Certificate, now time.Time) ([]*x509.Certificate, error) {
	var best []*x509.Certificate
	for _, chain := range chains {
		if best == nil || chain[0].NotAfter.After(best[0].NotAfter) {
			best = chain
		}
	}
	return best, nil
}
