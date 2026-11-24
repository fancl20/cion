package trust

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"net"
	"testing"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/scrypto/cppki"

	"github.com/fancl20/cion/pkg/modules/trustdb"
)

// fakeRemote serves trust material from memory and counts fetches.
type fakeRemote struct {
	trc    cppki.SignedTRC
	chains [][]*x509.Certificate
	issuer *Issuer
	// byID serves the TRCs an update chain asks for by exact ID; trc serves
	// every other ask, the numbers-less one among them.
	byID map[cppki.TRCID]cppki.SignedTRC

	trcFetches    int
	chainFetches  int
	renewalReqs   int
	failFollowing bool
	// trcErr fails every TRC fetch, the chain requests still answered.
	trcErr error
}

func (r *fakeRemote) TRC(ctx context.Context, id cppki.TRCID) (cppki.SignedTRC, error) {
	r.trcFetches++
	if r.failFollowing {
		return cppki.SignedTRC{}, errors.New("remote gone")
	}
	if r.trcErr != nil {
		return cppki.SignedTRC{}, r.trcErr
	}
	if trc, ok := r.byID[id]; ok {
		return trc, nil
	}
	return r.trc, nil
}

func (r *fakeRemote) Chains(ctx context.Context, q trustdb.ChainQuery) ([][]*x509.Certificate, error) {
	r.chainFetches++
	if r.failFollowing {
		return nil, errors.New("remote gone")
	}
	return r.chains, nil
}

func (r *fakeRemote) RenewChain(ctx context.Context, csr *x509.CertificateRequest,
	key crypto.Signer, _ []*x509.Certificate) ([]*x509.Certificate, error) {

	r.renewalReqs++
	if r.failFollowing {
		return nil, errors.New("remote gone")
	}
	return r.issuer.IssueChain(csr)
}

func newFakeRemote(t *testing.T) *fakeRemote {
	t.Helper()
	f := newGenesisFixture(t)
	issuer, err := NewIssuer(coreIA, f.keys.IssuerKeys, f.trc)
	if err != nil {
		t.Fatal(err)
	}
	return &fakeRemote{trc: f.trc, issuer: issuer}
}

// TestNetworkProviderFetchesOnMiss checks the DB-first behavior: a miss goes
// to the remote, verifies, and caches the result in the DB.
func TestNetworkProviderFetchesOnMiss(t *testing.T) {
	remote := newFakeRemote(t)
	db := newTestDB(t)
	provider := &NetworkProvider{DB: db, Remote: remote}

	trc, err := provider.GetSignedTRC(context.Background(), remote.trc.TRC.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := trc.Verify(nil); err != nil {
		t.Fatalf("fetched TRC does not verify: %v", err)
	}
	if remote.trcFetches != 1 {
		t.Fatalf("TRC fetches = %d, want 1", remote.trcFetches)
	}
	// Now served from the DB, even with the remote gone.
	remote.failFollowing = true
	if _, err := provider.GetSignedTRC(context.Background(), remote.trc.TRC.ID); err != nil {
		t.Fatalf("cached TRC not served from DB: %v", err)
	}
	if remote.trcFetches != 1 {
		t.Errorf("TRC fetches after cache = %d, want 1", remote.trcFetches)
	}
}

// TestGetChainsVerifiesStoredChains checks that the database answers only
// with chains the anchor pool verifies: a stored chain no pinned TRC anchors
// is passed over — none answered without a Remote, the Remote's chain
// fetched and cached with one — and the cached chain answers once the Remote
// is gone.
func TestGetChainsVerifiesStoredChains(t *testing.T) {
	ctx := context.Background()
	remote := newFakeRemote(t)
	db := newTestDB(t)
	if _, err := db.InsertTRC(ctx, remote.trc); err != nil {
		t.Fatal(err)
	}
	csr, err := CreateCSR(nodeIA, newTestASKey(t))
	if err != nil {
		t.Fatal(err)
	}
	// Issued with a DIFFERENT core's keys, so the stored chain does not
	// verify against the pinned TRC.
	other := newGenesisFixture(t)
	otherIssuer, err := NewIssuer(coreIA, other.keys.IssuerKeys, other.trc)
	if err != nil {
		t.Fatal(err)
	}
	unanchored, err := otherIssuer.IssueChain(csr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.InsertChain(ctx, unanchored); err != nil {
		t.Fatal(err)
	}
	q := trustdb.ChainQuery{IA: nodeIA}

	local := &NetworkProvider{DB: db}
	if chains, err := local.GetChains(ctx, q); err != nil || len(chains) != 0 {
		t.Fatalf("local-only chains = %d (%v), want none: the stored chain is unanchored",
			len(chains), err)
	}

	anchored, err := remote.issuer.IssueChain(csr)
	if err != nil {
		t.Fatal(err)
	}
	remote.chains = [][]*x509.Certificate{anchored}
	provider := &NetworkProvider{DB: db, Remote: remote}
	isAnchored := func(chains [][]*x509.Certificate) bool {
		return len(chains) == 1 && bytes.Equal(chains[0][0].Raw, anchored[0].Raw)
	}
	chains, err := provider.GetChains(ctx, q)
	if err != nil {
		t.Fatal(err)
	}
	if !isAnchored(chains) || remote.chainFetches != 1 {
		t.Fatalf("chains = %d after %d remote fetches, want the anchored chain after 1",
			len(chains), remote.chainFetches)
	}

	remote.failFollowing = true
	if chains, err := provider.GetChains(ctx, q); err != nil || !isAnchored(chains) {
		t.Errorf("cached chains = %d (%v), want the anchored chain from the DB",
			len(chains), err)
	}
}

// TestNetworkProviderAnchorsAtTheRemote checks the node's first pin: while the
// ISD has nothing pinned, the TRC a notification or a chain lookup needs
// comes from the Remote alone, whatever server a Server option names, so the
// base the server mints never becomes the anchor.
func TestNetworkProviderAnchorsAtTheRemote(t *testing.T) {
	ctx := context.Background()
	remote := newFakeRemote(t)
	minted := newGenesisFixture(t).trc
	server := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 30252}
	for name, ask := range map[string]func(*NetworkProvider) error{
		"notification": func(p *NetworkProvider) error {
			return p.NotifyTRC(ctx, remote.trc.TRC.ID, Server(server))
		},
		"chain lookup": func(p *NetworkProvider) error {
			_, err := p.GetChains(ctx, trustdb.ChainQuery{IA: nodeIA}, Server(server))
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			sender := &fakeRemote{trc: minted}
			db := newTestDB(t)
			provider := &NetworkProvider{DB: db, Remote: remote,
				Peer: func(net.Addr) Fetcher { return sender }}
			if err := ask(provider); err != nil {
				t.Fatal(err)
			}
			if sender.trcFetches != 0 || sender.chainFetches != 0 {
				t.Errorf("a lookup begun before the pin asked the server for %d TRCs and %d chains, want none",
					sender.trcFetches, sender.chainFetches)
			}
			if pinned, err := db.SignedTRC(ctx, NewestTRCID(nodeIA.ISD())); err != nil ||
				!bytes.Equal(pinned.Raw, remote.trc.Raw) {

				t.Errorf("pinned %v (%v), want the remote's base", pinned.TRC.ID, err)
			}
		})
	}
}

// TestNetworkProviderAsksTheServer checks the Server option once the ISD is
// pinned: a miss goes first to the fetcher Peer returns for that server — the
// TRC and the chain alike, each verified and cached — and the Remote is not
// asked; a chain the server returns that no pinned TRC anchors is refused,
// never cached; a server that cannot answer leaves the miss to the Remote;
// without a server, the Remote answers.
func TestNetworkProviderAsksTheServer(t *testing.T) {
	ctx := context.Background()
	f := newCastFixture(t)
	base, _, successor := f.successor(t)
	issuer, err := NewIssuer(coreIA, f.founder.keys.IssuerKeys, base)
	if err != nil {
		t.Fatal(err)
	}
	remote := &fakeRemote{trc: base, issuer: issuer}
	sender := &fakeRemote{trc: base, issuer: issuer,
		byID: map[cppki.TRCID]cppki.SignedTRC{successor.TRC.ID: successor}}
	db := newTestDB(t)
	if _, err := db.InsertTRC(ctx, base); err != nil {
		t.Fatal(err)
	}
	server := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 30252}
	var asked []net.Addr
	provider := &NetworkProvider{DB: db, Remote: remote, Peer: func(s net.Addr) Fetcher {
		asked = append(asked, s)
		return sender
	}}

	if _, err := provider.GetSignedTRC(ctx, successor.TRC.ID, Server(server)); err != nil {
		t.Fatal(err)
	}
	if sender.trcFetches != 1 || remote.trcFetches != 0 {
		t.Fatalf("TRC fetches: %d from the server, %d from the remote; want 1 and 0",
			sender.trcFetches, remote.trcFetches)
	}

	issue := func(ia addr.IA, issuer *Issuer) []*x509.Certificate {
		t.Helper()
		csr, err := CreateCSR(ia, newTestASKey(t))
		if err != nil {
			t.Fatal(err)
		}
		chain, err := issuer.IssueChain(csr)
		if err != nil {
			t.Fatal(err)
		}
		return chain
	}
	anchored := issue(nodeIA, remote.issuer)
	sender.chains = [][]*x509.Certificate{anchored}
	q := trustdb.ChainQuery{IA: nodeIA}
	chains, err := provider.GetChains(ctx, q, Server(server))
	if err != nil {
		t.Fatal(err)
	}
	if len(chains) != 1 || !bytes.Equal(chains[0][0].Raw, anchored[0].Raw) {
		t.Fatalf("chains = %d, want the server's anchored chain", len(chains))
	}
	if sender.chainFetches != 1 || remote.chainFetches != 0 {
		t.Fatalf("chain fetches: %d from the server, %d from the remote; want 1 and 0",
			sender.chainFetches, remote.chainFetches)
	}
	if stored, err := db.Chains(ctx, q); err != nil || len(stored) != 1 {
		t.Fatalf("stored chains = %d (%v), want the fetched chain cached", len(stored), err)
	}

	// Issued under another genesis, so no pinned TRC anchors it.
	other := newGenesisFixture(t)
	otherIssuer, err := NewIssuer(coreIA, other.keys.IssuerKeys, other.trc)
	if err != nil {
		t.Fatal(err)
	}
	foreignIA := addr.MustIAFrom(20, 0xff0000000003)
	sender.chains = [][]*x509.Certificate{issue(foreignIA, otherIssuer)}
	foreign := trustdb.ChainQuery{IA: foreignIA}
	if chains, err := provider.GetChains(ctx, foreign, Server(server)); err != nil || len(chains) != 0 {
		t.Fatalf("chains = %d (%v), want the unanchored chain refused", len(chains), err)
	}
	if stored, err := db.Chains(ctx, foreign); err != nil || len(stored) != 0 {
		t.Fatalf("stored chains = %d (%v), want the unanchored chain left out", len(stored), err)
	}
	for _, s := range asked {
		if s != net.Addr(server) {
			t.Errorf("Peer asked for %v, want the named server %v", s, server)
		}
	}

	// A server that cannot answer — a node not yet enrolled, refused by the
	// sender's channel — leaves the miss to the Remote.
	sender.failFollowing = true
	fallbackIA := addr.MustIAFrom(20, 0xff0000000005)
	remote.chains = [][]*x509.Certificate{issue(fallbackIA, remote.issuer)}
	if chains, err := provider.GetChains(ctx, trustdb.ChainQuery{IA: fallbackIA},
		Server(server)); err != nil || len(chains) != 1 {

		t.Fatalf("chains = %d (%v), want the remote's chain once the server failed",
			len(chains), err)
	}
	if sender.chainFetches != 3 || remote.chainFetches != 1 {
		t.Fatalf("chain fetches: %d from the server, %d from the remote; want 3 and 1",
			sender.chainFetches, remote.chainFetches)
	}

	remoteIA := addr.MustIAFrom(20, 0xff0000000004)
	remote.chains = [][]*x509.Certificate{issue(remoteIA, remote.issuer)}
	if chains, err := provider.GetChains(ctx, trustdb.ChainQuery{IA: remoteIA}); err != nil ||
		len(chains) != 1 {

		t.Fatalf("chains = %d (%v), want the remote's chain without a server", len(chains), err)
	}
	if sender.chainFetches != 3 || remote.chainFetches != 2 {
		t.Errorf("chain fetches: %d from the server, %d from the remote; want 3 and 2",
			sender.chainFetches, remote.chainFetches)
	}
}

// TestRenewChain checks the renewal round trip against a fake remote: the
// chain request, the TRC pull, verification, and storage.
func TestRenewChain(t *testing.T) {
	remote := newFakeRemote(t)
	db := newTestDB(t)
	key := newTestASKey(t)

	chain, err := RenewChain(context.Background(), db, remote, nodeIA, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(chain) != 2 {
		t.Fatalf("chain length = %d, want 2", len(chain))
	}
	if remote.trcFetches != 1 || remote.renewalReqs != 1 {
		t.Fatalf("fetches = (trc %d, renewal %d), want (1, 1)",
			remote.trcFetches, remote.renewalReqs)
	}

	// The TRC and chain are in the DB.
	trc, err := db.SignedTRC(context.Background(), remote.trc.TRC.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := trc.Verify(nil); err != nil {
		t.Errorf("stored TRC does not verify: %v", err)
	}
	chains, err := db.Chains(context.Background(), trustdb.ChainQuery{IA: nodeIA})
	if err != nil {
		t.Fatal(err)
	}
	if len(chains) != 1 {
		t.Fatalf("stored chains = %d, want 1", len(chains))
	}
}

// TestRenewChainPullsBeforeItAsks checks the renewal's order: the TRC pull
// precedes the chain request, so a pull that fails, as one the attempt's
// deadline cuts, fails the renewal before the core issues a chain the node
// would throw away.
func TestRenewChainPullsBeforeItAsks(t *testing.T) {
	remote := newFakeRemote(t)
	remote.trcErr = context.DeadlineExceeded

	_, err := RenewChain(context.Background(), newTestDB(t), remote, nodeIA, newTestASKey(t), nil)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("renewal error = %v, want the pull's", err)
	}
	if remote.renewalReqs != 0 {
		t.Errorf("the core was asked for a chain %d times before the pull succeeded, want never",
			remote.renewalReqs)
	}
}

// TestRenewChainRejectsUnanchoredChain checks that a chain the fake
// remote's TRC does not anchor is refused: "stale or mismatched trust
// material is refused".
func TestRenewChainRejectsUnanchoredChain(t *testing.T) {
	remote := newFakeRemote(t)
	db := newTestDB(t)

	// Issue with a DIFFERENT core's keys, so the chain does not verify
	// against the served TRC.
	other := newGenesisFixture(t)
	otherIssuer, err := NewIssuer(coreIA, other.keys.IssuerKeys, other.trc)
	if err != nil {
		t.Fatal(err)
	}
	remote.issuer = otherIssuer

	if _, err := RenewChain(context.Background(), db, remote, nodeIA, newTestASKey(t), nil); err == nil {
		t.Error("renewal with unanchored chain succeeded, want rejection")
	}
	// The bogus chain must not be stored.
	chains, err := db.Chains(context.Background(), trustdb.ChainQuery{IA: nodeIA})
	if err != nil {
		t.Fatal(err)
	}
	if len(chains) != 0 {
		t.Errorf("stored chains = %d, want 0", len(chains))
	}
}

// TestRenewChainPullsTheNewestTRC checks the renewal's pull: a node holding
// only the base renews from a founder that rolled its root since, and the
// chain issued under the fresh root verifies against the successor the
// renewal pulled and pinned.
func TestRenewChainPullsTheNewestTRC(t *testing.T) {
	ctx := context.Background()
	f := newGenesisFixture(t)
	issuer, err := NewIssuer(coreIA, f.keys.IssuerKeys, f.trc)
	if err != nil {
		t.Fatal(err)
	}
	fresh, completed, err := RotateCoreKeys(ctx, f.db, f.dir, coreIA, f.trc)
	if err != nil {
		t.Fatal(err)
	}
	if err := issuer.Rekey(fresh.IssuerKeys, completed); err != nil {
		t.Fatal(err)
	}
	remote := &fakeRemote{trc: completed, issuer: issuer, byID: map[cppki.TRCID]cppki.SignedTRC{
		f.trc.TRC.ID: f.trc, completed.TRC.ID: completed,
	}}
	db := newTestDB(t)
	if _, err := db.InsertTRC(ctx, f.trc); err != nil {
		t.Fatal(err)
	}

	chain, err := RenewChain(ctx, db, remote, nodeIA, newTestASKey(t), nil)
	if err != nil {
		t.Fatalf("renewing under the fresh root: %v", err)
	}
	if err := cppki.VerifyChain(chain, cppki.VerifyOptions{
		TRC: []*cppki.TRC{&completed.TRC},
	}); err != nil {
		t.Errorf("the renewed chain does not verify against the successor: %v", err)
	}
	if pinned, err := db.SignedTRC(ctx, completed.TRC.ID); err != nil ||
		!bytes.Equal(pinned.Raw, completed.Raw) {
		t.Errorf("the renewal did not pin the successor it pulled (%v)", err)
	}
}

// TestRenewChainRefusesAForeignNewestTRC checks the pull's ISD check: a
// remote answering the numbers-less ask with another ISD's TRC fails the
// renewal, which stores no chain and pins nothing, where verification alone
// would pin a base TRC, which vouches for itself.
func TestRenewChainRefusesAForeignNewestTRC(t *testing.T) {
	ctx := context.Background()
	remote := newFakeRemote(t)
	db := newTestDB(t)
	if _, err := db.InsertTRC(ctx, remote.trc); err != nil {
		t.Fatal(err)
	}
	foreign, err := Genesis(ctx, newTestDB(t), addr.MustIAFrom(21, coreIA.AS()),
		newTestCoreKeys(t, t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	remote.trc = foreign

	if _, err := RenewChain(ctx, db, remote, nodeIA, newTestASKey(t), nil); err == nil {
		t.Error("the renewal succeeded on another ISD's newest TRC, want refusal")
	}
	if pinned, err := db.SignedTRC(ctx, foreign.TRC.ID); err != nil || !pinned.IsZero() {
		t.Errorf("the foreign TRC pinned (%v)", err)
	}
	chains, err := db.Chains(ctx, trustdb.ChainQuery{IA: nodeIA})
	if err != nil {
		t.Fatal(err)
	}
	if len(chains) != 0 {
		t.Errorf("stored chains = %d, want 0", len(chains))
	}
}

// newSuccessorFixture is a fake remote of a founder that onboards a joiner:
// the base TRC served numbers-less, both TRCs served by exact ID. The
// fixture's founder keys cast whatever else the test forges.
func newSuccessorFixture(
	t *testing.T,
) (f *castFixture, base, successor cppki.SignedTRC, remote *fakeRemote) {

	t.Helper()
	f = newCastFixture(t)
	base, _, successor = f.successor(t)
	remote = newFakeRemote(t)
	remote.trc = base
	remote.byID = map[cppki.TRCID]cppki.SignedTRC{
		base.TRC.ID: base, successor.TRC.ID: successor,
	}
	return f, base, successor, remote
}

// TestFetchTRCVerifiesUpdate checks the predecessor-aware fetch: a successor
// verifies against its pinned predecessor and pins; a node holding only the
// base chains its way to it, fetching the missing predecessor first.
func TestFetchTRCVerifiesUpdate(t *testing.T) {
	_, base, successor, remote := newSuccessorFixture(t)

	t.Run("predecessor pinned", func(t *testing.T) {
		db := newTestDB(t)
		if _, err := db.InsertTRC(context.Background(), base); err != nil {
			t.Fatal(err)
		}
		provider := &NetworkProvider{DB: db, Remote: remote}
		got, err := provider.GetSignedTRC(context.Background(), successor.TRC.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.TRC.ID != successor.TRC.ID {
			t.Errorf("fetched TRC = %v, want %v", got.TRC.ID, successor.TRC.ID)
		}
		if pinned, err := db.SignedTRC(context.Background(), successor.TRC.ID); err != nil ||
			!bytes.Equal(pinned.Raw, successor.Raw) {
			t.Errorf("the verified successor did not pin: %v (%v)", pinned.TRC.ID, err)
		}
	})

	t.Run("chains from the base alone", func(t *testing.T) {
		db := newTestDB(t)
		provider := &NetworkProvider{DB: db, Remote: remote}
		if _, err := provider.GetSignedTRC(context.Background(), successor.TRC.ID); err != nil {
			t.Fatal(err)
		}
		for _, id := range []cppki.TRCID{base.TRC.ID, successor.TRC.ID} {
			if pinned, err := db.SignedTRC(context.Background(), id); err != nil || pinned.IsZero() {
				t.Errorf("TRC %v did not pin along the chain (%v)", id, err)
			}
		}
	})

	t.Run("base verifies as the base", func(t *testing.T) {
		db := newTestDB(t)
		provider := &NetworkProvider{DB: db, Remote: remote}
		if _, err := provider.GetSignedTRC(context.Background(), base.TRC.ID); err != nil {
			t.Fatalf("the base TRC no longer fetches: %v", err)
		}
	})
}

// TestFetchTRCRefusesForgeries checks the rules the fail-closed posture
// exists for: a serial that does not increment, a missing proof of
// possession, and a tampered payload pin nowhere.
func TestFetchTRCRefusesForgeries(t *testing.T) {
	f, base, successor, _ := newSuccessorFixture(t)

	forgeries := map[string]cppki.SignedTRC{}
	// A serial that jumps two: signed raw over both keys, for the assembly
	// itself refuses to build what the increment does not allow.
	jump, err := AssembleOnboarding(base, joinerIA, f.joiner.voting.Cert, f.joiner.root.Cert)
	if err != nil {
		t.Fatal(err)
	}
	jump.ID.Serial = successor.TRC.ID.Serial + 1
	sensitiveCert, err := signerCert(base.TRC, cppki.Sensitive)
	if err != nil {
		t.Fatal(err)
	}
	if forged, err := signTRCPayload(jump,
		[]*x509.Certificate{f.joiner.voting.Cert, sensitiveCert},
		[]crypto.Signer{f.joiner.voting.Key, f.founder.keys.Sensitive}); err == nil {
		forgeries["serial that does not increment"] = forged
	}
	// A missing proof of possession: the founder's vote alone, raw-signed
	// over the assembled payload.
	assembly, err := AssembleOnboarding(base, joinerIA, f.joiner.voting.Cert, f.joiner.root.Cert)
	if err != nil {
		t.Fatal(err)
	}
	voteOnly, err := signTRCPayload(assembly,
		[]*x509.Certificate{sensitiveCert}, []crypto.Signer{f.founder.keys.Sensitive})
	if err != nil {
		t.Fatal(err)
	}
	forgeries["missing proof of possession"] = voteOnly
	// A tampered payload: the successor's description rewritten and the
	// artifact re-encoded, its signatures left over the original bytes.
	rewritten := successor.TRC
	rewritten.Description = "a forged description"
	reencoded, err := (&cppki.SignedTRC{
		TRC: rewritten, SignerInfos: successor.SignerInfos,
	}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	tampered, err := cppki.DecodeSignedTRC(reencoded)
	if err != nil {
		t.Fatal(err)
	}
	forgeries["tampered payload"] = tampered

	for name, forged := range forgeries {
		t.Run(name, func(t *testing.T) {
			remote := newFakeRemote(t)
			remote.trc = base
			remote.byID = map[cppki.TRCID]cppki.SignedTRC{
				base.TRC.ID: base, forged.TRC.ID: forged,
			}
			db := newTestDB(t)
			if _, err := db.InsertTRC(context.Background(), base); err != nil {
				t.Fatal(err)
			}
			provider := &NetworkProvider{DB: db, Remote: remote}
			if _, err := provider.GetSignedTRC(context.Background(), forged.TRC.ID); err == nil {
				t.Error("the forged successor fetched, want refusal")
			}
			if pinned, err := db.SignedTRC(context.Background(), forged.TRC.ID); err != nil ||
				!pinned.IsZero() {
				t.Errorf("the forged successor pinned (%v)", err)
			}
		})
	}
}

// TestFetchTRCNewest checks the numbers-less ask: it returns the successor
// where the exact base lookup returns the base, and pins what it fetches.
func TestFetchTRCNewest(t *testing.T) {
	_, base, successor, remote := newSuccessorFixture(t)
	remote.trc = successor

	db := newTestDB(t)
	provider := &NetworkProvider{DB: db, Remote: remote}
	got, err := provider.GetSignedTRC(context.Background(), NewestTRCID(base.TRC.ID.ISD))
	if err != nil {
		t.Fatal(err)
	}
	if got.TRC.ID != successor.TRC.ID {
		t.Errorf("numbers-less fetch = %v, want the successor %v", got.TRC.ID, successor.TRC.ID)
	}
	if pinned, err := db.SignedTRC(context.Background(), base.TRC.ID); err != nil || pinned.IsZero() {
		t.Errorf("the predecessor did not pin along the way (%v)", err)
	}
}

// forgedBase returns f's genesis TRC renumbered as the next base generation,
// B2-S2, and signed again with f's keys: a base TRC its own voting
// certificates verify, as any base TRC's do.
func forgedBase(t *testing.T, f *genesisFixture) cppki.SignedTRC {
	t.Helper()
	trc := f.trc.TRC
	trc.ID.Base, trc.ID.Serial = 2, 2
	signed, err := signTRC(trc, f.keys)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

// TestFetchTRCRefusesAnotherBase checks the anchor of a node whose ISD's base
// is pinned: a base TRC no pinned TRC vouches for — a newer base generation,
// or another payload under the pinned base's ID — pins nowhere, whether a
// peer serves it to a notification, a successor cited by a notification
// stands on it, or it answers the numbers-less ask; the founder's TRCs stay
// pinned, its successor the newest.
func TestFetchTRCRefusesAnotherBase(t *testing.T) {
	ctx := context.Background()
	_, base, successor, _ := newSuccessorFixture(t)
	isd := base.TRC.ID.ISD
	// The forger's own genesis, renumbered as the next base generation, and
	// the successor its own sensitive vote completes over it.
	forger := newCastFixture(t)
	forgedGenesis := forger.founder.trc
	forger.founder.trc = forgedBase(t, forger.founder)
	forged := forger.founder.trc
	_, _, forgedSuccessor := forger.successor(t)
	server := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 30252}
	notify := func(db trustdb.DB, id cppki.TRCID) error {
		sender := &fakeRemote{byID: map[cppki.TRCID]cppki.SignedTRC{
			forged.TRC.ID: forged, forgedSuccessor.TRC.ID: forgedSuccessor,
		}}
		provider := &NetworkProvider{DB: db, Peer: func(net.Addr) Fetcher { return sender }}
		return provider.NotifyTRC(ctx, id, Server(server))
	}
	pull := func(db trustdb.DB, newest cppki.SignedTRC) error {
		_, err := pullNewestTRC(ctx, db, &fakeRemote{trc: newest}, isd)
		return err
	}

	for name, fetch := range map[string]func(trustdb.DB) error{
		"newer base notified": func(db trustdb.DB) error {
			return notify(db, forged.TRC.ID)
		},
		"successor of a newer base notified": func(db trustdb.DB) error {
			return notify(db, forgedSuccessor.TRC.ID)
		},
		"newer base as the newest": func(db trustdb.DB) error {
			return pull(db, forged)
		},
		"another payload under the pinned base's ID": func(db trustdb.DB) error {
			return pull(db, forgedGenesis)
		},
	} {
		t.Run(name, func(t *testing.T) {
			db := newTestDB(t)
			for _, trc := range []cppki.SignedTRC{base, successor} {
				if _, err := db.InsertTRC(ctx, trc); err != nil {
					t.Fatal(err)
				}
			}
			if err := fetch(db); err == nil {
				t.Error("the fetch succeeded, want refusal")
			}
			for _, trc := range []cppki.SignedTRC{base, successor} {
				if pinned, err := db.SignedTRC(ctx, trc.TRC.ID); err != nil ||
					!bytes.Equal(pinned.Raw, trc.Raw) {
					t.Errorf("the founder's %v no longer pinned (%v)", trc.TRC.ID, err)
				}
			}
			for _, id := range []cppki.TRCID{forged.TRC.ID, forgedSuccessor.TRC.ID} {
				if pinned, err := db.SignedTRC(ctx, id); err != nil || !pinned.IsZero() {
					t.Errorf("the forged %v pinned (%v)", id, err)
				}
			}
			if newest, err := db.SignedTRC(ctx, NewestTRCID(isd)); err != nil ||
				newest.TRC.ID != successor.TRC.ID {
				t.Errorf("newest pinned TRC = %v (%v), want the founder's %v",
					newest.TRC.ID, err, successor.TRC.ID)
			}
		})
	}
}

// TestFetchTRCRefusesAPartlySignedFirstBase checks the first pin of an ISD: a
// base TRC one of its own voting certificates did not sign pins nowhere, the
// ISD left with nothing pinned.
func TestFetchTRCRefusesAPartlySignedFirstBase(t *testing.T) {
	ctx := context.Background()
	f := newGenesisFixture(t)
	sensitiveCert, err := signerCert(f.trc.TRC, cppki.Sensitive)
	if err != nil {
		t.Fatal(err)
	}
	unsigned, err := signTRCPayload(f.trc.TRC,
		[]*x509.Certificate{sensitiveCert}, []crypto.Signer{f.keys.Sensitive})
	if err != nil {
		t.Fatal(err)
	}
	db := newTestDB(t)
	isd := f.trc.TRC.ID.ISD
	if _, err := pullNewestTRC(ctx, db, &fakeRemote{trc: unsigned}, isd); err == nil {
		t.Error("the base its regular voting certificate did not sign pinned, want refusal")
	}
	if newest, err := db.SignedTRC(ctx, NewestTRCID(isd)); err != nil || !newest.IsZero() {
		t.Errorf("newest pinned TRC = %v (%v), want none", newest.TRC.ID, err)
	}
}
