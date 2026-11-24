package controlplane

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"connectrpc.com/connect"
	"github.com/quic-go/quic-go"
	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/private/serrors"
	cppb "github.com/scionproto/scion/pkg/proto/control_plane"
	"github.com/scionproto/scion/pkg/scrypto/cppki"

	"github.com/fancl20/cion/pkg/core/trust"
	"github.com/fancl20/cion/pkg/libs/expiring"
	"github.com/fancl20/cion/pkg/libs/scion"
	"github.com/fancl20/cion/pkg/libs/scionrpc"
	"github.com/fancl20/cion/pkg/modules/trustdb"
)

// PeerClient is the SCION-native channel's RPC client: ConnectRPC over HTTP/3
// (QUIC) riding SCION paths, peers authenticated by AS certificate chains
// verified against the pinned TRC. The peer address carries either a neighbor
// — sent over a one-hop path — or a SCION path supplied by the provider.
// Beacons ride a client-authenticated channel whose server certificate is
// not verified: their receivers may not be enrolled yet, and the PCB's
// signatures authenticate the path authoritatively anyway. The channel
// records instead whether each receiver presented a chain, the receivers'
// enrollment the beaconer reads. Registrations and lookups verify the peer's
// chain against the pinned TRC.
type PeerClient struct {
	qclt *quic.Transport
	// beaconHCLT pools connections for beacon sends; verifiedHCLT for the
	// mutually verified RPCs; oneHopHCLT for the mutually verified RPCs that
	// dial the route their peer's address names rather than a resolved one —
	// one hop for the confirm's channel and a beacon sender's trust fetches,
	// the reversed path for a registrant's. All ride the same QUIC transport.
	beaconHCLT   *http.Client
	verifiedHCLT *http.Client
	oneHopHCLT   *http.Client
	// receivers records what each receiver's handshake on the beacon
	// channel presented.
	receivers scionrpc.Receivers
	// beaconClt, verifiedClt, and oneHopClt hold each channel's ConnectRPC
	// client of a peer, by its encoded authority, until it lapses unused.
	beaconClt   *expiring.Map[string, *Client]
	verifiedClt *expiring.Map[string, *Client]
	oneHopClt   *expiring.Map[string, *Client]
}

// clientLapse is how long the client keeps a peer's ConnectRPC client
// unused. A peer addressed over a chosen link — an issuer's one-hop route, a
// directory entry's trust server — names that link's interface in its
// authority, so the clients of the links the node retired lapse; a peer
// asked again past the lapse gets a client built anew.
const clientLapse = 5 * time.Minute

// NewPeerClient creates the client for the SCION-native channel.
func NewPeerClient(cfg scionrpc.PeerClientConfig) *PeerClient {
	c := &PeerClient{
		qclt:        &quic.Transport{Conn: cfg.Conn},
		beaconClt:   expiring.New[string, *Client](),
		verifiedClt: expiring.New[string, *Client](),
		oneHopClt:   expiring.New[string, *Client](),
	}
	// Beacons ride the client-authenticated channel; registrations and
	// lookups the mutually verified one. Both ride the same QUIC transport,
	// but the beacon channel dials one-hop alone: beacons terminate on each
	// neighbor's control service, whose handler reads the arrival interface
	// off the one-hop path — a provider path to the neighbor would leave it
	// unknown, and one exists whenever two cores beacon each other.
	oneHopCfg := cfg
	oneHopCfg.Lease = nil
	beaconCfg := oneHopCfg
	beaconCfg.Receivers = &c.receivers
	c.beaconHCLT = scionrpc.NewSCIONClient(beaconCfg, c.qclt, false)
	c.verifiedHCLT = scionrpc.NewSCIONClient(cfg, c.qclt, true)
	// The one-hop channel keeps the beacon dial's discipline with the
	// verified channel's mutual authentication: a request it carries rides
	// the route its peer's address names, never a resolved one — the direct
	// link of the entry it names, so the observation the peer's link records
	// is the sender's link socket, or the path a registrant's address carries.
	c.oneHopHCLT = scionrpc.NewSCIONClient(oneHopCfg, c.qclt, true)
	return c
}

// Enrolled reports whether the peer's latest handshake on the beacon channel
// presented a chain the pinned TRC anchors; a peer the channel never dialed
// has not enrolled.
func (c *PeerClient) Enrolled(peer addr.IA) bool {
	return c.receivers.Enrolled(peer)
}

// Probe sends the peer's control service a request no service answers over
// the beacon channel: a dial when no connection to the peer serves, which
// records whether its receiver enrolled, and a connection that serves the
// next beacon. A receiver that obtained a chain since the connection's
// handshake refuses the request and the channel dials anew.
func (c *PeerClient) Probe(ctx context.Context, peer *scion.Addr) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"https://"+scionrpc.PeerAuthority(peer)+"/", nil)
	if err != nil {
		return err
	}
	resp, err := c.beaconHCLT.Do(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

// Beacon propagates the extended PCB to the peer's beacon service (draft
// Section 2.3.5.1).
func (c *PeerClient) Beacon(ctx context.Context, peer *scion.Addr, pcb *cppb.PathSegment) error {
	clt := c.client(peer, c.beaconHCLT, c.beaconClt)
	_, err := clt.Beacon(ctx, connect.NewRequest(&cppb.BeaconRequest{Segment: pcb}))
	return err
}

// RegisterSegments registers down segments with the core's control service
// (Sections 3.1.3 and 3.3).
func (c *PeerClient) RegisterSegments(
	ctx context.Context,
	peer *scion.Addr,
	segments []*cppb.PathSegment,
) error {

	clt := c.client(peer, c.verifiedHCLT, c.verifiedClt)
	_, err := clt.SegmentsRegistration(ctx, connect.NewRequest(&cppb.SegmentsRegistrationRequest{
		Segments: map[int32]*cppb.SegmentsRegistrationRequest_Segments{
			int32(cppb.SegmentType_SEGMENT_TYPE_DOWN): {Segments: segments},
		},
	}))
	return err
}

// Segments requests path segments from the peer's control service (Section
// 5.2).
func (c *PeerClient) Segments(
	ctx context.Context,
	peer *scion.Addr,
	src, dst addr.IA,
) (*cppb.SegmentsResponse, error) {

	clt := c.client(peer, c.verifiedHCLT, c.verifiedClt)
	resp, err := clt.Segments(ctx, connect.NewRequest(&cppb.SegmentsRequest{
		SrcIsdAs: uint64(src),
		DstIsdAs: uint64(dst),
	}))
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

// VerifiedClient returns the HTTP client of the mutually verified channel —
// the one registrations and lookups ride, peers authenticated by their
// chains against the pinned TRC — for an application's own services beside
// the drafts': the client machinery consumed as a library, sharing this
// client's transport and connection pool.
func (c *PeerClient) VerifiedClient() *http.Client {
	return c.verifiedHCLT
}

// Fetcher returns the trust fetcher that asks server — a node's control
// service, named by its ISD-AS as a service destination — for TRCs and
// chains over the one-hop channel (Section 2.4): a neighbor reached over the
// link a beacon arrived on, whatever routes the node holds beyond it, or a
// registrant reached over the path its address carries, the reverse of the
// one its registration arrived on.
func (c *PeerClient) Fetcher(server net.Addr) trust.Fetcher {
	return peerFetcher{client: c, server: server}
}

// peerFetcher asks one neighbor's control service for trust material.
type peerFetcher struct {
	client *PeerClient
	server net.Addr
}

func (f peerFetcher) TRC(ctx context.Context, id cppki.TRCID) (cppki.SignedTRC, error) {
	clt, err := f.trustClient()
	if err != nil {
		return cppki.SignedTRC{}, err
	}
	resp, err := clt.TRC(ctx, connect.NewRequest(trust.TRCRequest(id)))
	if err != nil {
		return cppki.SignedTRC{}, err
	}
	return cppki.DecodeSignedTRC(resp.Msg.Trc)
}

func (f peerFetcher) Chains(ctx context.Context, q trustdb.ChainQuery) ([][]*x509.Certificate, error) {
	clt, err := f.trustClient()
	if err != nil {
		return nil, err
	}
	resp, err := clt.Chains(ctx, connect.NewRequest(trust.ChainsRequest(q)))
	if err != nil {
		return nil, err
	}
	return trust.ParseChains(resp.Msg)
}

// trustClient returns the one-hop channel's client of the server, which the
// beaconer names by its SCION address. A server whose address carries a path
// is dialed over it, by a client kept for this fetch alone: registrants
// arrive over routes that change, and a kept client per route would pile up.
func (f peerFetcher) trustClient() (*Client, error) {
	peer, ok := f.server.(*scion.Addr)
	if !ok {
		return nil, serrors.New("trust server is not a SCION address", "server", f.server)
	}
	if peer.Path == nil {
		return f.client.client(peer, f.client.oneHopHCLT, f.client.oneHopClt), nil
	}
	authority, err := scionrpc.RouteAuthority(peer)
	if err != nil {
		return nil, err
	}
	return NewClient(f.client.oneHopHCLT, "https://"+authority), nil
}

// OneHopClient returns the HTTP client of the mutually verified channel's
// one-hop side: the confirm's dial, whose requests ride the direct link of
// the entry they confirm.
func (c *PeerClient) OneHopClient() *http.Client {
	return c.oneHopHCLT
}

// Issuers returns the trust remote that asks the issuers the routes list —
// the cores whose root the TRC carries — over the mutually verified channel:
// TRCs, chains, and chain renewals, each asked of the issuer whose turn it
// is. A call that fails moves the remote's next call to the next issuer the
// routes list, so a renewal retried moves on from an issuer that does not
// answer.
func (c *PeerClient) Issuers(routes func() []*scion.Addr) trust.Remote {
	return &issuerRemote{client: c, routes: routes}
}

// issuerRemote asks the issuers the routes list in turn.
type issuerRemote struct {
	client *PeerClient
	routes func() []*scion.Addr

	mtx  sync.Mutex
	turn int
}

// issuer returns the client of the issuer whose turn it is.
func (r *issuerRemote) issuer() (*Client, error) {
	routes := r.routes()
	if len(routes) == 0 {
		return nil, errors.New("no issuer is reachable")
	}
	r.mtx.Lock()
	peer := routes[r.turn%len(routes)]
	r.mtx.Unlock()
	return r.client.client(peer, r.client.verifiedHCLT, r.client.verifiedClt), nil
}

// failed moves the remote's next call to the next issuer.
func (r *issuerRemote) failed() {
	r.mtx.Lock()
	defer r.mtx.Unlock()
	r.turn++
}

func (r *issuerRemote) TRC(ctx context.Context, id cppki.TRCID) (cppki.SignedTRC, error) {
	clt, err := r.issuer()
	if err != nil {
		return cppki.SignedTRC{}, err
	}
	resp, err := clt.TRC(ctx, connect.NewRequest(trust.TRCRequest(id)))
	if err != nil {
		r.failed()
		return cppki.SignedTRC{}, err
	}
	return cppki.DecodeSignedTRC(resp.Msg.Trc)
}

func (r *issuerRemote) Chains(ctx context.Context, q trustdb.ChainQuery) ([][]*x509.Certificate, error) {
	clt, err := r.issuer()
	if err != nil {
		return nil, err
	}
	resp, err := clt.Chains(ctx, connect.NewRequest(trust.ChainsRequest(q)))
	if err != nil {
		r.failed()
		return nil, err
	}
	return trust.ParseChains(resp.Msg)
}

func (r *issuerRemote) RenewChain(
	ctx context.Context,
	csr *x509.CertificateRequest,
	key crypto.Signer,
	chain []*x509.Certificate,
) ([]*x509.Certificate, error) {

	clt, err := r.issuer()
	if err != nil {
		return nil, err
	}
	cmsReq, err := trust.BuildRenewalRequest(csr, key, chain)
	if err != nil {
		return nil, fmt.Errorf("building renewal request: %w", err)
	}
	resp, err := clt.ChainRenewal(ctx, connect.NewRequest(
		&cppb.ChainRenewalRequest{CmsSignedRequest: cmsReq}))
	if err != nil {
		r.failed()
		return nil, err
	}
	return trust.ParseRenewalResponse(resp.Msg.CmsSignedResponse)
}

// Close releases the underlying QUIC transport.
func (c *PeerClient) Close() error {
	return c.qclt.Close()
}

// client returns the ConnectRPC client for the peer over the given channel,
// kept by the peer's encoded authority until clientLapse passes unused, and
// built anew after.
func (c *PeerClient) client(
	peer *scion.Addr, hclt *http.Client, clients *expiring.Map[string, *Client]) *Client {

	authority := scionrpc.PeerAuthority(peer)
	clt, ok := clients.Get(authority)
	if !ok {
		clt = NewClient(hclt, "https://"+authority)
	}
	clients.Set(authority, clt, time.Now().Add(clientLapse))
	return clt
}
