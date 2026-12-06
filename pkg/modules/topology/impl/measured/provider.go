// Package measured is the topology source's measured implementation: the
// rendezvous acceptor, the joiner's dials, the node directory, the in-band
// link service, and the selection loop. The node's assembly loads it by
// default — loading it is what makes a node zero-conf.
package measured

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	"github.com/scionproto/scion/pkg/addr"

	"github.com/fancl20/cion/pkg/core/trust"
	"github.com/fancl20/cion/pkg/libs/bus"
	"github.com/fancl20/cion/pkg/libs/loops"
	"github.com/fancl20/cion/pkg/libs/scion"
	"github.com/fancl20/cion/pkg/libs/scionrpc"
	"github.com/fancl20/cion/pkg/libs/underlay"
	"github.com/fancl20/cion/pkg/modules/links"
	"github.com/fancl20/cion/pkg/modules/topology"
	nodev1 "github.com/fancl20/cion/proto/node/v1"
	nodev1connect "github.com/fancl20/cion/proto/node/v1/nodev1connect"
)

// The joiner's rendezvous dials: entries whose rendezvous has not answered
// yet are re-dialed until it does or the candidate window retires them, a
// pass each joinDialInterval, each entry's re-dials backing off from it up
// to joinDialRetryMax.
const (
	joinDialInterval = 5 * time.Second
	joinDialRetryMax = 30 * time.Second
)

// The confirm pass's pace: the pass starts within confirmPassChainPoll of
// the node's chain, which every peer's channel asks of it, and an
// unanswered entry's confirm retries from confirmPassRetry, its waits
// doubling up to confirmPassWindows selection windows. The pass's confirms
// tell each end the host the other sees it at, which starts the node's
// directories.
const (
	confirmPassChainPoll = time.Second
	confirmPassRetry     = 5 * time.Second
	confirmPassWindows   = 4
)

// Config configures the measured provider with the pieces the node's
// identity completion and run arguments own; Wire delivers the rest, the
// products of the node's phases, before Seed, Mounts, and Run.
type Config struct {
	// Core marks the founding core: its draw is its network's name already,
	// and its published host is its domain's.
	Core bool
	// Neighbors are the --topology.neighbor rendezvous addresses; a
	// non-core's first start needs at least one, later starts seed
	// additional entries, idempotent by remote address.
	Neighbors []string
	// Domain is the network's core identity: on the founding core, the name
	// its own published host resolves from (or an address literal); on every
	// node, the network domain tag its rendezvous acceptor matches on
	// local-network broadcast discovery probes.
	Domain string
	// ControlHost is the control address's host: every socket binds it,
	// the rendezvous port and the probes' among them.
	ControlHost netip.Addr
	// NewConn binds a SCION connection on an ephemeral port: the selection
	// probe's socket and the punch requests' socket.
	NewConn func() (*scion.Conn, error)
	// Sockets is the socket source the acceptor's bind, the dials, and the
	// band probes construct through, and the founding core's domain
	// resolves through; the zero value is the kernel's.
	Sockets underlay.Sockets

	// Pacing shortens the loops' periods; zero values keep the production
	// constants. The daemon never sets it — the integration tests do.
	Pacing Pacing
}

// Pacing carries the test pacing of the provider's loops.
type Pacing struct {
	RendezvousRate   time.Duration // admission rate caps
	Directory        time.Duration // directory retry and forwarding bound
	DirectorySummary time.Duration // directory summary period
	Selection        time.Duration // selection evaluation window
	CandidateWindow  time.Duration // unproven candidate lifetime
}

// Provider is the measured provider, the node's configuration source by
// default: loading it is what makes a node zero-conf.
type Provider struct {
	cfg Config
	env topology.Environment
	// linkState is the node's link state topic on the environment's bus,
	// and directoryState its node directory topic.
	linkState      *bus.Topic[bus.LinkState]
	directoryState *bus.Topic[bus.Directory]

	// domain looks up the founding core's own host from its identity.
	domain *domainHost
	// self is the topic of the node's own state on the environment's bus;
	// selfMtx serializes the provider's updates of it, each published only
	// when it changes the state.
	self    *bus.Topic[bus.SelfState]
	selfMtx sync.Mutex

	// bootstrap is the first start's completed rendezvous, the seed it
	// taught both sides landing complete; burned holds link addresses whose
	// rendezvous echo answered on a rejected neighbor during CompleteIdentity
	// so neither later candidates nor Seed reuse a port an unaccepted peer
	// already targets.
	bootstrap *bootstrapped
	burned    []*links.Link

	// stranded records the selection loop's finding that no directory
	// candidate answered the window's probe: the joiner's dial loop then
	// re-dials the rendezvous addresses the table already holds, retired
	// entries included — the one address a stranded node independently
	// holds is worth more than an empty or expired directory snapshot.
	stranded atomic.Bool

	// downSince holds when the join dials loop first found each live
	// candidate's link down, by interface: the origin the window of its
	// standing down is counted from across the loop's passes. The loop owns
	// it, and forgets an entry once its link is up, once it is no longer a
	// candidate, and once a dial of it answers.
	downSince map[uint16]time.Time

	// joinDials paces each entry's rendezvous dials; the join dials loop
	// owns it.
	joinDials loops.Attempts[uint16]

	// reach holds, by host, whether the node's rendezvous port answered the
	// latest echo of a peer that sees the node at the host; reachMtx guards
	// it.
	reachMtx sync.Mutex
	reach    map[netip.Addr]bool

	// reports holds the selection's last reports for the node's directory
	// entries, by directory, and joined the cluster it last reported;
	// reportMtx guards both.
	reportMtx sync.Mutex
	reports   map[bus.DirectoryID][]bus.PeerReport
	joined    addr.IA

	// mtx guards the one-time assembly of the serving machinery.
	mtx sync.Mutex
	// rendezvous, links, linker, puncher, directory, and the two conns
	// drawn through NewConn are the assembled machinery, built by Mounts
	// before Run.
	rendezvous *Rendezvous
	links      *LinkService
	linker     *linkClient
	puncher    *puncher
	directory  *NodeDirectory
	probeConn  *scion.Conn
	punchConn  *scion.Conn
	assembled  bool
}

// New builds the measured provider.
func New(cfg Config) (*Provider, error) {
	return &Provider{
		cfg:    cfg,
		domain: newDomainHost(cfg.Domain, cfg.ControlHost, cfg.Sockets.Lookup),
		joinDials: loops.Attempts[uint16]{
			Backoff: loops.Backoff{Base: joinDialInterval, Max: joinDialRetryMax},
		},
	}, nil
}

// updateSelf applies f to the node's own state and publishes the result when
// it changed.
func (z *Provider) updateSelf(f func(*bus.SelfState)) {
	z.selfMtx.Lock()
	defer z.selfMtx.Unlock()
	s := z.self.Latest()
	next := s
	f(&next)
	if next != s {
		z.self.Publish(next)
	}
}

// runDomain keeps the founding core's published host on its domain's
// address: it looks the domain up at once, again domainSuccessTTL after an
// answer and domainFailureTTL after a failure, and publishes each answer. A
// failed lookup holds the last answer.
func (z *Provider) runDomain(ctx context.Context) {
	for {
		wait := domainFailureTTL
		if host, ok := z.domain.lookupAddr(ctx); ok {
			z.updateSelf(func(s *bus.SelfState) { s.Host = host })
			wait = domainSuccessTTL
		}
		if !loops.Sleep(ctx, wait) {
			return
		}
	}
}

// holdsChain reports whether the node holds a chain valid now, the one every
// peer's channel asks of it; a provider with no trust engine shows none and
// waits on none.
func (z *Provider) holdsChain(ctx context.Context) bool {
	if z.env.Engine == nil {
		return true
	}
	chain, err := z.env.Engine.Chain(ctx)
	return err == nil && chain != nil
}

// behindNAT reports whether a NAT stands between the node and its peers at
// a host its entries name: the host is not one of the node's own addresses.
func (z *Provider) behindNAT(host netip.Addr) (bool, error) {
	held, err := holds(z.cfg.Sockets, host)
	return !held, err
}

// echo sends a binding request to a rendezvous address as the selection
// loop's probe does — from an ephemeral port on the control host — and
// reports whether it answered.
func (z *Provider) echo(ctx context.Context, target netip.AddrPort) bool {
	_, _, err := bindingEcho(ctx, z.cfg.Sockets, z.cfg.ControlHost, target)
	return err == nil
}

// echoTTL is how long an echo's outcome stands before the link exchange
// that reads it echoes the address anew behind its back: an exchange waits
// on an echo only for an address never echoed, and a host's reported reach
// trails its latest echo by at most one exchange.
const echoTTL = 5 * time.Minute

// heldEchoes echoes rendezvous addresses, holding each one's latest
// outcome.
type heldEchoes struct {
	echo func(ctx context.Context, target netip.AddrPort) bool

	mtx  sync.Mutex
	held map[netip.AddrPort]*heldEcho
}

// heldEcho is an address's latest echo outcome, when that echo ran, and
// whether a fresh echo runs behind it.
type heldEcho struct {
	answered bool
	at       time.Time
	renewing bool
}

// at reports whether the rendezvous address answered: the latest outcome
// held, an echo echoTTL old or more renewed behind the answer, else a fresh
// echo's.
func (h *heldEchoes) at(ctx context.Context, target netip.AddrPort) bool {
	h.mtx.Lock()
	if e, ok := h.held[target]; ok {
		if !e.renewing && time.Since(e.at) >= echoTTL {
			e.renewing = true
			go h.renew(context.WithoutCancel(ctx), target)
		}
		answered := e.answered
		h.mtx.Unlock()
		return answered
	}
	h.mtx.Unlock()
	h.renew(ctx, target)
	h.mtx.Lock()
	defer h.mtx.Unlock()
	return h.held[target].answered
}

// renew echoes the address and holds the outcome.
func (h *heldEchoes) renew(ctx context.Context, target netip.AddrPort) {
	at := time.Now()
	answered := h.echo(ctx, target)
	h.mtx.Lock()
	defer h.mtx.Unlock()
	if h.held == nil {
		h.held = make(map[netip.AddrPort]*heldEcho)
	}
	h.held[target] = &heldEcho{answered: answered, at: at}
}

// seen records what a link's peer reported in a link exchange: the host it
// sees the node at, which the link's attachment follows, and whether the
// node's rendezvous port answered its echo there. A changed answer re-signs
// the node's entries.
func (z *Provider) seen(ifID uint16, observed netip.AddrPort, answered bool) {
	host := observed.Addr().Unmap()
	z.reachMtx.Lock()
	if z.reach == nil {
		z.reach = make(map[netip.Addr]bool)
	}
	prev, known := z.reach[host]
	z.reach[host] = answered
	z.reachMtx.Unlock()
	z.directory.attach(ifID, host)
	if !known || prev != answered {
		z.directory.resign()
	}
}

// addresses returns the node's addresses at the hosts its peers see it at:
// the endpoint and rendezvous ports on each, beside whether a NAT stands in
// front of the host and whether the latest echo there went unanswered.
func (z *Provider) addresses(hosts []netip.Addr) ([]*nodev1.Address, error) {
	out := make([]*nodev1.Address, 0, len(hosts))
	for _, host := range hosts {
		behindNAT, err := z.behindNAT(host)
		if err != nil {
			return nil, err
		}
		z.reachMtx.Lock()
		answered, known := z.reach[host]
		z.reachMtx.Unlock()
		out = append(out, &nodev1.Address{
			ControlAddr:          netip.AddrPortFrom(host, scionrpc.EndpointPort).String(),
			RendezvousAddr:       netip.AddrPortFrom(host, RendezvousPort).String(),
			BehindNat:            behindNAT,
			RendezvousUnanswered: known && !answered,
		})
	}
	return out, nil
}

// runSelfHost keeps a joiner's own host on the host its peers see it at in
// the scope that holds the founder's entry, else in its directory of the
// least ID, as the node's own entries there name it: the first address of
// each, whose hosts are ordered. A view naming neither keeps the host.
func (z *Provider) runSelfHost(ctx context.Context) {
	views := z.directoryState.Subscribe(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case v, ok := <-views:
			if !ok {
				return
			}
			var founder addr.IA
			if z.env.Engine != nil {
				founder, _ = z.env.Engine.FounderAS(z.env.IA.ISD())
			}
			if host, ok := selfHost(v, z.env.IA, founder); ok {
				z.updateSelf(func(s *bus.SelfState) { s.Host = host })
			}
		}
	}
}

// selfHost returns the host the view's entries of the node's own name it at
// in the scope that also holds the founder's entry, else in the scope of the
// least ID that holds one: the first address of that entry.
func selfHost(v bus.Directory, self, founder addr.IA) (netip.Addr, bool) {
	var fallback netip.Addr
	for _, s := range v.Scopes() {
		own, ok := s.Entry(self)
		if !ok || len(own.Addresses) == 0 {
			continue
		}
		host := own.Addresses[0].RendezvousAddr.Addr()
		if _, ok := s.Entry(founder); ok && !founder.IsZero() {
			return host, true
		}
		if !fallback.IsValid() {
			fallback = host
		}
	}
	return fallback, fallback.IsValid()
}

// bootstrapped is what a first-start joiner's rendezvous taught it: the
// network's ISD, the neighbor's ISD-AS, and the link's addresses — the seed
// lands complete.
type bootstrapped struct {
	target netip.AddrPort
	reply  RendezvousReply
	local  netip.AddrPort
	// remote is the acceptor's link address under the claim rule, the side
	// the seed records.
	remote netip.AddrPort
}

// CompleteIdentity completes a first-start joiner's identity: the ISD of its
// draw is provisional, replaced by the network's — the answering neighbor's
// — so the enrollment's chains verify against the ISD's TRC. The first dial
// claims the zero ISD-AS — the identity is not final yet — and the second,
// with the completed one, names the acceptor's entry with it: identity
// adoption is the exchange's own act, both sides named before the link
// serves. The founding core's draw is its network's name already.
func (z *Provider) CompleteIdentity(ctx context.Context, ia addr.IA) (addr.IA, error) {
	if z.cfg.Core {
		return ia, nil
	}
	if len(z.cfg.Neighbors) == 0 {
		// Unreachable: a non-core's first start carries a neighbor.
		return ia, fmt.Errorf("a non-core's first start needs at least one --topology.neighbor")
	}
	// The store opens after the completed identity persists, and a first
	// start's table holds nothing: no entry holds a port yet. A local port
	// whose first echo received a reply from a neighbor that is then rejected
	// is burned across CompleteIdentity calls on this provider so its acceptor
	// and NAT pinhole cannot steer traffic into a later neighbor's link socket.
	var local netip.AddrPort
	needLocal := true
	for _, s := range z.cfg.Neighbors {
		target, err := ParseRendezvousAddr(s)
		if err != nil {
			return ia, fmt.Errorf("parsing --topology.neighbor %q: %w", s, err)
		}
		if needLocal {
			local, err = AllocateLinkAddr(z.cfg.Sockets, z.cfg.ControlHost, z.burned)
			if err != nil {
				return ia, err
			}
			needLocal = false
		}
		// Both dials bind the link address the seed will claim — the socket
		// that will serve — so the mapping the acceptor observes is the one
		// the link keeps; the socket is held for each round trip alone.
		reply, _, _, err := RendezvousEcho(ctx, z.cfg.Sockets, local, target, addr.IA(0), local)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ia, ctxErr
			}
			slog.Warn("The bootstrap neighbor's rendezvous did not answer",
				"rendezvous", target, "err", err)
			continue
		}
		if reply.IA.IsWildcard() {
			z.burned = append(z.burned, &links.Link{Local: local, State: links.StateCandidate})
			needLocal = true
			slog.Warn("Rejecting bootstrap neighbor reply with wildcard ISD-AS",
				"rendezvous", target, "neighbor", reply.IA)
			continue
		}
		candidate := ia
		if reply.IA.ISD() != candidate.ISD() {
			candidate = addr.MustIAFrom(reply.IA.ISD(), candidate.AS())
		}
		// The named dial again, so the acceptor's entry carries the identity
		// the first claimed zero: a link whose entry names no neighbor
		// serves no beacons, and the exchange is the one place left to name
		// it. The reply re-answers the same entry's addresses.
		reply, observed, _, err := RendezvousEcho(ctx, z.cfg.Sockets, local, target, candidate, local)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ia, ctxErr
			}
			z.burned = append(z.burned, &links.Link{Local: local, State: links.StateCandidate})
			needLocal = true
			slog.Warn("Naming the bootstrap neighbor's entry did not complete",
				"rendezvous", target, "err", err)
			continue
		}
		if reply.IA.IsWildcard() || reply.IA.ISD() != candidate.ISD() {
			z.burned = append(z.burned, &links.Link{Local: local, State: links.StateCandidate})
			needLocal = true
			slog.Warn("Rejecting bootstrap neighbor naming reply with invalid or mismatched ISD",
				"rendezvous", target, "neighbor", reply.IA, "expected_isd", candidate.ISD())
			continue
		}
		if candidate != ia {
			slog.Info("Completed the identity with the network's ISD",
				"isd_as", candidate, "provisional", ia)
		}
		z.bootstrap = &bootstrapped{
			target: target,
			reply:  reply,
			local:  local,
			remote: recordedLinkAddr(reply.LinkAddr, observed),
		}
		return candidate, nil
	}
	return ia, fmt.Errorf("no bootstrap neighbor answered its rendezvous; " +
		"retry once one does")
}

// SetNeighbors replaces the configured bootstrap rendezvous targets before
// Wire or Seed runs while preserving any link addresses burned by an earlier
// CompleteIdentity attempt on this provider.
func (z *Provider) SetNeighbors(neighbors []string) {
	z.cfg.Neighbors = neighbors
}

// Wire stores the phases' products for the machinery's assembly, and
// publishes the founding core's host when its identity is an address.
func (z *Provider) Wire(env topology.Environment) {
	z.env = env
	z.linkState = env.Bus.Links()
	z.directoryState = env.Bus.Directory()
	z.self = env.Bus.Self()
	if z.cfg.Core {
		z.self.Publish(bus.SelfState{Host: z.domain.literal})
	}
}

// Seed seeds the store with an entry per --topology.neighbor, aimed at
// the given rendezvous address and idempotent by it: the joiner's dial loop retargets
// the entry when the reply arrives. Each seed's link address is drawn
// against the table as the earlier seeds left it. A non-core that holds no
// entry and names no neighbor could never link; it refuses to start.
func (z *Provider) Seed(ctx context.Context) error {
	entries, err := z.env.Store.All(ctx)
	if err != nil {
		return err
	}
	if !z.cfg.Core && len(z.cfg.Neighbors) == 0 && len(entries) == 0 {
		return fmt.Errorf("a non-core's first start needs at least one --topology.neighbor")
	}
	if len(z.cfg.Neighbors) == 0 {
		return nil
	}
	held := slices.Clone(entries)
	held = append(held, z.burned...)
	if z.bootstrap != nil {
		held = append(held, &links.Link{
			Local: z.bootstrap.local,
			State: links.StateCandidate,
		})
	}
	for _, s := range z.cfg.Neighbors {
		rendezvous, err := ParseRendezvousAddr(s)
		if err != nil {
			return fmt.Errorf("parsing --topology.neighbor %q: %w", s, err)
		}
		existing, err := z.env.Store.ByRemote(ctx, rendezvous)
		if err != nil {
			return err
		}
		if existing != nil {
			continue
		}
		if b := z.bootstrap; b != nil && b.target == rendezvous {
			// The bootstrap's dial already taught both sides: the seed lands
			// retargeted, the data plane's first generation serving it.
			seed := &links.Link{
				NeighborIA: b.reply.IA,
				Local:      b.local,
				Remote:     b.remote,
				RemoteIfID: b.reply.IfID,
				Rendezvous: rendezvous,
				State:      links.StateCandidate,
			}
			if err := z.table().insert(ctx, seed); err != nil {
				return err
			}
			slog.Info("Seeded the bootstrapped neighbor", "neighbor", b.reply.IA,
				"rendezvous", rendezvous)
			continue
		}
		local, err := AllocateLinkAddr(z.cfg.Sockets, z.cfg.ControlHost, held)
		if err != nil {
			return err
		}
		seed := &links.Link{
			Local:      local,
			Rendezvous: rendezvous,
			State:      links.StateCandidate,
		}
		if err := z.table().insert(ctx, seed); err != nil {
			return err
		}
		held = append(held, seed)
		slog.Info("Seeded a bootstrap neighbor", "rendezvous", rendezvous)
	}
	return nil
}

// assemble builds the serving machinery once: the acceptor every node
// serves, the in-band link service, the node directory, and the selection
// probe socket.
func (z *Provider) assemble() error {
	z.mtx.Lock()
	defer z.mtx.Unlock()
	if z.assembled {
		return nil
	}
	var enrolled func() bool
	if z.env.Engine != nil {
		enrolled = func() bool {
			if _, ok := z.env.Engine.Provider.(trust.DBProvider); !ok {
				return false
			}
			chain, err := z.env.Engine.Chain(context.Background())
			return err == nil && len(chain) > 0
		}
	}
	rendezvous, err := NewRendezvous(RendezvousConfig{
		Bind:        netip.AddrPortFrom(z.cfg.ControlHost, RendezvousPort).String(),
		IA:          z.env.IA,
		MinInterval: z.cfg.Pacing.RendezvousRate,
		Store:       z.env.Store,
		MaxPassive:  PassiveBound,
		LinkHost:    z.cfg.ControlHost,
		Sockets:     z.cfg.Sockets,
		DomainTag:   DomainTagOf(z.cfg.Domain),
		Enrolled:    enrolled,
	})
	if err != nil {
		return err
	}
	z.rendezvous = rendezvous
	// The punch requests ride a conn of their own: the QUIC transport over
	// it reads every datagram the conn receives.
	punchConn, err := z.cfg.NewConn()
	if err != nil {
		return err
	}
	z.punchConn = punchConn
	z.puncher = &puncher{
		conn:      punchConn,
		engine:    z.env.Engine,
		paths:     z.env.Paths,
		reflector: z.reflector,
		sockets:   z.cfg.Sockets,
		host:      z.cfg.ControlHost,
	}
	// Both ends of the link exchange echo through one memory of outcomes.
	echoes := &heldEchoes{echo: z.echo}
	z.links = &LinkService{
		Store:       z.env.Store,
		MaxLinks:    MaxNeighbors,
		MaxPassive:  PassiveBound,
		LinkHost:    z.cfg.ControlHost,
		MinInterval: z.cfg.Pacing.RendezvousRate,
		Sockets:     z.cfg.Sockets,
		Links:       z.linkState,
		Reflector:   z.reflector,
		Punching:    z.puncher.punching,
		Echo:        echoes.at,
		Seen:        z.seen,
	}
	z.linker = &linkClient{peer: z.env.Peer, links: z.linkState, echo: echoes.at, seen: z.seen}
	directoryCfg := NodeDirectoryConfig{
		IA:            z.env.IA,
		Addresses:     z.addresses,
		Peers:         z.peers,
		Cluster:       z.cluster,
		Links:         z.linkState,
		Peer:          z.env.Peer,
		Directory:     z.directoryState,
		Retry:         z.cfg.Pacing.Directory,
		ForwardBound:  z.cfg.Pacing.Directory,
		SummaryPeriod: z.cfg.Pacing.DirectorySummary,
	}
	if z.env.Engine != nil {
		directoryCfg.Trust = z.env.Engine
	}
	z.directory = NewNodeDirectory(directoryCfg)
	if z.cfg.NewConn != nil {
		// The probe socket is the comparator's to lose: a bind that fails
		// logs and leaves the loop path-less, the rendezvous echoes still
		// measuring.
		if conn, err := z.cfg.NewConn(); err != nil {
			slog.Error("Binding the selection probe socket", "err", err)
		} else {
			z.probeConn = conn
		}
	}
	z.assembled = true
	return nil
}

// Mounts returns the measured provider's services, both on every node: the
// in-band link service and the node directory's. Both register on the one
// connect server, which connecthttp.Mount spreads over a private mux; the
// tuples carry each service name's canonical pattern with that mux as their
// handler.
func (z *Provider) Mounts() ([]scionrpc.Mount, error) {
	if err := z.assemble(); err != nil {
		return nil, err
	}
	server := connect.NewServer()
	nodev1connect.RegisterLinkServiceHandler(server, z.links)
	nodev1connect.RegisterDirectoryServiceHandler(server, z.directory)
	mux := http.NewServeMux()
	connecthttp.Mount(mux, server, scionrpc.CompressionV2()...)
	return []scionrpc.Mount{{
		Pattern: "/" + nodev1connect.LinkServiceName + "/",
		Handler: mux,
	}, {
		Pattern: "/" + nodev1connect.DirectoryServiceName + "/",
		Handler: mux,
	}}, nil
}

// Run owns the measured provider's loops until the context is canceled — the
// rendezvous acceptor, the joiner's dials, the node directory's signing,
// view, flooding, and catch-up, the selection sweep, the confirm pass over
// the entries the node holds, the link upkeep keeping each link on its
// peer's current mapping, by following its flow or punching it again, and
// the node's own host: a joiner's from its directories, the founding core's
// lookup of its domain when the domain is a name — and returns once every
// one has returned. Mounts assembled what the loops serve.
func (z *Provider) Run(ctx context.Context) {
	var wg sync.WaitGroup
	loops.Go(ctx, &wg, "rendezvous", z.rendezvous.Run)
	loops.Go(ctx, &wg, "join dials", z.runJoinDials)
	loops.Go(ctx, &wg, "node directory", z.directory.Run)
	loops.Go(ctx, &wg, "selection", func(ctx context.Context) {
		RunSelection(ctx, z.selectionConfig())
	})
	loops.Go(ctx, &wg, "confirm pass", z.runConfirmPass)
	loops.Go(ctx, &wg, "link upkeep", z.runUpkeep)
	switch {
	case !z.cfg.Core:
		loops.Go(ctx, &wg, "own host", z.runSelfHost)
	case z.cfg.Domain != "" && !z.domain.literal.IsValid():
		loops.Go(ctx, &wg, "domain lookup", z.runDomain)
	}
	wg.Wait()
}

// errNoReflector reports that no neighbor whose link of the directory is up
// reports itself dialable there.
var errNoReflector = errors.New("no neighbor whose link of the directory is up reports itself dialable")

// reflector returns a rendezvous address of a neighbor in the directory the
// ID names whose link there is up, active or passive, and whose own report
// says it answers there: a node the directory's peers reach as the punch's
// target does, whose acceptor echoes a socket's reflexive address as those
// peers see it. Of several, the one with the least round trip the
// selection last reported there.
func (z *Provider) reflector(ctx context.Context, id bus.DirectoryID) (netip.AddrPort, error) {
	entries, err := z.env.Store.All(ctx)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("reading the link store: %w", err)
	}
	z.reportMtx.Lock()
	rtts := make(map[addr.IA]time.Duration)
	for _, r := range z.reports[id] {
		rtts[r.IA] = r.RTT
	}
	z.reportMtx.Unlock()
	state := z.linkState.Latest()
	if ap, ok := pickReflector(entries, state.Up, z.directoryState.Latest(), id, rtts); ok {
		return ap, nil
	}
	return netip.AddrPort{}, errNoReflector
}

// pickReflector returns the first answering rendezvous address of the
// reflector the node holds in the directory the ID names with the least
// round trip rtts holds, one it holds none of last, ties in the directory's
// order.
func pickReflector(
	entries []*links.Link,
	linkUp func(ifID uint16) bool,
	view bus.Directory,
	id bus.DirectoryID,
	rtts map[addr.IA]time.Duration,
) (netip.AddrPort, bool) {

	var best netip.AddrPort
	var bestRTT time.Duration
	found := false
	for _, e := range reflectors(entries, linkUp, view, id) {
		i := slices.IndexFunc(e.Addresses, func(a bus.Address) bool { return !a.Reach.RendezvousUnanswered })
		if i < 0 {
			continue
		}
		if rtt := rtts[e.IA]; !found || slower(bestRTT, rtt) {
			best, bestRTT, found = e.Addresses[i].RendezvousAddr, rtt, true
		}
	}
	return best, found
}

// reflectors returns, in the directory's order, the entries of the nodes
// that can serve this node as a reflector in the directory the ID names:
// each holds an established link to this node that joins the directory and
// whose verdict, as linkUp reports it, is up, and reports a rendezvous
// address answering there.
func reflectors(
	entries []*links.Link, linkUp func(ifID uint16) bool, view bus.Directory, id bus.DirectoryID,
) []bus.DirectoryEntry {

	s, ok := view.Scope(id)
	if !ok {
		return nil
	}
	up := make(map[addr.IA]bool, len(entries))
	for _, l := range entries {
		if joins, ok := view.LinkScope(l.IfID); ok && joins == id &&
			l.State == links.StateEstablished && linkUp(l.IfID) {
			up[l.NeighborIA] = true
		}
	}
	var out []bus.DirectoryEntry
	for _, e := range s.Entries() {
		if up[e.IA] && answers(e) {
			out = append(out, e)
		}
	}
	return out
}

// Drain withdraws the node's directory entry from its neighbors while its
// links still serve, once the node stops on purpose. A provider never
// assembled withdraws nothing.
func (z *Provider) Drain(ctx context.Context) {
	if z.directory != nil {
		z.directory.Withdraw(ctx)
	}
}

// Close releases what Mounts bound, once Run has returned: the punches'
// transport, the two conns drawn through NewConn, and the acceptor's
// socket. A provider never assembled releases nothing.
func (z *Provider) Close() error {
	var errs []error
	if z.puncher != nil {
		errs = append(errs, z.puncher.Close())
	}
	for _, conn := range []*scion.Conn{z.probeConn, z.punchConn} {
		if conn != nil {
			errs = append(errs, conn.Close())
		}
	}
	if z.rendezvous != nil {
		// Run closes the acceptor's socket before it returns.
		if err := z.rendezvous.Close(); !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// selectionConfig builds the topology loop's configuration from the
// provider's own pieces: the link store its decisions land in, the directory
// its candidates come from, the paths its routes compose from and the
// requests that have them measured, the conn its probes ride, and the
// monitor's verdicts its demotions read.
func (z *Provider) selectionConfig() SelectionConfig {
	return SelectionConfig{
		IA:          z.env.IA,
		Store:       z.env.Store,
		Directory:   z.directoryState,
		Links:       z.linkState,
		Latencies:   z.env.Bus.Latencies(),
		NodeTags:    z.env.Bus.NodeTags(),
		Paths:       z.env.Paths,
		Requests:    z.env.Bus.PathRequests(),
		Throttles:   z.env.Bus.Throttles(),
		Conn:        z.probeConn,
		ControlHost: z.cfg.ControlHost,
		LinkHost:    z.cfg.ControlHost,
		Sockets:     z.cfg.Sockets,
		Link:        z.linker,
		Punch:       z.puncher,
		Stranded:    &z.stranded,
		Report:      z.report,
		Changes:     z.env.Bus.Changes(),
		Interval:    z.cfg.Pacing.Selection,
		Window:      z.cfg.Pacing.CandidateWindow,
	}
}

// report holds the selection's reports for the node's directory entries and
// wakes the signing: an entry whose cluster, or whose peers' links or
// announcements, they change signs again at once, one whose round trips
// alone change at its refresh.
func (z *Provider) report(cluster addr.IA, reports map[bus.DirectoryID][]bus.PeerReport) {
	z.reportMtx.Lock()
	z.reports, z.joined = reports, cluster
	z.reportMtx.Unlock()
	z.directory.resign()
}

// cluster returns the cluster the selection last reported the node joined.
func (z *Provider) cluster() addr.IA {
	z.reportMtx.Lock()
	defer z.reportMtx.Unlock()
	return z.joined
}

// peers returns the node's reports in the directory the ID names, each
// naming the node's active link to the peer whose verdict is up — the
// lowest interface where several reach it — as the link state stands at
// the signing, so a link's gain or loss travels before the selection's next
// window. A passive link carries no route, so no report names one.
func (z *Provider) peers(id bus.DirectoryID) []*nodev1.Peer {
	z.reportMtx.Lock()
	reports := z.reports[id]
	z.reportMtx.Unlock()
	state := z.linkState.Latest()
	linked := make(map[addr.IA]uint16)
	for ifID, ia := range state.Usable() {
		if cur, ok := linked[ia]; state.Active(ifID) && (!ok || ifID < cur) {
			linked[ia] = ifID
		}
	}
	out := make([]*nodev1.Peer, 0, len(reports))
	for _, r := range reports {
		p := &nodev1.Peer{
			IsdAs:     uint64(r.IA),
			RttUs:     uint32(r.RTT / time.Microsecond),
			RttLowUs:  uint32(r.Low / time.Microsecond),
			RttHighUs: uint32(r.High / time.Microsecond),
			IfId:      uint32(linked[r.IA]),
			Promoting: r.Promoting,
			Retiring:  r.Retiring,
		}
		for _, l := range r.Relies {
			p.Relies = append(p.Relies, &nodev1.LinkRef{IsdAs: uint64(l.IA), IfId: uint32(l.IfID)})
		}
		out = append(out, p)
	}
	return out
}

// runJoinDials dials the rendezvous of every entry still aimed at one: the
// reply retargets the entry to the acceptor's link address under the claim
// rule, and the first generation serves it. Each entry a pass lands — a
// seed it retargeted, an entry it revived, a candidate it dialed again —
// sends its link request once the node holds a chain, the confirm that
// establishes it and tells each end how the other sees it, retried on its own
// backoff until one answers or the entry is no longer a candidate.
func (z *Provider) runJoinDials(ctx context.Context) {
	retries := loops.Attempts[uint16]{
		Backoff: loops.Backoff{Base: joinDialInterval, Max: joinDialRetryMax},
	}
	// landed holds the candidates a pass landed whose link request has not
	// answered yet.
	landed := make(map[uint16]bool)
	for {
		for _, l := range z.dialJoins(ctx) {
			landed[l.IfID] = true
		}
		if len(landed) != 0 && z.holdsChain(ctx) {
			z.confirmJoins(ctx, landed, &retries)
		}
		if !loops.Sleep(ctx, joinDialInterval) {
			return
		}
	}
}

// confirmJoins sends the link request of each landed candidate its backoff
// makes due, and forgets those that answered and those that are no longer
// candidates.
func (z *Provider) confirmJoins(ctx context.Context, landed map[uint16]bool, retries *loops.Attempts[uint16]) {
	entries, err := z.env.Store.All(ctx)
	if err != nil {
		slog.Error("Reading the link store", "err", err)
		return
	}
	now := time.Now()
	waiting := make(map[uint16]bool, len(landed))
	for _, l := range entries {
		if !landed[l.IfID] || l.State != links.StateCandidate || !l.Remote.IsValid() {
			continue
		}
		waiting[l.IfID] = true
		if !retries.Due(l.IfID, now) {
			continue
		}
		if z.confirmLanded(ctx, l) {
			delete(waiting, l.IfID)
		} else {
			retries.Tried(l.IfID, time.Now())
		}
	}
	for ifID := range landed {
		if !waiting[ifID] {
			delete(landed, ifID)
			retries.Forget(ifID)
		}
	}
}

// dialJoins runs one pass of the joiner's dials and returns the entries it
// landed: each seed it retargeted, each entry it revived, and each live
// candidate it dialed again. The reply names the joiner's own entry — the
// acceptor's ISD-AS — beside retargeting it, so both sides of the
// establishment are named before the link serves.
// A stranded node — the selection loop's window
// found it below the floor with no reachable candidate from the directory —
// dials what it knows: each retired entry revivable admits re-dials its
// peer's rendezvous socket too, and an answered re-dial revives the entry as
// a passive candidate, whatever mode it retired in — the state and mode flip
// and the recorded sides — whose own link request the caller sends, the
// confirm a promotion sends too. A revival records the
// rendezvous socket it dialed, for the revived link is this node's dial
// whoever dialed the entry before. It keeps the entry's local address unless
// a live entry now holds it — a later allocation drew the retired entry's
// port — and then claims a fresh one, the address the revived entry serves.
// A live candidate whose link's verdict has stood down a candidate window is
// dialed again the same way, whatever the node's standing: from a fresh link
// address, for the serving generation holds the entry's own, landing as a
// revival does.
// An answer naming a neighbor the table holds live revives nothing, and for
// a seed the store refuses to name a live entry after it: that seed retires,
// named for the neighbor, so it is not dialed again beside the neighbor's
// live entry, for its re-dials would retarget the peer's unproven entry for
// this node to an address no generation serves. A candidate dialed again
// whose dial answered waits a window before its next, the store having
// landed that dial or refused it. An answer finding its seed established
// meanwhile, by an exchange the channel authenticated, lands nothing. A
// revival the store refuses — its neighbor or its address recorded live
// meanwhile — waits for the next pass. Each check reads the table as the
// pass's earlier landings left it, the snapshot standing as they landed. An
// unanswered dial costs a UDP round trip and changes nothing, the entry's
// next waiting on its backoff.
func (z *Provider) dialJoins(ctx context.Context) []*links.Link {
	entries, err := z.env.Store.All(ctx)
	if err != nil {
		slog.Error("Reading the link store", "err", err)
		return nil
	}
	var landed []*links.Link
	stranded := z.stranded.Load()
	now := time.Now()
	dialed := make(map[uint16]bool)
	defer z.joinDials.Retain(func(ifID uint16) bool { return dialed[ifID] })
	for _, l := range entries {
		target := rendezvousTarget(l)
		if !target.IsValid() {
			continue
		}
		revival := !l.Live()
		// again: a live candidate whose link's verdict stood down a window
		// dials its peer again, and lands as a revival does.
		again := !revival && z.silent(l, now)
		if !revival {
			if l.Remote.IsValid() && !again {
				continue // retargeted already: waiting on the peer's evidence
			}
		} else if !stranded || !revivable(entries, l) {
			continue
		}
		dialed[l.IfID] = true
		if !z.joinDials.Due(l.IfID, now) {
			continue
		}
		local := l.Local
		if (revival && localHeld(entries, l)) || again {
			// A revived entry claims a fresh address where a live entry holds
			// its own, and a candidate dialed again always does: the serving
			// generation holds the entry's address until the move lands.
			fresh, err := AllocateLinkAddr(z.cfg.Sockets, z.cfg.ControlHost, entries)
			if err != nil {
				slog.Error("Allocating a dialed entry's link address", "err", err)
				continue
			}
			local = fresh
		}
		// The dial binds the entry's link address — the socket that will
		// serve — held for the round trip alone: the mapping the acceptor
		// observes is the one the entry keeps.
		reply, observed, _, err := RendezvousEcho(ctx, z.cfg.Sockets, local, target, z.env.IA, local)
		if err != nil {
			slog.Debug("Rendezvous dial", "rendezvous", target, "err", err)
			z.joinDials.Tried(l.IfID, now)
			continue
		}
		if reply.IA.IsWildcard() || (!z.env.IA.IsZero() && reply.IA.ISD() != z.env.IA.ISD()) {
			slog.Warn("Rejecting rendezvous reply with invalid or mismatched ISD",
				"rendezvous", target, "neighbor", reply.IA, "expected_isd", z.env.IA.ISD())
			z.joinDials.Tried(l.IfID, now)
			continue
		}
		z.joinDials.Forget(l.IfID)
		// An answered dial starts the link's count over, landed or refused:
		// the candidate's next dial waits a window of its link standing down.
		delete(z.downSince, l.IfID)
		if revival && liveNeighbor(entries, reply.IA) {
			slog.Debug("Rendezvous revival answered by a live neighbor",
				"rendezvous", target, "neighbor", reply.IA)
			continue
		}
		remote := recordedLinkAddr(reply.LinkAddr, observed)
		// The reply lands on the entry as the table holds it. A revival lands
		// only on the retired entry as it was read: one another loop brought
		// back or moved meanwhile keeps that change.
		table := z.table()
		var joined *links.Link
		if revival || again {
			joined, err = table.changeIf(ctx, l, func(cur *links.Link) error {
				cur.Local, cur.Rendezvous = local, target
				cur.State, cur.Mode, cur.Retired = links.StateCandidate, links.ModePassive, time.Time{}
				cur.NeighborIA, cur.Remote, cur.RemoteIfID = reply.IA, remote, reply.IfID
				return nil
			})
		} else {
			joined, err = table.rendezvous(ctx, l.IfID, reply.IA, remote, reply.IfID)
		}
		if errors.Is(err, links.ErrChanged) {
			slog.Debug("The dialed entry changed meanwhile", "neighbor", reply.IA, "interface", l.IfID)
			continue
		}
		if (revival || again) && (errors.Is(err, links.ErrDuplicateNeighbor) ||
			errors.Is(err, links.ErrDuplicateLocal)) {
			continue
		}
		if errors.Is(err, links.ErrDuplicateNeighbor) {
			// The seed retires named for the neighbor its reply answered for: a
			// named retired entry is not dialed again beside a live entry of its
			// neighbor, where an unnamed one is.
			retired, err := table.change(ctx, l.IfID, func(cur *links.Link) error {
				cur.NeighborIA = reply.IA
				return retiring(cur)
			})
			if err != nil {
				slog.Error("Retiring a redundant entry", "err", err)
				continue
			}
			*l = *retired
			slog.Info("Retired an entry whose rendezvous answered for a live neighbor",
				"neighbor", reply.IA, "interface", l.IfID)
			continue
		}
		if err != nil {
			slog.Error("Retargeting a seeded neighbor", "err", err)
			continue
		}
		// The pass reads its snapshot as its earlier landings left the table.
		*l = *joined
		if !joined.Live() {
			// The reply's facts landed on an entry retired while the dial was in
			// flight; it stays retired and waits on no confirm.
			continue
		}
		slog.Info("Joined a neighbor by rendezvous",
			"neighbor", joined.NeighborIA, "local", joined.Local, "remote", joined.Remote,
			"interface", joined.IfID)
		landed = append(landed, joined)
	}
	return landed
}

// confirmLanded sends the link request of an entry whose locator just
// landed — a joined, a revived, or a punched-again one — once the
// generation serves the entry, retrying inside EstablishTimeout as an
// establishment's confirm does: the acceptor's side waits on it, and the
// confirm pass may have ended before the locator landed. It reports whether
// the request answered.
func (z *Provider) confirmLanded(ctx context.Context, l *links.Link) bool {
	ctx, cancel := context.WithTimeout(ctx, EstablishTimeout)
	defer cancel()
	for !z.confirmEntry(ctx, l) {
		if !loops.Sleep(ctx, ConfirmRetryPause) {
			slog.Warn("The landed entry's link request did not answer",
				"neighbor", l.NeighborIA, "interface", l.IfID)
			return false
		}
	}
	return true
}

// runConfirmPass re-reaches the entries the node holds: a returning node's
// start and a first start's identity completion confirm every entry over its
// one-hop path, the dial the establishment already makes, and each answered
// request leaves a confirm behind it — the far side polls nothing. The pass
// starts once the node holds a chain. Entries the pass cannot yet reach
// retry until they answer or retire, each backing off from confirmPassRetry
// up to confirmPassWindows selection windows, and the pass ends once every
// held entry has answered. The exchange's replies
// retarget the returning node's own entries on the way, as the join dials
// already do, and the enrollment is never re-run.
func (z *Provider) runConfirmPass(ctx context.Context) {
	for !z.holdsChain(ctx) {
		if !loops.Sleep(ctx, confirmPassChainPoll) {
			return
		}
	}
	interval := z.cfg.Pacing.Selection
	if interval == 0 {
		interval = SelectionInterval
	}
	retries := loops.Attempts[uint16]{
		Backoff: loops.Backoff{Base: confirmPassRetry, Max: confirmPassWindows * interval},
	}
	// started marks the pass's first run, when every held entry is confirmed;
	// pending holds the interfaces whose confirm is still to land.
	started := false
	pending := make(map[uint16]bool)
	for {
		entries, err := z.env.Store.All(ctx)
		if err != nil {
			slog.Error("Reading the link store", "err", err)
		} else {
			now := time.Now()
			for _, l := range entries {
				if !l.Live() || !l.Remote.IsValid() || l.NeighborIA.IsZero() {
					delete(pending, l.IfID)
					retries.Forget(l.IfID)
					continue
				}
				if started && !pending[l.IfID] || !retries.Due(l.IfID, now) {
					continue
				}
				if z.confirmEntry(ctx, l) {
					delete(pending, l.IfID)
					retries.Forget(l.IfID)
				} else {
					pending[l.IfID] = true
					retries.Tried(l.IfID, now)
				}
			}
			started = true
		}
		if started && len(pending) == 0 {
			// The pass is complete — every held entry answered. The loop's
			// contract is to run until the context ends, so it holds here
			// rather than logging an exit.
			<-ctx.Done()
			return
		}
		if !loops.Sleep(ctx, confirmPassRetry) {
			return
		}
	}
}

// confirmEntry sends one held entry's link request over the link's one-hop
// path — the peer's control service addressed by it, the dial naming the
// entry's own interface so the link's verdict gates nothing — and lands the
// reply's side: the address the link observes the peer at, else the peer's
// recorded addresses under the claim rule, the established state a
// candidate was waiting on, and the mode the peer holds the link in, so a
// restart finds both ends in one mode. The request asks for the mode an
// established entry holds; for a candidate — a joiner's seed, a revived
// entry — it asks for the link active while the node's active up links are
// fewer than the floor, the floor's activation at once, so a joiner's first
// links carry the beacons it serves its own joiners from its handshake on.
func (z *Provider) confirmEntry(ctx context.Context, l *links.Link) bool {
	rpcCtx, cancel := context.WithTimeout(ctx, EstablishTimeout)
	defer cancel()
	peer := &scion.Addr{IA: l.NeighborIA, Service: addr.SvcCS}
	mode := l.Mode
	if l.State == links.StateCandidate && z.belowFloor(ctx) {
		mode = links.ModeActive
	}
	reply, err := z.linker.Link(rpcCtx, peer, l, mode)
	if err != nil {
		slog.Debug("The confirm pass did not answer", "neighbor", l.NeighborIA, "err", err)
		return false
	}
	remote, err := netip.ParseAddrPort(reply.LocalAddr)
	if err != nil {
		slog.Error("The link reply carries a malformed address", "err", err)
		return false
	}
	// The reply lands the peer's side on the entry as the table holds it,
	// whatever the entry was when the request left: a link retired while the
	// request was in flight stands established again, and an entry whose side
	// already matches writes nothing.
	state := z.linkState.Latest()
	landed, err := z.table().establish(ctx, l.IfID, peerSide{
		remote:     observedOr(state, l.IfID, recordedLinkAddr(remote, claimFallback(l))),
		remoteIfID: uint16(reply.IfId),
		mode:       links.Mode(reply.Mode),
	})
	if err != nil {
		slog.Error("Recording a confirmed entry", "neighbor", l.NeighborIA, "err", err)
		return false
	}
	*l = *landed
	slog.Info("Confirmed a held entry", "neighbor", l.NeighborIA,
		"local", l.Local, "remote", l.Remote, "interface", l.IfID, "mode", l.Mode)
	return true
}

// belowFloor reports whether the node's active links whose verdicts are up
// are fewer than NeighborFloor, by the table as it stands; a table it cannot
// read reports false.
func (z *Provider) belowFloor(ctx context.Context) bool {
	entries, err := z.env.Store.All(ctx)
	if err != nil {
		slog.Error("Reading the link store", "err", err)
		return false
	}
	state := z.linkState.Latest()
	up := 0
	for _, l := range entries {
		if l.State == links.StateEstablished && l.Active() && state.Up(l.IfID) {
			up++
		}
	}
	return up < NeighborFloor
}

// repunch punches a down link again, within the directory the link joins,
// and records both ends' current reflexive addresses on its entry. The
// punch leaves from a fresh link address — the link's own socket stays
// bound until the entry lands — and the entry keeps its interface ID, so the
// routes through the link carry again once the confirm lands. A failed
// punch changes nothing: the link stays down for the next attempt or the
// selection's retirement.
func (z *Provider) repunch(ctx context.Context, punch Puncher, l *links.Link, id bus.DirectoryID) {
	entries, err := z.env.Store.All(ctx)
	if err != nil {
		slog.Error("Reading the link store", "err", err)
		return
	}
	local, err := AllocateLinkAddr(z.cfg.Sockets, z.cfg.ControlHost, entries)
	if err != nil {
		slog.Error("Allocating a link address", "neighbor", l.NeighborIA, "err", err)
		return
	}
	fresh := *l
	fresh.Local = local
	punchCtx, cancel := context.WithTimeout(ctx, EstablishTimeout)
	defer cancel()
	theirs, ifID, err := punch.Establish(punchCtx, l.NeighborIA, id, &fresh)
	if err != nil {
		slog.Warn("The re-punch failed", "neighbor", l.NeighborIA, "interface", l.IfID, "err", err)
		return
	}
	// The punch took seconds, and its side lands in the step that writes, on
	// the link only while it is as the punch read it in what the punch
	// depended on. An entry another loop moved or retired meanwhile keeps that
	// change, and the punch's openings lapse.
	landed, err := z.table().change(ctx, l.IfID, func(cur *links.Link) error {
		if asPunched(cur) != asPunched(l) {
			return links.ErrChanged
		}
		cur.Local, cur.Remote, cur.RemoteIfID = local, theirs, ifID
		return nil
	})
	if errors.Is(err, links.ErrChanged) {
		slog.Info("The re-punched entry moved meanwhile", "neighbor", l.NeighborIA,
			"interface", l.IfID)
		return
	}
	if err != nil {
		slog.Error("Recording the re-punch", "neighbor", l.NeighborIA, "err", err)
		return
	}
	slog.Info("Punched a link again", "neighbor", l.NeighborIA, "interface", l.IfID,
		"local", landed.Local, "remote", landed.Remote)
	z.confirmLanded(ctx, landed)
}

// asPunched is the link in what a re-punch depends on: its state and its two
// addresses, where its openings went and whether the link still stands to
// carry them. Everything else may change while the punch is in flight — a
// drain turns the mode — and the punch's side lands beside that change.
func asPunched(l *links.Link) links.Link {
	return links.Link{Local: l.Local, Remote: l.Remote, State: l.State}
}

// claimFallback returns the address a wildcard reply's record falls back
// to: the rendezvous the entry dialed, the address the entry itself proved
// answering, else the recorded remote.
func claimFallback(l *links.Link) netip.AddrPort {
	if l.Rendezvous.IsValid() {
		return l.Rendezvous
	}
	return l.Remote
}

// observedOr returns the address the interface's link last observed its
// peer at, else the fallback: the observation is the peer's socket as its
// packets cross every NAT between, where a claim names only the
// socket the peer bound.
func observedOr(state bus.LinkState, ifID uint16, fallback netip.AddrPort) netip.AddrPort {
	if ap := state.Observed(ifID); ap.IsValid() {
		return ap
	}
	return fallback
}

// revivable reports whether a stranded node re-dials a retired entry. A
// named entry is re-dialed while no live entry names its neighbor, so a
// revival never doubles a live neighbor. An unnamed entry is re-dialed only
// when it records the rendezvous address it was seeded with: the entries a
// joiner's first claim mints on the acceptor name no peer. Either waits
// while the passive entries fill their bound: a revived entry is passive.
func revivable(entries []*links.Link, l *links.Link) bool {
	if passiveLinks(entries) >= PassiveBound {
		return false
	}
	if l.NeighborIA.IsZero() {
		return l.Rendezvous.IsValid()
	}
	return !liveNeighbor(entries, l.NeighborIA)
}

// silent reports whether a live candidate's link has been down a candidate
// window, the state the dial loop dials it again from: the entry is older
// than the candidate window, and the link's verdict has stood down a window
// since the loop first found it so — the verdict says up or down and never
// since when, so the loop keeps the time itself. A candidate within its
// window is left to its link.
func (z *Provider) silent(l *links.Link, now time.Time) bool {
	if l.State != links.StateCandidate || !l.Remote.IsValid() {
		delete(z.downSince, l.IfID)
		return false
	}
	window := z.cfg.Pacing.CandidateWindow
	if window == 0 {
		window = CandidateWindow
	}
	if now.Sub(l.Created) <= window {
		return false
	}
	if z.linkState.Latest().Up(l.IfID) {
		delete(z.downSince, l.IfID)
		return false
	}
	since, seen := z.downSince[l.IfID]
	if !seen {
		if z.downSince == nil {
			z.downSince = make(map[uint16]time.Time)
		}
		z.downSince[l.IfID] = now
		return false
	}
	return now.Sub(since) > window
}

// localHeld reports whether a live entry other than l holds l's local
// address.
func localHeld(entries []*links.Link, l *links.Link) bool {
	for _, e := range entries {
		if e.IfID != l.IfID && e.Live() && e.Local == l.Local {
			return true
		}
	}
	return false
}

// linkClient establishes links in-band over the peer client's mutually
// verified one-hop channel — the drafts' client machinery consumed as a
// library, a client per request over the channel's transport, which reuses
// the connection of the peer's authority. The one-hop dial is the point, and
// it names the entry's own interface: the request rides the direct link of
// the entry it confirms whatever the link's verdict — the confirm is the
// authenticated instrument that restores the locator a down verdict waits
// on, so gating its egress on the verdict would deadlock the very recovery
// it serves — and the underlay source the peer's link observes is the
// requester's link socket and not a transit's address. Each request tells
// the peer how the node sees it on the link and whether its rendezvous port
// answered there, and each reply tells the node the same of itself.
type linkClient struct {
	peer topology.PeerChannel
	// links is the link state topic, whose observation of each link's peer
	// the requests carry; echo checks a rendezvous address; seen records
	// what each reply reports.
	links *bus.Topic[bus.LinkState]
	echo  func(ctx context.Context, target netip.AddrPort) bool
	seen  func(ifID uint16, observed netip.AddrPort, answered bool)
	// newClient returns a client of the link service at the authority for
	// one request; nil builds one over the peer client's one-hop channel.
	newClient func(authority string) nodev1connect.LinkServiceClient
}

var _ LinkRequester = (*linkClient)(nil)

// client returns a client of the link service at the authority for one
// request.
func (c *linkClient) client(authority string) nodev1connect.LinkServiceClient {
	if c.newClient != nil {
		return c.newClient(authority)
	}
	return nodev1connect.NewLinkServiceClient(connect.NewClient(
		connecthttp.NewTransport(c.peer.OneHopClient(), "https://"+authority,
			scionrpc.CompressionV2()...)))
}

// Link asks the peer to admit the entry's link and to hold it in the mode,
// offering the requester's link address and interface ID beside how it sees
// the peer on the link — the link's observation, else the entry's locator —
// and whether the peer's rendezvous port answered at that host, and answers
// the peer's side of it, the mode the peer holds it in among them, once it
// recorded what the reply reports of the node.
func (c *linkClient) Link(
	ctx context.Context, peer *scion.Addr, l *links.Link, mode links.Mode,
) (*nodev1.LinkReply, error) {

	theirs := c.links.Latest().Observed(l.IfID)
	if !theirs.IsValid() {
		theirs = l.Remote
	}
	if !theirs.IsValid() {
		return nil, fmt.Errorf("the entry of %s names no address of its peer", l.NeighborIA)
	}
	authority := scionrpc.PeerAuthority(&scion.Addr{
		IA:      peer.IA,
		Addr:    peer.Addr,
		Service: peer.Service,
		IfID:    l.IfID,
	})
	clt := c.client(authority)
	reply, err := clt.Request(ctx, &nodev1.LinkRequest{
		LocalAddr:          l.Local.String(),
		IfId:               uint32(l.IfID),
		Observed:           theirs.String(),
		RendezvousAnswered: c.echo(ctx, netip.AddrPortFrom(theirs.Addr(), RendezvousPort)),
		Mode:               nodev1.LinkMode(mode),
	})
	if err != nil {
		return nil, err
	}
	if _, ok := nodev1.LinkMode_name[int32(reply.Mode)]; !ok {
		return nil, fmt.Errorf("the peer's reply names an unknown link mode %d", reply.Mode)
	}
	mine, err := netip.ParseAddrPort(reply.Observed)
	if err != nil {
		return nil, fmt.Errorf("reading the peer's observation of the node: %w", err)
	}
	c.seen(l.IfID, mine, reply.RendezvousAnswered)
	return reply, nil
}
