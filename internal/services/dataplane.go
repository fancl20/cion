package services

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"runtime"
	"syscall"
	"time"

	"github.com/scionproto/scion/pkg/addr"

	"github.com/fancl20/cion/pkg/core/dataplane"
	"github.com/fancl20/cion/pkg/libs/loops"
	"github.com/fancl20/cion/pkg/libs/scionrpc"
	"github.com/fancl20/cion/pkg/modules/links"
)

// buffer sizes of the underlay sockets. They are fixed, not run flags: the
// OS caps them (net.core.rmem_max and friends), so a flag would promise a
// knob the kernel quietly ignores.
const (
	receiveBufferSize = 1 << 20
	sendBufferSize    = 1 << 20
)

// The generation swap's rebind retries. The serving generation's sockets close
// before the replacement binds the same addresses, and a replacement that
// fails is retried bindAttempts times, bindRetryPause apart. An external link
// whose address another socket holds — an establishment's dial or punch still
// in flight on the entry, which releases the address when it ends — is left
// unbound instead: the generation serves the other links, and the data plane
// loop rebuilds it from bindRetryPause doubling up to bindRetryMax until every
// link binds.
const (
	bindAttempts   = 10
	bindRetryPause = 100 * time.Millisecond
	bindRetryMax   = time.Minute
)

// DataplaneOptions carries the run command's data-plane tuning; BootApp
// uses the defaults. The fields map one to one onto the data plane's
// RunConfig and the per-link queue depth.
type DataplaneOptions struct {
	Processors int // RunConfig.NumProcessors
	BatchSize  int // RunConfig.BatchSize and the UDP provider's batch
	QueueSize  int // internal and external links' data egress queue depth
}

// DefaultDataplaneOptions returns the data-plane tuning the daemon and the
// ping client run with unless the run command overrides it.
func DefaultDataplaneOptions() DataplaneOptions {
	return DataplaneOptions{
		Processors: max(1, runtime.NumCPU()/2),
		BatchSize:  64,
		QueueSize:  1024,
	}
}

// generation is one serving data plane instance. The data plane's link set
// never mutates while serving: a membership change retires the serving
// generation and brings up its replacement, built from the link store's
// non-retired entries with each link's stable local address rebound
// identically — the swap invisible to the peers. A link whose address
// another socket still holds is left unbound, and a later generation binds
// it. A locator change is not a membership change: the serving generation
// re-aims the link in place, the locator live state its sends read at
// egress.
type generation struct {
	provider *dataplane.UDPProvider
	dp       *dataplane.DataPlane
	cancel   context.CancelFunc
	done     chan struct{} // closed when Serve returned
	// entries is the serving set the generation was built from, the
	// membership a store change is diffed against.
	entries []*links.Link
	// observations holds each serving interface's observation record, the
	// one its link continues.
	observations map[uint16]*dataplane.Observation
	// unbound lists the serving interfaces whose link address another
	// socket held when the generation bound its links; the generation
	// serves without them until the data plane loop's retry binds them.
	unbound []uint16
}

// carryObservations returns the observation records of a generation built
// from the serving entries. An established entry the previous generation
// served on the same local and remote addresses continues that generation's
// record: its peer is proven, and no other entry holds its flow. Any other
// entry starts a fresh record. A candidate's record ends with its
// generation, for the acceptor may hold a second candidate on one prober's
// flow, and an abandoned one would keep answering the flow at its last
// observation. A nil previous generation carries nothing.
func carryObservations(prev *generation, entries []*links.Link) map[uint16]*dataplane.Observation {
	served := make(map[uint16]*links.Link)
	if prev != nil {
		for _, l := range prev.entries {
			served[l.IfID] = l
		}
	}
	records := make(map[uint16]*dataplane.Observation, len(entries))
	for _, l := range entries {
		if p, ok := served[l.IfID]; ok && l.State == links.StateEstablished &&
			p.Local == l.Local && p.Remote == l.Remote {

			records[l.IfID] = prev.observations[l.IfID]
			continue
		}
		records[l.IfID] = new(dataplane.Observation)
	}
	return records
}

// reaim lands a locator change without a generational replacement: a store
// change whose serving set holds the same interfaces on the same local
// addresses re-aims each link whose remote moved, in place. It reports
// false — the change calls for the swap — on any membership or local
// address difference, and true with the generation's record advanced to
// the new locators. Retiring the plane per locator change would gap the
// very BFD session stream the design leans on; a re-aim is one store write
// and one field.
func (g *generation) reaim(entries []*links.Link) bool {
	if len(g.entries) != len(entries) {
		return false
	}
	built := make(map[uint16]*links.Link, len(g.entries))
	for _, l := range g.entries {
		built[l.IfID] = l
	}
	for _, l := range entries {
		b, ok := built[l.IfID]
		if !ok || b.Local != l.Local {
			return false
		}
		if b.Remote != l.Remote {
			g.provider.Aim(l.IfID, l.Remote)
		}
	}
	g.entries = entries
	return true
}

// stop gracefully retires the generation: the provider stops ingesting, the
// processors drain and exit, the links flush and their sockets close — and
// stop returns with the underlay addresses released.
func (g *generation) stop() {
	g.cancel()
	<-g.done
}

// setupMetrics creates the node's metrics, which every generation's
// interfaces count in and the group closes on its stop.
func (n *node) setupMetrics() error {
	metrics, err := dataplane.NewMetrics(n.ident.ia)
	if err != nil {
		return fmt.Errorf("creating metrics: %w", err)
	}
	n.group.Own("data plane metrics", metrics.Close)
	n.metrics = metrics
	return nil
}

// startGeneration builds and serves one data plane from the link store's
// serving entries: a provider, the internal link, one external link per
// entry, every service backend registered on the new provider. Its links
// continue the observation records carryObservations takes from prev, the
// generation it replaces; a nil prev hands on none. Its interfaces are the
// ones the metrics serve: each keeps the counters an earlier generation
// counted in, and a retired interface's series end. An external link whose
// address another socket holds is left unbound, the generation recording it
// and the metrics serving without it; any other failure fails the generation.
func (n *node) startGeneration(ctx context.Context, prev *generation) (*generation, error) {
	entries, err := n.servingLinks(ctx)
	if err != nil {
		return nil, err
	}
	observations := carryObservations(prev, entries)
	ifIDs := make([]uint16, 0, len(entries)+1)
	ifIDs = append(ifIDs, 0)
	for _, l := range entries {
		ifIDs = append(ifIDs, l.IfID)
	}
	counters := n.metrics.Serve(ifIDs...)
	provider := dataplane.NewUDPProvider(
		n.opts.BatchSize, receiveBufferSize, sendBufferSize, n.sockets, n.nudgeLinkState)
	provider.PaceBy(n.congestion)

	dlinks := make([]dataplane.Link, 0, len(entries)+1)
	internalLink, err := provider.NewInternalLink(
		n.cfg.internalAddr.String(), n.opts.QueueSize, counters[0])
	if err != nil {
		provider.Stop()
		return nil, fmt.Errorf("creating internal link: %w", err)
	}
	dlinks = append(dlinks, internalLink)
	var unbound []uint16
	for _, l := range entries {
		// Each serving link carries its BFD session — the monitor's, keyed by
		// interface ID and surviving the swap — and the verdict through it: the link
		// attaches its own raw writer, so the session's stream keeps leaving on the
		// rebound address. It continues its interface's observation record where
		// the previous generation hands one on.
		session := n.monitor.Session(l)
		link, err := provider.NewExternalLink(
			n.opts.QueueSize, session, observations[l.IfID],
			l.Local.String(), l.Remote.String(), l.IfID, counters[l.IfID],
		)
		if errors.Is(err, syscall.EADDRINUSE) {
			slog.Warn("A link's address is held; serving without the link",
				"interface", l.IfID, "local", l.Local, "err", err)
			unbound = append(unbound, l.IfID)
			continue
		}
		if err != nil {
			provider.Stop()
			return nil, fmt.Errorf("creating interface %d: %w", l.IfID, err)
		}
		dlinks = append(dlinks, link)
	}
	// A link the generation left unbound serves nothing, so the metrics serve
	// the interfaces of the links it built alone: the unbound link's series
	// end with the generation that served it last, and its counters start
	// from zero once a later generation binds it.
	if len(unbound) > 0 {
		bound := make([]uint16, 0, len(dlinks))
		for _, l := range dlinks {
			bound = append(bound, l.IfID())
		}
		n.metrics.Serve(bound...)
	}
	// The control service maps to the control endpoint's socket — the
	// registered service the drafts' service routing delivers to, so every
	// service-addressed packet, QUIC and resolution alike, reaches the
	// endpoint — beside whatever the applications registered through their
	// callback.
	if err := n.registerControlService(provider); err != nil {
		provider.Stop()
		return nil, fmt.Errorf("registering control service: %w", err)
	}
	if err := n.registerBackends(provider); err != nil {
		provider.Stop()
		return nil, fmt.Errorf("registering service backends: %w", err)
	}

	d, err := dataplane.NewDataPlane(n.ident.ia, n.ident.localHost, n.ident.key, provider, dlinks)
	if err != nil {
		provider.Stop()
		return nil, err
	}
	d.RunConfig = dataplane.RunConfig{
		NumProcessors:         n.opts.Processors,
		NumSlowPathProcessors: 1,
		BatchSize:             n.opts.BatchSize,
		ReceiveBufferSize:     receiveBufferSize,
		SendBufferSize:        sendBufferSize,
		Congestion:            n.congestion,
	}
	genCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	g := &generation{
		provider: provider, dp: d, cancel: cancel, done: done,
		entries: entries, observations: observations, unbound: unbound,
	}
	go func() {
		defer close(done)
		if err := d.Serve(genCtx); err != nil {
			slog.Error("Data plane generation exited", "err", err)
		}
	}()
	return g, nil
}

// serveGenerations is the data plane loop: it serves the generation boot
// built and, on each link-store change, lands it — a locator change re-aims
// the link in place, anything else retires the serving generation — stop
// ingest, drain, close — and brings up its replacement, the same link
// addresses rebound. While the serving generation leaves a link unbound, the
// loop also rebuilds it on the retry schedule, so the link serves once the
// socket that held its address lets go. The control plane never restarts:
// its sockets are its own, and it submits packets to the internal link's
// address, which each generation rebinds. A swap is packet loss measured in
// milliseconds; the QUIC connections of the control channel retransmit
// through it. The loop stops the serving generation before it returns.
func (n *node) serveGenerations(ctx context.Context, gen *generation) error {
	rebinds := loops.Attempts[struct{}]{
		Backoff: loops.Backoff{Base: bindRetryPause, Max: bindRetryMax},
	}
	retry := time.NewTimer(0)
	retry.Stop()
	defer retry.Stop()
	// schedule arms the retry while the serving generation leaves a link
	// unbound, and starts the schedule afresh once none is.
	schedule := func() {
		if len(gen.unbound) == 0 {
			rebinds.Forget(struct{}{})
			retry.Stop()
			return
		}
		now := time.Now()
		rebinds.Tried(struct{}{}, now)
		next, _ := rebinds.Next(struct{}{})
		retry.Reset(next.Sub(now))
	}
	schedule()
	for {
		select {
		case <-ctx.Done():
			gen.stop()
			return nil
		case <-n.linkChanges:
			entries, err := n.servingLinks(ctx)
			if err != nil {
				slog.Error("Reading the link store for the data plane", "err", err)
				continue
			}
			if gen.reaim(entries) {
				continue
			}
		case <-retry.C:
		}
		gen.stop()
		n.setGeneration(nil)
		var next *generation
		var err error
		for attempt := range bindAttempts {
			next, err = n.startGeneration(ctx, gen)
			if err == nil {
				break
			}
			slog.Warn("Building the replacement data plane", "attempt", attempt, "err", err)
			if !loops.Sleep(ctx, bindRetryPause) {
				return nil
			}
		}
		if err != nil {
			return fmt.Errorf("building the replacement data plane: %w", err)
		}
		gen = next
		n.setGeneration(gen)
		slog.Info("Swapped the data plane generation")
		schedule()
	}
}

// servingLinks reads the link store's serving entries.
func (n *node) servingLinks(ctx context.Context) ([]*links.Link, error) {
	entries, err := n.linkStore.All(ctx)
	if err != nil {
		return nil, fmt.Errorf("reading the link store: %w", err)
	}
	return links.Serving(entries), nil
}

// registerControlService registers the CS service on a data plane provider:
// the control endpoint's socket is the service's backend, so a packet
// addressed to the service destination — the peer RPCs' QUIC and the drafts'
// resolution requests alike — is delivered to the endpoint beside whose
// services the resolution answers.
func (n *node) registerControlService(provider *dataplane.UDPProvider) error {
	return provider.AddSvc(addr.SvcCS, n.deliveryHost(), scionrpc.EndpointPort)
}

// deliveryHost names the host the service registrations deliver to: the
// control host, or — under the wildcard bind — the internal address's, the
// host the internal link already sends from and every wildcard-bound
// receiver covers; the operating system's wildcard-means-loopback delivery
// convention is no contract.
func (n *node) deliveryHost() addr.Host {
	if n.cfg.controlAddr.Addr().IsUnspecified() {
		return addr.HostIP(n.cfg.internalAddr.Addr())
	}
	return addr.HostIP(n.cfg.controlAddr.Addr())
}

// backend is one service registration the applications own.
type backend struct {
	svc  addr.SVC
	port uint16
}

// registerBackends re-registers the applications' service backends on a new
// provider; the CS registration is discovery's own.
func (n *node) registerBackends(provider *dataplane.UDPProvider) error {
	host := n.deliveryHost()
	n.backendsMtx.Lock()
	defer n.backendsMtx.Unlock()
	for _, b := range n.backends {
		if err := provider.AddSvc(b.svc, host, b.port); err != nil {
			return err
		}
	}
	return nil
}

// registerSvc registers one of the applications' sockets as a SCION service
// in this AS — on the serving provider and on every generation to come.
func (n *node) registerSvc(svc addr.SVC, port uint16) error {
	host := n.deliveryHost()
	n.backendsMtx.Lock()
	defer n.backendsMtx.Unlock()
	n.backends = append(n.backends, backend{svc: svc, port: port})
	if n.gen != nil {
		return n.gen.provider.AddSvc(svc, host, port)
	}
	return nil
}

// unregisterSvc deregisters a socket registerSvc registered.
func (n *node) unregisterSvc(svc addr.SVC, port uint16) error {
	host := n.deliveryHost()
	n.backendsMtx.Lock()
	defer n.backendsMtx.Unlock()
	kept := n.backends[:0]
	for _, b := range n.backends {
		if b.svc == svc && b.port == port {
			continue
		}
		kept = append(kept, b)
	}
	n.backends = kept
	if n.gen != nil {
		return n.gen.provider.DelSvc(svc, host, port)
	}
	return nil
}

// setGeneration records the serving generation, with the observation
// records its links continue, under the lock the service registration
// callbacks and the link state read them by, and nudges the link state: the
// links that started a fresh record observe afresh. A nil generation, a
// swap's gap, keeps the last one's records.
func (n *node) setGeneration(g *generation) {
	n.backendsMtx.Lock()
	n.gen = g
	if g != nil {
		n.observations = g.observations
	}
	n.backendsMtx.Unlock()
	n.nudgeLinkState()
}

// notifyLinkChange is the link store's signal, run after every write: it
// wakes the data plane loop, which lands the write as a generation swap,
// and nudges the link state. A burst of writes coalesces in the one-slot
// channel.
func (n *node) notifyLinkChange() {
	select {
	case n.linkChanges <- struct{}{}:
	default:
	}
	n.nudgeLinkState()
}
