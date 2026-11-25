package services

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/scionproto/scion/pkg/addr"

	"github.com/fancl20/cion/pkg/core/trust"
	"github.com/fancl20/cion/pkg/libs/underlay"
	measured "github.com/fancl20/cion/pkg/modules/topology/impl/measured"
)

const bootstrapDomainLookupTimeout = 2 * time.Second

// prepareTopology selects the topology provider and, on a first start,
// completes the node's provisional ISD draw. When a first-start local node
// omits --topology.neighbor under the measured provider, prepareTopology
// auto-fills Neighbors from local-network broadcast discovery first and
// --trust.domain resolution second before handing them to the provider,
// leaving measured.Provider's Neighbors path unchanged.
func (n *node) prepareTopology(ctx context.Context, created bool) error {
	if !created {
		return n.selectProvider()
	}
	autoFill := n.cfg.role == trust.ASTypeNormal &&
		n.cfg.LinkSet == "" &&
		len(n.cfg.Neighbors) == 0

	var ia addr.IA
	var err error
	if autoFill {
		ia, err = n.completeAutoFilledIdentity(ctx)
	} else {
		if err := n.selectProvider(); err != nil {
			return err
		}
		ia, err = n.topology.CompleteIdentity(ctx, n.ident.ia)
	}
	if err != nil {
		return err
	}
	n.ident.ia = ia
	// Founding cores, joining cores (whose voting and root certificates bind
	// the completed ISD-AS at assembly), and static link-set nodes persist at
	// once; a measured local joiner defers writing IAFile until a verified TRC
	// of the adopted ISD enters trust.db, so an unauthenticated UDP reply
	// cannot permanently lock the state directory to a spoofed ISD.
	if n.cfg.role == trust.ASTypeNormal && n.cfg.LinkSet == "" {
		n.iaPending.Store(true)
		return nil
	}
	return trust.PersistIA(n.cfg.State, ia)
}

// autoFillEmptyLinks discovers bootstrap neighbors after openState when a
// restarting measured local node carries no explicit --topology.neighbor and
// holds zero stored link entries (for instance after a prior boot persisted
// IAFile upon TRC verification and stopped before Seed wrote links.db).
func (n *node) autoFillEmptyLinks(ctx context.Context) error {
	if n.cfg.role != trust.ASTypeNormal || n.cfg.LinkSet != "" || len(n.cfg.Neighbors) > 0 {
		return nil
	}
	entries, err := n.linkStore.All(ctx)
	if err != nil {
		return fmt.Errorf("reading link store: %w", err)
	}
	if len(entries) > 0 {
		return nil
	}
	neighbors, err := discoverBootstrapNeighbors(
		ctx, n.sockets, n.cfg.controlAddr.Addr(), n.cfg.Domain, n.cfg.Pacing.BroadcastWait)
	if err != nil {
		return err
	}
	n.cfg.Neighbors = neighbors
	return n.selectProvider()
}

func (n *node) completeAutoFilledIdentity(ctx context.Context) (addr.IA, error) {
	bindHost := n.cfg.controlAddr.Addr()
	lanPeers, err := measured.DiscoverBroadcast(
		ctx, n.sockets, bindHost, n.cfg.Domain, n.cfg.Pacing.BroadcastWait)
	if err != nil {
		return 0, err
	}
	if len(lanPeers) > 0 {
		n.cfg.Neighbors = formatNeighbors(lanPeers)
		if err := n.selectProvider(); err != nil {
			return 0, err
		}
		ia, err := n.topology.CompleteIdentity(ctx, n.ident.ia)
		if err == nil {
			return ia, nil
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return 0, ctxErr
		}
	}
	domainPeers := resolveDomainNeighbors(ctx, n.sockets, bindHost, n.cfg.Domain, lanPeers)
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if len(lanPeers) == 0 && len(domainPeers) == 0 {
		return 0, fmt.Errorf("no bootstrap neighbor discovered on the local network "+
			"or via --trust.domain %q; pass --topology.neighbor", n.cfg.Domain)
	}
	if len(domainPeers) == 0 {
		return 0, fmt.Errorf("no bootstrap neighbor answered its rendezvous; retry once one does")
	}
	n.cfg.Neighbors = formatNeighbors(domainPeers)
	if mp, ok := n.topology.(*measured.Provider); ok {
		mp.SetNeighbors(n.cfg.Neighbors)
	} else if err := n.selectProvider(); err != nil {
		return 0, err
	}
	return n.topology.CompleteIdentity(ctx, n.ident.ia)
}

func discoverBootstrapNeighbors(
	ctx context.Context,
	sockets underlay.Sockets,
	bindHost netip.Addr,
	domain string,
	broadcastWait time.Duration,
) ([]string, error) {

	lanPeers, err := measured.DiscoverBroadcast(ctx, sockets, bindHost, domain, broadcastWait)
	if err != nil {
		return nil, err
	}
	if len(lanPeers) > 0 {
		return formatNeighbors(lanPeers), nil
	}
	domainPeers := resolveDomainNeighbors(ctx, sockets, bindHost, domain, nil)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(domainPeers) == 0 {
		return nil, fmt.Errorf("no bootstrap neighbor discovered on the local network "+
			"or via --trust.domain %q; pass --topology.neighbor", domain)
	}
	return formatNeighbors(domainPeers), nil
}

// resolveDomainNeighbors resolves domain (IP literal or family-matching DNS
// records) to rendezvous targets on measured.RendezvousPort, deduplicated in
// resolution order and omitting any target already in skip.
func resolveDomainNeighbors(
	ctx context.Context,
	sockets underlay.Sockets,
	bindHost netip.Addr,
	domain string,
	skip []netip.AddrPort,
) []netip.AddrPort {

	if domain == "" {
		return nil
	}
	bind := bindHost.Unmap()
	wildcard := bind.IsUnspecified()
	accept := func(a netip.Addr) (netip.AddrPort, bool) {
		a = a.Unmap()
		if !a.IsValid() || (!wildcard && a.BitLen() != bind.BitLen()) {
			return netip.AddrPort{}, false
		}
		return netip.AddrPortFrom(a, measured.RendezvousPort), true
	}
	if lit, err := netip.ParseAddr(domain); err == nil {
		if ap, ok := accept(lit); ok && !slices.Contains(skip, ap) {
			return []netip.AddrPort{ap}
		}
		return nil
	}
	lookupCtx, cancel := context.WithTimeout(ctx, bootstrapDomainLookupTimeout)
	defer cancel()
	addrs, err := sockets.Lookup(lookupCtx, "ip", domain)
	if err != nil {
		return nil
	}
	var out []netip.AddrPort
	for _, a := range addrs {
		ap, ok := accept(a)
		if !ok || slices.Contains(skip, ap) || slices.Contains(out, ap) {
			continue
		}
		out = append(out, ap)
		if len(out) >= measured.MaxNeighbors {
			break
		}
	}
	return out
}

func formatNeighbors(targets []netip.AddrPort) []string {
	out := make([]string, len(targets))
	for i, t := range targets {
		out[i] = t.String()
	}
	return out
}
