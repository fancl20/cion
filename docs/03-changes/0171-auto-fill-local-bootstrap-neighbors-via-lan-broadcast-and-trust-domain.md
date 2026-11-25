# Auto-fill local bootstrap neighbors via LAN broadcast and trust domain

*   Status: implemented
*   Date: 2026-11-25
*   Specs: [security](/docs/02-specs/security.md), [architecture](/docs/02-specs/architecture.md)
*   ADRs: [ADR-0056](/docs/01-adrs/0056-form-topology-and-adapt-paths-from-active-measurements-and-replicated-directory.md), [ADR-0064](/docs/01-adrs/0064-tag-rendezvous-broadcast-probes-with-trust-domain-digest.md)

[TOC]

## Summary

This change implements
[ADR-0064](/docs/01-adrs/0064-tag-rendezvous-broadcast-probes-with-trust-domain-digest.md)
and auto-fills `--topology.neighbor` in `internal/services` when `cion run
local` starts without explicit neighbors and holds no stored links. It probes
active IPv4 subnet broadcast addresses on UDP `:30043` with a padded binding
`RendezvousRequest` carrying `SHA-256(--trust.domain)` (answered only by
enrolled, TRC-anchored acceptors of the matching domain) and falls back to
resolving `--trust.domain` (IP literal or family-matching DNS records) on
`:30043`, passing the resulting neighbor addresses into `measured.Provider`
through its existing `Neighbors` configuration without altering
`CompleteIdentity` or `Seed`.

## Motivation

Every joining node already specifies `--trust.domain`. Requiring operators of
every new `cion run local` node to also look up and pass `--topology.neighbor`
manually duplicates reachability facts already available on the local LAN (even
behind NATs where WAN hairpinning fails) or in DNS on `--trust.domain`, whereas
treating zero-neighbor startup as argument auto-fill in `internal/services`
keeps `cion run core` tier selection explicit and leaves `measured.Provider`'s
neighbor lifecycle unchanged.

### Goals

*   Extend `node.v1.RendezvousRequest` with `bytes domain_tag = 6` (`32`-byte
    SHA-256 digest of `--trust.domain`), failing closed unless carried on a
    padded binding request to an enrolled, TRC-anchored acceptor of the matching
    domain.
*   Add an `underlay.Sockets` broadcast seam (`BroadcastAddrs` / `Broadcasts`)
    and L2-scoped virtual-time broadcast delivery in
    `internal/testnetwork/fabric`.
*   Auto-fill `Neighbors` in `internal/services` (`prepareTopology` on first
    start and `autoFillEmptyLinks` after `openState` when `links.db` holds zero
    entries) when a local node omits `--topology.neighbor` (and
    `--topology.link-set`), preferring LAN broadcast peers before resolving
    `--trust.domain`, and skipping auto-fill whenever `links.db` already holds
    stored entries.

### Non-goals

*   Auto-filling `--topology.neighbor` on `cion run core`, where omitting
    `--topology.neighbor` continues to select the founding core role over a
    joining authoritative core.
*   Modifying `measured.Provider`'s `CompleteIdentity` or `Seed` state machines
    or IPv6 multicast discovery (IPv6-only binds skip IPv4 broadcast and resolve
    `--trust.domain` `AAAA` records or use explicit `--topology.neighbor`).

## Design

*   **Domain-tagged broadcast probes**
    ([rendezvous.proto](/proto/node/v1/rendezvous.proto),
    [rendezvous.pb.go](/proto/node/v1/rendezvous.pb.go),
    [rendezvous.go](/pkg/modules/topology/impl/measured/rendezvous.go),
    [provider.go](/pkg/modules/topology/impl/measured/provider.go)):
    `RendezvousRequest` adds `DomainTag [32]byte` (`DomainTagOf(domain)`).
    `Marshal` and `ParseRendezvousRequest` reject `domain_tag` on non-binding
    requests and digests not equal to 32 non-zero bytes. `answerBinding`
    validates `req.DomainTag == r.cfg.DomainTag`, `r.cfg.Enrolled != nil`,
    `len(reply) <= size`, and `bySource` before evaluating `r.cfg.Enrolled()`
    (wired in `Provider.assemble` to `z.env.Engine.Chain` over local
    `trust.DBProvider` state) so unauthenticated packet floods cannot trigger
    unthrottled database or signature work. `DiscoverBroadcast` probes IPv4
    broadcast addresses and collects up to `MaxNeighbors` (`8`) unique
    non-wildcard `<peer-ip>:30043` replies (matching the `MaxNeighbors` cap on
    `resolveDomainNeighbors`).
*   **Underlay broadcast seam and fabric L2 broadcast**
    ([sockets.go](/pkg/libs/underlay/sockets.go),
    [broadcast.go](/pkg/libs/underlay/broadcast.go),
    [fabric.go](/internal/testnetwork/fabric/fabric.go)):
    `Sockets.Broadcasts` computes `ip | ^mask` across up, non-loopback
    `FlagBroadcast` IPv4 prefixes `/1`–`/30` (`255.255.255.255` fallback).
    `fabric.Node` sets `SetBroadcast(true)` on gVisor UDP sockets and fans
    `255.255.255.255` UDP datagrams out within the sender's L2 domain (same NAT
    inside set or same `/24` outside NATs, honoring per-pair taps and router
    inside source addresses).
*   **Service-layer `Neighbors` auto-fill**
    ([bootstrap.go](/internal/services/bootstrap.go),
    [controlplane.go](/internal/services/controlplane.go),
    [node.go](/internal/services/node.go),
    [config.go](/internal/services/config.go),
    [run_local.go](/cmd/cion/run_local.go)):
    When `role == ASTypeNormal && LinkSet == "" && len(Neighbors) == 0`,
    `prepareTopology` populates `n.cfg.Neighbors` on first start (`created`) by
    trying `DiscoverBroadcast` peers first and falling back to
    `resolveDomainNeighbors` (IP literal or family-filtered DNS records on
    `:30043`) if no LAN peer completes `CompleteIdentity`. On restarts
    (`!created`), `autoFillEmptyLinks` checks `n.linkStore.All(ctx)` after
    `openState` acquires database locks: `0` stored entries triggers auto-fill
    and refreshes `n.topology` so an aborted pre-`Seed` boot recovers, while
    non-empty `links.db` leaves `Neighbors` empty so `Seed` is a no-op.

## Alternatives

*   **Embed LAN and DNS fallback inside `measured.Provider`:** duplicates
    `Neighbors` iteration across `CompleteIdentity` and `Seed` and couples
    `Provider` to bootstrap UX policy that belongs in service assembly.
*   **Allow unenrolled TRC-pinned nodes to answer broadcast probes:** lets
    bystanders holding no operational chain attract LAN joiners.

## Verification

### Test plan

*   **Unit tests (`underlay`, `fabric`, `measured`, `services`, `cmd/cion`):**
    `TestSubnetBroadcast`, `TestBroadcastInterface`, and
    `TestSocketsBroadcastsSeamAndKernel` for IPv4 directed broadcast derivation;
    `TestBroadcastStaysWithinL2Domain` for virtual-time NAT, router, `Cut`, and
    `/24` L2 broadcast isolation in `fabric`;
    `TestRendezvousDomainTaggedBinding`,
    `TestDiscoverBroadcastFiltersByDomainAndPin`, and
    `TestAssembleGatesBroadcastRepliesOnEnrolledChain` for wire validation,
    nil/unenrolled/domain-mismatch refusal, anti-amplification, rate limiting,
    and fault containment; and `TestResolveDomainNeighbors` plus
    `TestAutoFillNeighborsPrefersLANAndFallsBackToDomain` for
    literal/v4-mapped/DNS filtering, LAN-before-DNS priority, multi-record
    failover, and non-re-seeding restarts.
*   **End-to-end labs (`internal/testnetwork/discovery_test.go`):**
    `TestJoinByDomainFallback` (cross-subnet zero-neighbor join via
    `--trust.domain` and restart resilience when DNS moves) and
    `TestJoinByLANBroadcastBehindNAT` (zero-neighbor join behind a
    port-restricted NAT via an enrolled LAN sibling while direct underlay
    traffic to the `--trust.domain` host is blackholed, ignoring a foreign
    network's core and an unenrolled responder on the same LAN).
*   **Targeted overlay mutation testing:** 36/36 mutations killed across Changes
    0170 and 0171 covering domain-tag wire/acceptor/rate-before-enroll gates,
    IPv4 broadcast derivation, `MaxNeighbors` peer caps,
    `prepareTopology`/`autoFillEmptyLinks` LAN/DNS auto-fill, burned-port
    preservation, and restart guards, cross-ISD rejection, and
    `iaPending`/`iaPinningTrustDB` TRC-gated persistence.
