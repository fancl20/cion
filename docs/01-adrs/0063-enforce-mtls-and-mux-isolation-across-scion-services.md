# Enforce mutual TLS and handshake-regime mux isolation across SCION services

*   Status: accepted
*   Date: 2026-11-24
*   Intents: [product](/docs/00-intent/product.md), [engineering](/docs/00-intent/engineering.md), [governance](/docs/00-intent/governance.md)
*   Specs: [security](/docs/02-specs/security.md), [architecture](/docs/02-specs/architecture.md)

[TOC]

## Context and problem statement

Under the [product intent](/docs/00-intent/product.md),
[engineering intent](/docs/00-intent/engineering.md), and
[governance intent](/docs/00-intent/governance.md), CION nodes discover
neighbors over an unauthenticated underlay, receive propagated Path
Construction Beacons, and acquire working multi-hop SCION forwarding paths to
the founding core before passing admission or holding an operational
certificate chain
([ADR-0053](/docs/01-adrs/0053-adopt-single-node-per-as-scion-architecture.md),
[ADR-0056](/docs/01-adrs/0056-form-topology-and-adapt-paths-from-active-measurements-and-replicated-directory.md)),
while serving endhosts through standard Tailscale client coordination and
encrypted WireGuard relays
([ADR-0057](/docs/01-adrs/0057-serve-hosts-and-operators-through-tailnet-coordination-wireguard-relays-and-passkey-portal.md)).
Likewise, under founder-anchored membership
([ADR-0055](/docs/01-adrs/0055-anchor-network-trust-in-founder-governed-trc-and-membership-chains.md)),
a removed node may still hold an unexpired operational chain issued by an
onboarded authoritative core while holding a valid forwarding path to the
founder.

Two narrow bootstrap exceptions legitimately accept connections without a
verified client certificate on the SCION control endpoint:

*   **Founding-core WebPKI bootstrap:** allows an unenrolled joiner to fetch
    base trust material and request initial chain enrollment.
*   **Pre-TRC joiner reception:** allows a joining node that has not yet pinned
    its base TRC to receive initial beacons so it can learn a bootstrap route
    toward a core.

When those two unauthenticated TLS handshake regimes dispatch onto the same
HTTP multiplexer as mutually verified member channels — or when peer-identity
middleware forwards unauthenticated requests to individual handlers — any RPC
procedure or HTTP mount that omits an explicit peer-identity check (or trusts
the SCION packet source `ISD-AS` header independently of the verified peer
certificate) becomes reachable by unenrolled, unpinned, or removed callers
across any multi-hop SCION path. How should CION structurally guarantee that
every internal SCION service and mounted application fails closed against
unauthenticated and source-spoofing callers without breaking bootstrap or
Tailscale client connectivity?

## Decision drivers

*   **Operator sovereignty and endpoint-only payload trust (`product`):**
    Prevent unenrolled joiners and removed nodes with forwarding paths to the
    founding core from scraping telemetry, querying or registering path
    segments, triggering outbound trust-material callbacks, injecting beacons
    into TRC-pinned nodes, or reading application directories.
*   **Automatic convergence after admission (`product`) and Tailscale client
    relay compatibility
    ([ADR-0057](/docs/01-adrs/0057-serve-hosts-and-operators-through-tailnet-coordination-wireguard-relays-and-passkey-portal.md)):**
    Preserve joiner bootstrap over SCION as well as standard Tailscale client
    netcheck probing and DERP fallback relay operation on the founding core's
    HTTPS surface.
*   **Soundness, local reasoning and clarity, and external behavioral evidence
    (`engineering`):** Enforce peer authentication, handshake-regime isolation,
    source-`ISD-AS` corroboration, and transport-seam exclusivity structurally
    rather than through per-handler discipline, backed by static boundary
    checks and adversarial multi-hop behavioral probes.
*   **Stratified commitment and canonical authority (`governance`):** Express
    handshake-regime multiplexer isolation, source-to-certificate identity
    binding, and component transport-seam boundaries as closed Layer 2
    security and architecture invariants.

## Considered options

*   **Shared endpoint multiplexer with per-handler peer checks:** Keep a single
    HTTP multiplexer across WebPKI, unpinned, and verified-mTLS connections and
    audit individual RPC and HTTP handlers for peer-identity assertions.
*   **Regime-partitioned SCION multiplexers, fail-closed peer middleware,
    source-to-certificate binding, transport-seam exclusivity, and DERP
    client-key gating:** Isolate WebPKI bootstrap and pre-TRC unpinned
    connections onto dedicated minimal multiplexers, fail closed in peer
    middleware and default HTTP/3 serving, bind SCION source `ISD-AS` to
    certificate `ISD-AS`, confine TLS and HTTP/3 listeners to audited seams,
    and restrict the HTTPS DERP relay to registered client keys.
*   **Regime-partitioned SCION multiplexers, fail-closed peer middleware,
    source-to-certificate binding, transport-seam exclusivity, and unmodified
    DERP relay for encrypted WireGuard frames.**

## Decision outcome

Chosen option: **Regime-partitioned SCION multiplexers, fail-closed peer
middleware, source-to-certificate binding, transport-seam exclusivity, and
unmodified DERP relay for encrypted WireGuard frames**, realized as follows:

1.  **Handshake-regime multiplexer isolation and pre-pin retirement:** SCION
    HTTP/3 endpoints partition request routing into three disjoint regimes:
    *   *Bootstrap (WebPKI TLS at the founding core):* exposes only
        `TrustMaterialService` and `ChainRenewalService`.
    *   *Unpinned (server prior to pinning its base TRC):* exposes only
        `SegmentCreationService` (`Beacon`), and retires any connection
        accepted before TRC pinning at its next request as soon as the base TRC
        is pinned locally.
    *   *Verified member (mutually verified TRC-anchored chain, plus founder
        membership when enabled):* wraps all control, topology, voting,
        telemetry, and application handlers behind fail-closed peer-identity
        middleware (`403 Forbidden` when unverified). Default SCION HTTP/3
        serving populates only the verified-member regime.
2.  **Transport-to-certificate and payload identity binding:** Verified peer
    identity is withheld unless the SCION packet source `ISD-AS` equals the
    verified leaf certificate's subject `ISD-AS`. Once TRC-pinned, `Beacon`
    reception and `SegmentsRegistration` require the authenticated peer
    `ISD-AS` to match the segment's last-hop `ISD-AS` (fetching missing
    registration trust material solely from that authenticated registrant), and
    topology `DirectoryService` synchronization requires the authenticated peer
    `ISD-AS` to match the neighbor bound to the arrival link interface.
3.  **Transport-seam exclusivity and mechanical verification:** Core (outside
    the WebPKI component), module, and application components are prohibited
    from importing raw TLS or HTTP/3 packages directly, confining SCION QUIC
    and HTTP/3 server listeners to the shared SCION RPC channel seam,
    regime-partitioned bootstrap wiring to service assembly, TLS listeners to
    the WebPKI component, and HTTP servers to the WebPKI, coordination, and
    local proxy surfaces, verified statically alongside reflection-driven live
    adversarial surface probes.
4.  **Unmodified DERP relay for encrypted WireGuard frames:** Coordination
    disables UDP STUN on its embedded DERP region so Tailscale client netcheck
    probes `/derp` over HTTPS with freshly generated ephemeral node keys, and
    home nodes connect their DERP bridges concurrently with directory
    publication; `/derp` therefore remains ungated at the DERP client-key layer
    because it forwards only opaque WireGuard ciphertext dropped by home-node
    WireGuard devices unless keyed to an admitted host entry.

### Positive consequences

*   Unenrolled joiners with multi-hop paths to the founding core and removed
    members holding unexpired authoritative-core chains are blocked at the TLS
    and multiplexer boundary across all member-only SCION services and mounts.
*   Future RPC services and HTTP mounts inherit fail-closed mutual TLS and
    transport-seam enforcement by default, and pre-pin joiner connections
    cannot linger past TRC pinning.
*   Standard Tailscale clients retain working HTTPS netcheck probes and DERP
    fallback connectivity without startup races.

### Negative consequences

*   SCION control endpoints maintain separate HTTP multiplexers per handshake
    regime rather than a single shared router, and unauthenticated clients can
    still exchange opaque DERP relay frames bounded by DERP server connection
    limits without decrypting or injecting WireGuard traffic.

## Pros and cons of the options

### Shared endpoint multiplexer with per-handler peer checks

*   Good, because endpoint construction uses a single HTTP router.
*   Bad, because any mounted handler or future RPC procedure that omits an
    explicit check is immediately reachable over the founding core's WebPKI
    bootstrap channel or an unpinned joiner handshake.

### Regime-partitioned SCION multiplexers with DERP client-key gating

*   Good, because both SCION RPC endpoints and HTTPS DERP connections reject
    unknown keys at session setup.
*   Bad, because Tailscale client netcheck probes `/derp` using ephemeral node
    keys when UDP STUN is disabled and home-node DERP bridges connect
    concurrently with directory publication, breaking Tailscale client liveness
    and fallback startup.

### Regime-partitioned SCION multiplexers with unmodified DERP relay

*   Good, because it structurally enforces fail-closed mutual TLS, source
    `ISD-AS` binding, transport-seam exclusivity, and immediate pre-pin
    retirement across every SCION service while keeping Tailscale client
    netcheck and encrypted WireGuard relay intact.
*   Bad, because DERP admission relies on WireGuard's cryptographic peer table
    at home-node devices rather than pre-filtering ephemeral prober keys at the
    HTTPS relay.
