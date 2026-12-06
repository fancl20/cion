# System architecture specification

This document is the normative **Declaration** of the CION node and network
architecture, grounded in the [product intent](/docs/00-intent/product.md) and
the [engineering intent](/docs/00-intent/engineering.md), and paired with the
[security specification](/docs/02-specs/security.md).

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD",
"SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be
interpreted as described in [RFC 2119](https://www.ietf.org/rfc/rfc2119.txt)
and [RFC 8174](https://www.ietf.org/rfc/rfc8174.txt).

[TOC]

## System model

A CION network consists of autonomous nodes, pairwise UDP/IP underlay links, and
client endhosts:

*   **One node, one AS, one process:** Each node MUST execute as a single
    userspace OS process representing exactly one SCION Autonomous System (AS)
    in one Isolation Domain (ISD), requiring no host kernel packet-forwarding,
    routing-table, or virtual-interface privileges. Each AS MUST hold one of
    three tiered roles: founding `core` (authoritative with regular and
    sensitive TRC voting rights), onboarded `authoritative` core (core routing
    and chain renewal with regular TRC voting rights), or `normal` non-core AS.
*   **Stateless packet-carried forwarding:** Data-plane packets MUST carry their
    forwarding path in the SCION packet header, and forwarding nodes MUST NOT
    maintain per-destination routing tables.

## Component roofs and dependency rules

Packages under `/pkg/` reside beneath four component roofs, each accompanied by
a `walk_test.go` suite asserting roof membership and enforced import boundaries:

1.  **Node core (`/pkg/core/`):** Mechanisms required for network-wide
    interoperability regardless of local operator policy. Intra-repository
    production imports in `/pkg/core/` MUST reference only `/pkg/libs/`, module
    contracts (`/pkg/modules/<name>`), sibling `/pkg/core/` packages, or
    `/proto/`, and MUST NOT import module implementations
    (`/pkg/modules/<name>/impl/...`), `/pkg/apps/`, `/internal/`, or `/cmd/`.
2.  **Shared libraries (`/pkg/libs/`):** Reusable protocol, cryptographic,
    transport, event-bus, and statistical-evidence building blocks shared across
    roofs. Intra-repository production imports MUST reference only sibling
    `/pkg/libs/` packages and module contracts (`/pkg/modules/<name>`), and MUST
    NOT import `/pkg/core/`, module `impl` packages, `/pkg/apps/`, `/proto/`,
    `/internal/`, or `/cmd/`.
3.  **Modules (`/pkg/modules/`):** Pluggable storage, policy, and topology
    seams, each exposing a contract package `/pkg/modules/<name>` declaring
    `Kind: storage|policy|source` in its package comment, with concrete
    providers isolated beneath `/pkg/modules/<name>/impl/<provider>` and
    verified against a shared contract test suite under `impl/`. Module
    contracts MUST NOT import module `impl` packages, `/pkg/apps/`,
    `/internal/`, or `/cmd/`; module `impl` packages MUST NOT import other
    modules' `impl` packages, `/pkg/apps/`, `/internal/`, or `/cmd/`.
4.  **Applications (`/pkg/apps/`):** Optional node-resident services offered to
    endhosts, operators, or the mesh, registered in `/pkg/apps/`'s closed
    application table. Concrete application packages (`/pkg/apps/<name>/...`)
    MUST NOT import the `/pkg/apps` table root package, module `impl` packages,
    `/internal/`, `/cmd/`, or any sibling application not declared in their
    table entry's `Requires` list.

Production packages outside `/internal/services` MUST NOT import module `impl`
packages; supervision (`/internal/supervise`) and CLI commands (`/cmd/cion`)
invoke the composed services without importing module `impl` packages directly.
Production packages in `/pkg/core/` (outside `/pkg/core/webpki`),
`/pkg/modules/`, and `/pkg/apps/` MUST NOT import `crypto/tls` or
`github.com/quic-go/quic-go/http3` directly, speaking SCION TLS and HTTP/3
exclusively through `/pkg/libs/scionrpc`. Regime-partitioned
`scionrpc.ServeEndpoint` dispatch and `EndpointTLSConfig.WebPKI` wiring MUST
reside exclusively in `/internal/services` (and `/pkg/libs/scionrpc`), QUIC and
HTTP/3 server listeners MUST reside exclusively in `/pkg/libs/scionrpc`, TLS
listeners MUST reside exclusively in `/pkg/core/webpki`, and HTTP servers MUST
reside exclusively in `/pkg/core/webpki`, `/pkg/apps/coordination`, and
`/pkg/apps/mihomo`.

### Core members

`/pkg/core/` MUST contain exactly six member packages:

*   `dataplane` — forwards SCION packets across serving link-set generations,
    records observed inbound source addresses per interface, paces and marks
    link traffic under the `congestion` module contract, and exposes
    per-interface packet and byte counters; per-interface telemetry MUST report
    only interfaces served by the active generation.
*   `controlplane` — serves SCION-native control RPCs (beaconing, segment
    registration and lookup, trust material distribution, and operational
    certificate chain renewal) along with composition-mounted HTTP handlers
    (such as `/metrics`) over `scionrpc`.
*   `liveness` — runs Bidirectional Forwarding Detection (BFD) sessions per
    serving link and publishes binary up/down link verdicts across data-plane
    generations.
*   `responder` — answers incoming SCMP echo requests back across their arrival
    route and reports inbound one-hop neighbor echo requests.
*   `trust` — verifies TRCs, issues and renews certificate chains, watches key
    rotations, and evaluates founding-core TRC update votes.
*   `webpki` — manages ACME/WebPKI TLS certificates on the founding core and
    provides the WebPKI-TLS client channel to the founding core's trust endpoint.

### Shared libraries

`/pkg/libs/` provides shared contracts and mechanics without background loops of
their own, including `scion` (SCION datagram/SCMP sockets, per-destination ECN
write pacing, and the two-leg path provider and lease manager), `scionrpc`
(TRC-authenticated HTTP/3-over-QUIC RPC transport and protocol service
resolution; servers and clients MUST offer `snappy` stream encoding ahead of
`gzip` while retaining `gzip` support, leaving the minimum message size
compressed to Layer 3 policy), `bus` (in-process publish/subscribe state topics
and ordered change journaling), `ping`, `evidence`, `segment`, `peeria`,
`underlay`, `statefile`, `expiring`, `ratelimit`, and `loops`.

### Modules

`/pkg/modules/` MUST contain eight pluggable module roots:

*   `trustdb`, `pathdb`, and `links` (`Kind: storage`) — persist trust material,
    path segments, and the authoritative neighbor link table. Data-plane
    generations MUST be constructed from `links` snapshots: when a serving
    link's persisted remote locator in `links` changes while serving link IDs,
    local bind addresses, and bound socket state remain unchanged, the active
    generation MUST re-aim that link's remote locator in place without swapping
    generations (`dataplane` MUST NOT re-aim transit forwarding locators
    directly from unconfirmed inbound packet source addresses); generations MUST
    swap when serving link membership or local bind addresses change or when a
    previously unbound link retries socket binding.
*   `enrollauth` (`Kind: policy`, selected via `--trust.enroll-auth`) —
    evaluates node first-issuance, host registration, and sensitive core-voting
    requests.
*   `membership` (`Kind: policy`, selected via `--trust.membership`, which MUST
    match across participating nodes) — enforces founder-issued ISD-AS-to-key
    membership bindings (`founder` by default, or `none`).
*   `beaconing` (`Kind: policy`) — selects candidate routes to propagate per
    neighbor and link (`MAY` vary scoring and diversity heuristics in Layer 3).
*   `congestion` (`Kind: policy`) — tracks one-hop link echo activity, computes
    per-link egress pacing rates and ECN marking decisions, and publishes link
    throttle state on `bus` (`MAY` vary estimator formulas in Layer 3).
*   `topology` (`Kind: source`, defaulting to measured selection over
    `/proto/node/` wire messages unless `--topology.link-set` selects static
    file configuration) — maintains neighbor links in `links`.

### Applications

`/pkg/apps/` enumerates resident applications in a deterministic dependency
order (`wireguard`, `coordination`, `egress`, `gateway`, `mihomo`, `voting`,
`portal`, `ping`):

*   When `--applications` is unset, the node MUST infer and start every
    application whose role bounds, paired admission method, required arguments,
    and prerequisite applications are satisfied, and MAY infer one that
    differs only in its required arguments standing half given, which its
    assembly MUST then refuse, naming the argument to give.
*   When `--applications` is explicitly specified (including empty), the node
    MUST load exact named entries in table order and MUST fail startup with an
    error on any unknown name, unmet role/admission pairing, missing argument,
    or omitted prerequisite application.
*   If any loaded application serves endhosts on a shared UDP host port, the
    node MUST bind that UDP port prior to opening ephemeral underlay sockets.

## Cross-component protocol invariants

### Trust and enrollment

*   The founding core MUST self-issue the base TRC and expose it over its
    WebPKI-TLS endpoint; a joining node MUST anchor its initial fetch of the
    base TRC via WebPKI TLS, MUST verify all subsequent TRCs and certificate
    chains cryptographically against the pinned TRC (even when fetched or
    renewed over the founding core's WebPKI-TLS transport channel), and MUST
    authenticate interactive peer-to-peer control RPCs (`scionrpc`) with
    TRC-anchored certificate chains without depending on WebPKI authorities.
    `scionrpc` server endpoints MUST isolate HTTP routing by handshake regime:
    WebPKI bootstrap handshakes at the founding core reach ONLY
    `TrustMaterialService` and `ChainRenewalService`, unpinned joiner server
    handshakes reach ONLY `SegmentCreationService` (`Beacon`) and are retired
    once the base TRC is pinned, and all other services and mounts require
    mutually verified chains whose subject `ISD-AS` matches the SCION source
    `ISD-AS` (`Beacon` and `Probe` client dials omit server chain verification
    only on the client side).
*   Initial chain issuance for an unbound `ISD-AS` at the founding core MUST
    pass the configured `enrollauth` authorizer when set and bind that `ISD-AS`
    to the joiner's public key.
*   The founding core's and each onboarded authoritative core's root certificate
    MUST appear in the TRC so enrolled nodes MAY renew operational chains at any
    reachable onboarded core; under `founder` membership mode, pinned
    interactive peer handshakes MUST additionally verify a founder-issued
    membership chain binding the peer's `ISD-AS` to its key.
*   Nodes MUST accept a non-base TRC update ONLY when it carries a valid
    signature from the predecessor TRC's founding sensitive voter (for both
    regular and sensitive TRC updates).

### Path discovery and composition

*   Core ASes MUST originate Path Construction Beacons (PCBs) aligned with the
    [SCION control-plane specification](/docs/99-external/specs/draft-dekater-scion-controlplane.txt),
    propagating core routes across core links (rejecting any beacon that
    traversed a non-core AS), terminating core routes as their own local
    segments, and forwarding held core routes downward across non-core links;
    link roles MUST emerge from the TRC and beacon flow without static
    `parent`/`child`/`core`/`peer` link-type configuration.
*   Enrolled transiting ASes MUST verify incoming beacon signatures against the
    TRC, prune neighbors already on the route (and core neighbors when the local
    AS is non-core), and append their own cryptographically signed hop entry
    before propagating over active links. Unverified or bootstrap beacon routes
    MUST NOT be stored in `pathdb`, propagated, or registered as path segments,
    and MAY be used locally as temporary return routes toward their originating
    core until verified segments compose. Propagation cadence, deduplication,
    and route selection heuristics MAY vary in Layer 3.
*   Non-core ASes MUST register selected up-segments locally and down-segments
    at each originating core, and all node components (including `controlplane`
    RPCs and `wireguard`) MUST obtain end-to-end paths through the `scion` path
    provider seam, which composes at most two legs (a local up or core segment
    and a destination down-segment truncated at a common on-path AS).

### Topology formation and NAT traversal

*   Nodes running measured topology MUST replicate signed `/proto/node/`
    directory entries across links within each directory scope, publish locally
    derived node tags only on the in-process `bus`, and coordinate link
    confirmation and NAT punch-through probes over `/proto/node/` `LinkService`
    and underlay `Rendezvous` messages (`MAY` vary candidate scheduling,
    reflector selection, cluster thresholds, and link-cap or staging heuristics
    in Layer 3).
*   `links` entries carry `active` or `passive` mode: `dataplane` MUST serve
    control, probe, and data packets across both modes, whereas `controlplane`
    MUST originate or propagate beacons toward TRC-enrolled peers ONLY over
    `active` links (sending beacons over `passive` links only toward peers not
    yet TRC-enrolled on the beacon channel).

### Flow control, ECN signaling, and link liveness

*   `dataplane` MUST transmit BFD frames directly on link sockets ahead of
    forwarding queues, give control/SCMP traffic non-starving priority ahead of
    bulk data without waiting on bulk-data pacing timers, pace each link's bulk
    data queue according to the `congestion` module contract, and evaluate
    `congestion` arrival marking ONLY on validated, forwarded inbound external
    `ECT` packets — across both `scion.PathType` and locally delivered
    `onehop.PathType` — setting the SCION Traffic Class ECN bits to `CE` (`0x3`)
    (leaving other Traffic Class bits unchanged) if and only if marked by
    `congestion` and leaving SCION Traffic Class unchanged on all other packets.
*   `responder` MUST answer every incoming SCMP echo request back across its
    arrival route (reversing `scion.PathType` paths and answering
    `onehop.PathType` requests over `onehop.PathType` out of the arrival
    interface) and report inbound one-hop neighbor echo requests to
    `congestion`; `liveness` MAY sustain an established `Up` BFD session in
    RFC 5880 demand mode while `congestion` reports recent bidirectional one-hop
    echo activity across that link (leaving interval thresholds to Layer 3).
*   `scion` sockets MUST mark outbound SCION packets `ECT` and MUST pace
    non-control datagram writes per destination when echoed `CE` marks arrive;
    concrete bottleneck-estimation, rate-pacing, throttle-publication,
    path-lease migration, and link-addition policies MAY vary in Layer 3.

### Endhost connectivity, WireGuard directory, and egress

*   When `wireguard` is loaded on the founding core, it MUST serve a centralized
    WireGuard/tailnet directory RPC (`/proto/wireguard/`) exclusively over
    mutually TRC-authenticated `scionrpc` (rejecting WebPKI and unauthenticated
    handshakes) that assigns each participating node a `/24` tailnet address
    slice and distributes node WireGuard keys and registered host records
    (distinct from the peer-to-peer topology node directory).
*   When `coordination` is loaded, endhosts MUST connect as standard Tailscale
    clients authenticated via node-naming authorization keys against the
    founding core's `coordination` application (which also provides an embedded
    DERP fallback relay).
*   Across nodes running `wireguard`, host-to-host traffic and
    host-to-remote-exit sessions MUST traverse the `wireguard` mesh over SCION
    paths, with the host's home node relaying encrypted WireGuard sessions to
    remote exit nodes without terminating the host's end-to-end WireGuard
    cryptography.
*   The `wireguard` mesh MUST carry two address families: the tailnet's IPv4,
    and an IPv6 network in which every node holds a range derived from its
    ISD-AS alone — no directory field assigns it — each address of a range
    carrying an IPv4 address in its last 32 bits. Every mesh peer MUST admit
    its node's slice and range as allowed addresses, and every host peer its
    tailnet address and its address inside its owning node's range. A node
    MUST route an IPv6 packet by the range its destination names: to the
    mesh tunnel of the node holding the range, or — for the node's own range
    — to the default delivery once a device decrypted it or the `gateway`
    application produced it, an address the gateway claims excepted: a
    claimed address MUST reach the gateway whichever way its packet arrived.
    The host device MUST receive an address of the network for a host the
    node owns alone; every other such address MUST ride to the node whose
    range holds it.
*   Nodes running `egress` MUST terminate authorized exit TCP/UDP flows in a
    userspace netstack (and `mihomo` when loaded MUST expose per-exit proxy
    selection to attached hosts) without requiring host kernel forwarding
    privileges. The egress MUST treat the flows of both address families
    alike — an IPv4 packet for a destination outside the tailnet, and an
    IPv6 packet addressed into its node's own range with its transport
    header directly behind the IPv6 header — by one rule: opened toward the
    IPv4 address the packet names, answered from the address the flow was
    addressed by, and refused when its IPv4 destination lies in the tailnet
    or on the node's loopback.
*   Nodes running `gateway` MUST serve a site's devices through the
    descriptor of a virtual interface alone — the intake — taking each
    packet in as the site's kernel hands it over, from a source among the
    site's addresses alone, and carrying it by the range: the exit's range
    around the destination and the node's own around the device's address,
    the node's own range taking the default delivery as a decrypted packet's
    does. The gateway MUST terminate no connection of its own, MUST keep
    every flow on the exit its first packet was given for as long as it
    keeps the flow (leaving how long it keeps a silent one to Layer 3),
    MUST hand a device the answers to flows it opened alone and only from
    the range of the exit each was given to, and MUST report to the device
    rather than drop in silence a datagram too large for the overlay, a
    datagram's first fragment, and a packet no exit is named for — by a
    rule that names none, by the gateway's own node with no egress beside
    it, or by the gateway unable to hold a row for its flow. It drops in
    silence, whatever else the packet is, a datagram whose header is
    unsound, a packet no device of the site sent, a datagram's later
    fragment, and what a router forwards to none; and, where none of its
    reports stands, a protocol or ICMP message no exit carries, a segment
    too short to read, and a packet for an exit the directory holds no
    device of. The node MUST hold no privilege of the site's kernel: it
    MUST NOT create the intake nor direct the site's packets into it, and
    takes the intake's descriptor from outside itself.
