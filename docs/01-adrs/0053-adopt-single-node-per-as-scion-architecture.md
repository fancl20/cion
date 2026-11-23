# Adopt single-node-per-AS SCION architecture

*   Status: accepted
*   Date: 2026-11-22
*   Intents: [product](/docs/00-intent/product.md), [engineering](/docs/00-intent/engineering.md)
*   Specs: [architecture](/docs/02-specs/architecture.md), [security](/docs/02-specs/security.md)
*   Supersedes: [ADR-0001](/docs/01-adrs/0001-adopt-scion-architecture.md), [ADR-0002](/docs/01-adrs/0002-simplify-as-roles-and-types.md), [ADR-0004](/docs/01-adrs/0004-discover-paths-with-spec-aligned-beaconing.md), [ADR-0046](/docs/01-adrs/0046-carry-core-beacons-across-cores.md)

[TOC]

## Context and problem statement

Under the [product intent](/docs/00-intent/product.md) and
[engineering intent](/docs/00-intent/engineering.md), independent operators
interconnect across an untrusted underlay while preserving operator sovereignty
over transit, endpoint-only payload trust, endpoint agency over path selection,
single-process operational simplicity, automatic convergence, and local
component clarity at bounded scale.

Traditional destination-routed protocols (such as BGP or OSPF) place path choice
inside in-network routing tables and give neither endpoints path selection nor
operators cryptographic hop-level transit enforcement. Conversely, while the
SCION architecture provides packet-carried paths and hop-signed Path
Construction Beacons (PCBs), the reference SCION deployment model targets
internet-scale transit providers: it splits each Autonomous System across
separate border routers, control servers, and dispatchers, exposes a multi-axis
PKI role matrix, requires static per-interface `parent`/`child`/`core`/`peer`
link-type configuration, and composes paths across three separate segment legs
(`up`, `core`, and `down`).

Which inter-domain architecture should CION adopt, and how should its AS, role,
link-role, and path-segment models be adapted for bounded single-node-per-AS
deployments?

## Decision drivers

*   **Operator sovereignty and endpoint-only payload trust (`product`):** Ensure
    an AS carries transit traffic only along hop authorizations it
    cryptographically signed itself across untrusted transit operators.
*   **Endpoint path agency (`product`):** Enable sending endpoints to select and
    switch diverse paths across discovered routes.
*   **Minimal operational footprint (`product`):** Operate each AS on an
    ordinary host without orchestrating intra-AS multi-daemon clusters, static
    link-type configuration, or combinatorial role flags.
*   **Automatic convergence after admission (`product`):** Preserve valley-free
    reachability across chains of cores and non-core subtrees without configured
    link hierarchies or manual core-peering policies.
*   **Local reasoning and clarity (`engineering`):** Keep path composition
    uniform behind one narrow in-node contract across two segment legs rather
    than separate three-leg core-segment joins.

## Considered options

*   **Overlay mesh with hop-by-hop routing tables (BGP or OSPF over tunnels):**
    Run dynamic destination routing across point-to-point links.
*   **Full reference SCION intra-AS decomposition and three-leg model:**
    Preserve separate border-router/control-service processes, independent PKI
    role flags, configured link types, and three-leg (`up` + `core` + `down`)
    path composition.
*   **Collapsed single-node-per-AS SCION with tiered AS roles, emergent link
    direction, and two-leg trans-core segment routing:** Adopt SCION's
    packet-carried data plane and PCB control plane while collapsing one AS into
    one unprivileged process with three ordered roles, emergent link roles, and
    trans-core-to-subtree beacon forwarding.

## Decision outcome

Chosen option: **Collapsed single-node-per-AS SCION with tiered AS roles,
emergent link direction, and two-leg trans-core segment routing**, realized as
follows:

1.  **Adopt SCION packet-carried forwarding and hop-signed PCBs:** Data packets
    carry verified SCION headers and hop-field MACs so forwarding nodes hold no
    per-destination routing state. Core ASes originate Path Construction
    Beacons, and each transiting AS verifies accumulated signatures and signs
    its own hop entry (declining transit by not propagating), separating
    short-lived in-memory candidate beacons from persistent registered segments.
2.  **One OS process equals one AS with SCION-native control:** Every node runs
    data-plane forwarding, control-plane RPCs, link liveness, echo response, and
    trust lifecycle inside one unprivileged process over UDP/IP links, carrying
    inter-AS control RPCs directly over SCION paths through a single in-node
    path provider.
3.  **Single ISD with three tiered AS roles and emergent link direction:**
    Within an Isolation Domain, each AS holds one of three ordered roles —
    founding `core` (beaconing, chain renewal, TRC distribution, regular and
    sensitive voting), onboarded `authoritative` core (beaconing, chain renewal,
    TRC distribution, regular voting), or `normal` AS (leaf or transit without
    core authority). Links carry no configured `parent`/`child`/`core`/`peer`
    types or intra-ISD peering shortcuts: core links follow from the TRC and
    parent-to-child direction emerges automatically from beacon flow.
4.  **Trans-core-to-subtree beacon forwarding and two-leg composition:** Core
    ASes propagate beacons across core links (rejecting any beacon that crossed
    a non-core to preserve valley freedom), terminate multi-hop core routes as
    their own local up-segments, and forward held core routes down their
    non-core subtrees. Non-cores thus hold up-segments to every reachable core
    and register down-segments with each, so endpoints compose valley-free paths
    from at most two segments (a local up/core segment and a destination
    down-segment truncated at a common AS) without a separate middle
    core-segment join.

### Positive consequences

*   CION inherits SCION's cryptographic transit sovereignty, stateless
    packet-carried forwarding, and wire-compatible PCB/segment formats without
    inventing a custom routing protocol.
*   Operators deploy a single unprivileged binary per AS with one ordered role
    tier and zero link-type configuration, while multi-hop core chains and
    non-core subtrees compose end-to-end paths with simple two-leg lookups.

### Negative consequences

*   Horizontal intra-AS scaling across multiple border routers sharing one
    `ISD-AS`, specialized PKI flag combinations, and configured intra-ISD
    peering links are excluded by design.
*   Forwarding core routes down non-core subtrees scales registration and
    up-segment counts with the number of cores in the ISD, trading
    internet-scale core isolation for bounded-scale two-leg simplicity, and path
    updates after topology shifts trail beacon propagation and segment
    expiration.

## Pros and cons of the options

### Overlay mesh with hop-by-hop routing tables

*   Good, because off-the-shelf destination-routing daemons exist.
*   Bad, because destination routing removes endpoint path agency and requires
    network-wide routing convergence and filter coordination for transit policy.

### Full reference SCION decomposition and three-leg model

*   Good, because it supports multi-router transit networks, static peering
    contracts, and internet-scale core-segment isolation.
*   Bad, because multi-daemon IPC, manual link-type configuration, multi-axis
    PKI flags, and three-leg core-segment fetches violate single-process
    collapse and automatic convergence at small scale.

### Collapsed single-node-per-AS SCION with emergent two-leg routing

*   Good, because it preserves SCION's cryptographic transit sovereignty and
    stateless data plane inside one self-contained binary while keeping
    multi-core path composition uniform across two segment legs.
*   Bad, because scaling beyond one machine's forwarding capacity requires
    adding AS nodes rather than adding border routers within a single AS, and
    core counts must remain bounded.
