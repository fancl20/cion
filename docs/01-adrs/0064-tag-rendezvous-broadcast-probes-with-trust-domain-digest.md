# Tag rendezvous broadcast discovery probes with trust-domain digest

*   Status: accepted
*   Date: 2026-11-25
*   Intents: [product](/docs/00-intent/product.md), [engineering](/docs/00-intent/engineering.md), [governance](/docs/00-intent/governance.md)
*   Specs: [security](/docs/02-specs/security.md)

[TOC]

## Context and problem statement

Under the [product intent](/docs/00-intent/product.md),
[engineering intent](/docs/00-intent/engineering.md), and
[governance intent](/docs/00-intent/governance.md), every joining CION node is
already configured with its network's core trust domain so it can authenticate
its initial base TRC fetch over WebPKI TLS
([ADR-0053](/docs/01-adrs/0053-adopt-single-node-per-as-scion-architecture.md),
[ADR-0055](/docs/01-adrs/0055-anchor-network-trust-in-founder-governed-trc-and-membership-chains.md)),
while measured topology formation discovers peers and adapts links once initial
first-contact neighbors are supplied
([ADR-0056](/docs/01-adrs/0056-form-topology-and-adapt-paths-from-active-measurements-and-replicated-directory.md)).

When a local joiner omits explicit bootstrap neighbor addresses and probes the
local broadcast domain (before falling back to resolving the configured trust
domain), an untagged stateless rendezvous binding probe cannot distinguish
between:

*   an enrolled peer belonging to the joiner's own network on that LAN,
*   a node belonging to a different CION network sharing the same LAN, and
*   an unpinned or unenrolled bystander on the same LAN that holds no
    operational certificate chain.

At the same time, broadcast probes cross the unauthenticated first-contact
boundary and must neither allocate passive link-table state, amplify UDP
traffic, nor broadcast plaintext network domain names on shared local segments.
How should stateless rendezvous binding requests identify the target network on
local broadcast probes while preserving anti-amplification and enrolled-peer
gates?

## Decision drivers

*   **Minimal operational footprint and automatic convergence after admission
    (`product`):** Allow local joiners to auto-fill initial neighbor candidates
    on shared LANs behind NATs without colliding across independent CION
    networks on the same segment.
*   **Operator sovereignty (`product`) and founder-anchored trust
    ([ADR-0055](/docs/01-adrs/0055-anchor-network-trust-in-founder-governed-trc-and-membership-chains.md),
    [ADR-0063](/docs/01-adrs/0063-enforce-mtls-and-mux-isolation-across-scion-services.md)):**
    Ensure unpinned or unenrolled LAN bystanders never advertise themselves as
    bootstrap responders and that broadcast probes allocate zero link state.
*   **Soundness and local reasoning and clarity (`engineering`):** Fail closed
    on malformed, non-binding, mismatched, or unenrolled domain-tagged probes
    while keeping the topology provider's neighbor-seeding contract unchanged.
*   **Stratified commitment and canonical authority (`governance`):** Bind the
    wire-level domain-digest field and its fail-closed acceptance predicate in
    Layer 2 while leaving neighbor auto-fill order and probe wait bounds to
    Layer 3.

## Considered options

*   **Untagged rendezvous binding broadcasts:** Reuse plain binding requests on
    LAN broadcast without carrying a network identifier.
*   **Plaintext trust-domain field on rendezvous requests:** Carry the raw
    trust-domain string in broadcast probes.
*   **Fixed-width SHA-256 trust-domain digest on padded binding requests,
    answered only by enrolled acceptors of the matching domain.**

## Decision outcome

Chosen option: **Fixed-width SHA-256 trust-domain digest on padded binding
requests, answered only by enrolled acceptors of the matching domain**, realized
as follows:

1.  **Binding-only 32-byte digest:** Stateless rendezvous binding requests may
    carry an optional 32-byte SHA-256 digest of the configured trust domain;
    acceptors reject any domain digest carried on a non-binding request or
    having an invalid or all-zero value.
2.  **Fail-closed enrolled-acceptor gate:** A rendezvous acceptor answers a
    domain-tagged binding probe only when its own configured trust-domain digest
    matches, its local trust engine holds a currently valid TRC-anchored
    operational certificate chain, the reply does not exceed the request
    datagram byte length, and per-source rate limits admit the packet, recording
    zero link-table state. Untagged reflexive-address binding probes remain
    unchanged.

### Positive consequences

*   Independent CION networks sharing a LAN ignore each other's broadcast
    discovery probes without exposing plaintext domain names on the wire.
*   Unpinned and unenrolled nodes on a LAN never answer broadcast discovery
    probes, while anti-amplification and per-source rate bounds hold
    unconditionally.
*   Bootstrap neighbor auto-fill stays an outer Layer 3 convenience around the
    existing neighbor list without altering topology formation semantics.

### Negative consequences

*   Stateless rendezvous binding requests carry an optional 32-byte digest field
    on the wire when used for local-network broadcast discovery.

## Pros and cons of the options

### Untagged rendezvous binding broadcasts

*   Good, because the wire schema adds no fields.
*   Bad, because a node of another CION network on the same LAN answers
    broadcast probes and diverts first-contact dials away from the target
    network.

### Plaintext trust-domain field on rendezvous requests

*   Good, because acceptors compare domain strings directly.
*   Bad, because variable-length plaintext domain names leak operator domains on
    shared LANs and vary request padding bounds.

### Fixed-width SHA-256 trust-domain digest gated on enrolled acceptors

*   Good, because fixed 32-byte digests isolate co-located networks, avoid
    plaintext domain disclosure, preserve padded anti-amplification bounds, and
    exclude unenrolled bystanders.
*   Bad, because acceptors compute and compare one 32-byte SHA-256 digest.
