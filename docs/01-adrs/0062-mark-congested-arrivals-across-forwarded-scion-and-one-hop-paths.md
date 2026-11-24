# Mark congested arrivals across forwarded SCION and one-hop paths

*   Status: accepted
*   Date: 2026-11-24
*   Intents: [product](/docs/00-intent/product.md), [engineering](/docs/00-intent/engineering.md), [governance](/docs/00-intent/governance.md)
*   Specs: [architecture](/docs/02-specs/architecture.md)

[TOC]

## Context and problem statement

Under the [product intent](/docs/00-intent/product.md),
[engineering intent](/docs/00-intent/engineering.md), and
[governance intent](/docs/00-intent/governance.md), CION nodes form links
dynamically across NATs, hold non-beaconed passive links alongside active ones,
and probe neighbor links and multi-hop transit paths continuously over an
unauthenticated underlay while regulating bulk link queues inside each node.

In the
[SCION data-plane specification](/docs/99-external/specs/draft-dekater-scion-dataplane.txt)
(Sections 2.4.3, 2.4.4, and 4.2.2), `OneHopPath` is scoped solely to bootstrap
beaconing between statically configured neighbor `ISD-AS` pairs, full router
validation rules are stated only for multi-hop `SCIONPath` forwarding, and
endpoints reverse a completed `OneHopPath` (whose second hop MAC the receiving
router filled in) into a two-hop `SCIONPath` for replies. Under
[ADR-0053](/docs/01-adrs/0053-adopt-single-node-per-as-scion-architecture.md),
[ADR-0055](/docs/01-adrs/0055-anchor-network-trust-in-founder-governed-trc-and-membership-chains.md),
[ADR-0056](/docs/01-adrs/0056-form-topology-and-adapt-paths-from-active-measurements-and-replicated-directory.md),
and
[ADR-0060](/docs/01-adrs/0060-regulate-link-load-and-grow-capacity-via-braking-and-ecn.md),
CION departs from that bootstrap-only `OneHopPath` model in three coupled ways:

*   **Continuous per-link `OneHopPath` probing and RPCs without `SCIONPath`
    segments:** Passive links (never advertised in PCBs) and newly admitted or
    punched candidate links carry no neighbor-signed hop MACs, so a node can
    address a chosen local interface unilaterally only via `OneHopPath` — used
    continuously for topology and brake link echoes, link confirmation, joiner
    bootstrap, and arrival-interface identification on beacons and neighbor
    echoes without a static neighbor-`ISD-AS` table.
*   **Fresh `OneHopPath` replies instead of reversing `OneHopPath` into
    `SCIONPath`:** Because `SCIONPath` egress drops packets while a link's BFD
    session is `Down` and sends to the persisted transit locator, reversing an
    inbound `OneHopPath` into `SCIONPath` would drop link-confirmation,
    bootstrap, and echo replies over candidate or `Down` links and misdirect
    NAT-rebound replies; sockets and `responder` therefore answer `OneHopPath`
    arrivals on a fresh `OneHopPath` out of the arrival interface, steered to
    the observed source address.
*   **Sender-only first-hop MAC on both legs:** Because both `OneHopPath`
    requests and `OneHopPath` replies carry a sender-keyed first hop that the
    receiving AS cannot MAC-verify, phrasing Layer 2 `CE` arrival marking
    solely in terms of *"validated"* inbound packets left ambiguous whether
    inbound `OneHopPath` packets are validated and marked at all.

How should CION bind `OneHopPath` validation, reply routing, and `CE` arrival
marking relative to the imported SCION specification?

## Decision drivers

*   **Automatic convergence after admission and empirical runtime adaptation
    (`product`):** Probe passive and candidate links, complete NAT punches and
    joiner bootstrap before BFD comes `Up`, and mark returning `OneHopPath`
    link echoes under the same queue-fill rule as `SCIONPath` traffic so queued
    bulk data never inflates cool link-delay readings.
*   **Local reasoning, clarity, and soundness (`engineering`):** Validate all
    non-MAC header, expiry, address, and `ISD-AS` invariants uniformly across
    `SCIONPath` and `OneHopPath` (without relying on static neighbor tables)
    and evaluate arrival marking at one post-forwarding gate so invalid, BFD,
    and locally originated packets never advance marking state or alter SCION
    Traffic Class bits.
*   **Stratified commitment (`governance`):** Record CION's intentional
    departures from the imported SCION specification explicitly and state the
    Layer 2 arrival-marking and echo-reply rules as closed black-box
    invariants.

## Considered options

*   **Align with upstream SCION (`OneHopPath` for bootstrap beacons only, and
    reverse `OneHopPath` into `SCIONPath` for replies):** Restrict probes and
    RPCs to `SCIONPath` and convert completed `OneHopPath` arrivals into
    reversed `SCIONPath` replies.
*   **Keep CION's `OneHopPath` usage with minimal bootstrap-only `OneHopPath`
    checks and `SCIONPath`-only `CE` marking:** Leave `OneHopPath` unvalidated
    beyond destination `ISD-AS` and unmarked on arrival.
*   **Retain bilateral `OneHopPath` probing, RPCs, and replies, unify non-MAC
    `OneHopPath` validation with `SCIONPath`, and evaluate `CE` arrival marking
    at the single post-forwarding gate across both path types.**

## Decision outcome

Chosen option: **Retain bilateral `OneHopPath` probing, RPCs, and replies,
unify non-MAC `OneHopPath` validation with `SCIONPath`, and evaluate `CE`
arrival marking at the single post-forwarding gate across both path types**,
realized as follows:

1.  **Intentional `OneHopPath` departure from bootstrap-only SCION:** Nodes use
    `OneHopPath` for direct-link beacons, link confirmation, bootstrap RPCs,
    and neighbor echoes — answering `OneHopPath` requests on a fresh
    `OneHopPath` out of the arrival interface rather than reversing into
    `SCIONPath` — and `dataplane` validates `OneHopPath` direction, hop expiry,
    header and payload length, IP source host, non-looped `ISD-AS` pairs, and
    external egress or local destination resolution without requiring a static
    neighbor-`ISD-AS` table.
2.  **Unified post-forwarding `CE` marking boundary:** `dataplane` evaluates
    `congestion` arrival marking only on validated, forwarded inbound external
    `ECT` packets — across both `SCIONPath` and locally delivered `OneHopPath`
    — setting the SCION Traffic Class ECN bits to `CE` (`0x3`) (leaving other
    Traffic Class bits unchanged) if and only if `congestion` marks the
    arrival, and leaving SCION Traffic Class unchanged on all other packets.

### Positive consequences

*   Passive links, unproven candidate links, and NAT-rebound links remain
    directly addressable and reply-capable before BFD is `Up`, while returning
    `OneHopPath` link echoes carry accurate `CE` queue marks just like
    multi-hop `SCIONPath` probes.
*   Unifying non-MAC packet validation and placing arrival marking at the
    single forwarding exit keeps the Layer 2 contract a concise black-box
    invariant without per-branch carve-outs.

### Negative consequences

*   Because CION answers `OneHopPath` arrivals on a fresh `OneHopPath` rather
    than a reversed `SCIONPath`, inbound `OneHopPath` replies carry a
    sender-keyed first hop rather than a hop MAC under the initiator's own
    forwarding key; unauthenticated UDP datagrams forged with valid `OneHopPath`
    headers toward the local `ISD-AS` and a resolvable local destination over
    an already non-empty bulk data queue can invoke `congestion` arrival
    marking (affecting only bounded mark accounting without altering link
    pacing rates, link throttles, or bidirectional echo liveness).

## Pros and cons of the options

### Align with upstream SCION (`OneHopPath` for bootstrap only and reversed `SCIONPath` replies)

*   Good, because replies ride hop-MAC-verified `SCIONPath` headers under the
    initiator's own forwarding key.
*   Bad, because passive and candidate links have no `SCIONPath` segments to
    initiate probes or RPCs over, and reversed `SCIONPath` replies are dropped
    by the BFD-up egress gate and aimed at stale locators during candidate
    bootstrap and NAT rebinds.

### Keep `OneHopPath` usage with minimal checks and `SCIONPath`-only `CE` marking

*   Good, because it requires no changes to ported `OneHopPath` handling.
*   Bad, because `OneHopPath` link-measurement echo replies never receive `CE`
    marks (letting queued bulk data inflate cool link-delay readings) and
    malformed or expired `OneHopPath` packets bypass `SCIONPath`'s header and
    expiry checks.

### Retain bilateral `OneHopPath` with unified non-MAC validation and post-forwarding `CE` marking

*   Good, because it preserves passive-link probing, candidate bootstrap, and
    NAT traversal while giving `SCIONPath` and `OneHopPath` consistent packet
    validation and one shared post-forwarding `CE` marking rule.
*   Bad, because inbound `OneHopPath` validation rests on header, expiry,
    `ISD-AS`, and local-resolution checks rather than hop-MAC verification.
