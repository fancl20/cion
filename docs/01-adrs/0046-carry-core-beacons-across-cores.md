# Carry Core Beacons Across Cores

*   Status: superseded by [ADR-0053](/docs/01-adrs/0053-adopt-single-node-per-as-scion-architecture.md)
*   Date: 2026-11-18
*   Intents: [product](/docs/00-intent/product.md)

[TOC]

## Context and problem statement

A core reaches another core only over a link between the two. Every tier's
propagation skips the interfaces whose neighbor the TRC names as a core
([beacon.go](/pkg/core/controlplane/beacon.go);
[ADR-0042](/docs/01-adrs/0042-file-the-beacon-policy-as-a-module.md), decision
2: "a core receives none"), so a core hears only the cores it links to, and
its core segments cross one link. A core keeps no up segments, and the path
provider composes up and down segments alone
([provider.go](/pkg/libs/scion/provider.go)): a core's one route to another
core is its bootstrap route, that core's freshest beacon reversed
([proposal 0075](/docs/03-changes/0075-route-each-core-to-the-cores-it-links-to.md)).
[Proposal 0039](/docs/03-changes/0039-make-the-path-layer-multi-core.md) left
the drafts' trans-core beaconing until a topology needs it, and proposal 0075
left out a route between cores that share no link.

What follows:

*   **Unlinked cores cannot reach each other.** An authoritative core's
    key-roll submissions and chain renewals need a route to the founder,
    which only a link to it keeps.
*   **Non-cores reach across two core links at most.** A core forwards the
    routes of the cores it links to down its subtree, so a non-core holds up
    segments to its parents' cores and to the cores they link to, and
    registers its down segments with each. Two non-cores whose parents'
    cores lie three core links apart share no AS on their segments and
    compose no path.
*   **A core link has no fallback.** Two linked cores hold one route each
    way, their link's; when it fails, they are cut off from each other while
    other cores still connect them.
*   **The topology makes up for it.** A tier no route reaches gets a link at
    once (the stranded-tier rule), and a link that is the only route is
    never drained. Nothing keeps the cores linked otherwise, and every core
    link takes one of a node's eight
    ([ADR-0017](/docs/01-adrs/0017-form-topology-with-measured-neighbor-utility.md),
    decision 1).

The drafts' core beaconing has core ASes "propagate PCBs over both core and
parent-child links" (Section 2.3.5), and
[ADR-0004](/docs/01-adrs/0004-discover-paths-with-spec-aligned-beaconing.md),
decision 1, had a core's links to other cores carry beacons both ways.

How should cores reach each other, and the nodes under each other, wherever a
chain of cores connects them?

## Decision drivers

*   **Reach:** a core reaches every core a chain of core links connects it
    to, and keeps a route while one such chain stands.
*   **Valley freedom:** no path turns down and up again (ADR-0004, decision
    4).
*   **The draft:** core ASes propagate PCBs over core links (Section 2.3.5).
*   **Little new machinery:** the propagation, termination, store, policy,
    and composition there are.
*   **Bounded cost:** what grows, grows with the number of cores.

## Considered options

*   **A core mesh the topology keeps:** every core holds a link to every
    other core, which neither the cap's eviction nor a drain takes.
*   **Core beaconing with core legs:** cores send core beacons to cores
    alone, as the drafts' core beaconing does; non-cores hold their parents'
    cores' routes alone, and the provider composes up, core, and down
    segments, fetching core segments from the cores.
*   **Core beacons across cores and down:** a core sends the routes it holds
    to the cores it links to, as it sends them to non-cores today, and
    composes its paths from its core segments as a non-core composes from its
    up segments.

## Decision outcome

Chosen option: **core beacons across cores and down**, realized as follows:

1.  **A core sends its routes to the cores it links to.** The propagation of
    a core the TRC names skips no neighbor for being a core: a core
    neighbor's set is the policy's answer among the routes that do not cross
    it, as any neighbor's is. A node the TRC does not name a core still sends
    nothing toward a core.
2.  **A core's routes cross cores alone.** A pinned core refuses a beacon an
    entry of which names an AS the TRC does not name a core. Non-cores send
    nothing toward a core, so the refusal enforces what decision 1 makes
    true: every route a core holds, forwards, and terminates is a chain of
    cores, and every path the routes compose stays valley-free.
3.  **Core segments grow with the routes.** A core terminates its own set
    into core segments, as it does today, and a route across several cores
    becomes a core segment across them.
4.  **A core composes from its core segments.** A core segment ends at the
    core that terminated it, as an up segment ends at the non-core that
    terminated it, and the provider composes a core's paths from its core
    segments as it composes a non-core's from its up segments: a core reaches
    every core its core segments name, and a non-core by the down segments
    registered with it. The routes a node takes to a core, its founder route
    and its issuers' routes among them, read the segments that end at the
    node, whichever tier it is.
5.  **Non-cores compose as today.** A core forwards every route it holds
    down its subtree, so a non-core holds up segments to every core whose
    routes reach it and registers its down segments with each, and paths
    between non-cores meet at a common AS, a core at least.
6.  **The labs judge it:** a line of cores whose ends reach each other, and
    the nodes under each other, only through the middle; and the regions,
    metros, NAT, and site labs and the cuts, against today's build.

This narrows ADR-0042's decision 2: a core receives no route from a
non-core, and from a core the routes that do not cross it. It narrows
ADR-0004's decision 6: the provider composes a core's core segments as its
up segments, and joins no core leg between an up and a down segment.

### Positive consequences

*   Cores reach each other across chains of cores, and a failed core link
    leaves its two cores connected while another chain stands.
*   Non-cores reach each other wherever a chain of cores connects their
    parents' cores: each holds up segments to every core, and its down
    segments register with every core.
*   An authoritative core reaches the founder over the cores between them
    for its submissions and renewals, with no link to it.
*   A core link is one the topology keeps for what it delivers, as any link.
*   The lookup and the non-cores' composition are unchanged, and a core's
    composition is the code that composes up segments.

### Negative consequences

*   A non-core's set holds a route per core whose routes reach it, against
    its parents' cores and the cores they link to today, and its down
    segments register with every core: sets and registrations grow with the
    number of cores.
*   A core's set toward a core neighbor holds a route per other core, the
    backups, and a route per link (ADR-0036, decision 6).
*   A non-core's up segment to a far core crosses every core between, and so
    does its down segment registered there.
*   Cores beacon at the intra-ISD pace, five seconds a pass, against the
    draft's minute for core beaconing (Section 2.3.4);
    [ADR-0045](/docs/01-adrs/0045-send-each-route-once-and-refresh-it-every-minute.md)
    already sends each route once and refreshes it every minute.
*   Cores that a chain of cores does not connect still reach each other only
    once the topology links them: a path through a non-core between them
    would turn down and up again.

## Pros and cons of the options

### A core mesh the topology keeps

*   Good, because every route between cores stays one link, and beaconing
    and composition stay as they are.
*   Bad, because each core spends its links on the others: eight links a
    node cap the mesh at nine cores, and the protected links crowd out those
    the measurements would choose.
*   Bad, because a failed core link has no fallback until the topology links
    its cores again.

### Core beaconing with core legs

*   Good, because it is the drafts' design, and a non-core's set holds its
    parents' cores' routes alone.
*   Bad, because the provider gains a third segment type to fetch and join,
    and a lookup asks the cores for core segments before it composes across
    them.
*   Bad, because non-cores lose the up segments to the cores their parents
    link to, which compose today's paths between nodes under two linked
    cores without a core leg (proposal 0039).

### Core beacons across cores and down

*   Good, because it reuses the propagation, termination, and composition
    there are, and non-cores compose as today.
*   Good, because a core's paths are composed, measured, and leased as a
    non-core's are, where its bootstrap route is one beacon reversed.
*   Bad, because every non-core's set and registrations grow with the number
    of cores.
