# Regulate link load and grow capacity via braking and ECN

*   Status: accepted
*   Date: 2026-11-23
*   Intents: [product](/docs/00-intent/product.md), [engineering](/docs/00-intent/engineering.md), [governance](/docs/00-intent/governance.md)
*   Specs: [architecture](/docs/02-specs/architecture.md)
*   Supersedes: [ADR-0043](/docs/01-adrs/0043-grow-capacity-between-nodes-under-load.md)

[TOC]

## Context and problem statement

Under the [product intent](/docs/00-intent/product.md),
[engineering intent](/docs/00-intent/engineering.md), and
[governance intent](/docs/00-intent/governance.md), CION nodes forward inter-AS
traffic over unowned UDP/IP underlays (home uplinks, shared host NICs, carrier
policers) whose bottleneck capacities are unknown at startup and shift at
runtime, while topology selection, beacon ranking, and link liveness continuously
read active probes and keepalives sent over those same links.

In traditional routers that own the physical wire, local Quality of Service
(priority queuing control and probe packets ahead of bulk data) suffices to keep
routing and liveness independent of data load because the priority scheduler sits
directly at the bottleneck interface. Over an unowned underlay, however, sending
faster than the external bottleneck simply pushes the standing queue *outside*
the node into upstream router or provider buffers where local priority queuing
no longer exists. That external queue intertwines bulk traffic overload with link
observation in two destructive ways:

*   Standing external queues inflate probe round-trip readings on busy links,
    causing beacon and topology selection to misclassify heavily demanded links
    as degraded and stop advertising or retire them — shrinking capacity along
    the hot path right when demand requires more.
*   External tail-drop discards BFD control frames alongside data packets,
    taking busy links down while traffic can still cross them.
*   Overlay endhosts cannot solve this alone because encrypted host-to-exit
    tunnels hide inner transport headers and host applications may send
    unresponsive UDP streams.

How should CION regulate offered traffic and adapt capacity under load without
manual bandwidth configuration or load-induced capacity collapse?

## Decision drivers

*   **Automatic convergence after admission and empirical runtime adaptation
    (`product`):** Discover shifting uplink capacities and adapt sending rates,
    paths, and link capacity from runtime observations without operator
    bandwidth configuration.
*   **Operator sovereignty, endpoint path agency, and minimal operational
    footprint (`product`):** Keep transit nodes stateless per flow without
    in-network bandwidth reservations or upstream pause stalls across
    independent operators, leaving endpoints free to pace traffic or shift
    paths.
*   **Fault containment and local reasoning (`engineering`):** Isolate
    congestion-estimation policy behind a narrow module seam while prioritizing
    control traffic ahead of queued bulk data inside the node.
*   **Stratified commitment (`governance`):** Bind decidable wire and
    component-seam contracts (in-node control priority over paced data queues,
    `CE` arrival marking on congested links, echo-assisted BFD demand mode, and
    ECN-capable rate-paced SCION sockets) in Layer 2 while leaving bottleneck
    estimation, delay-reading heuristics, and multi-stage timescale tuning in
    Layer 3 graded by end-to-end labs and benchmarks.
*   **Uncorrupted link observation under self-induced load:** Pull congestion
    queuing inside the node and insulate link-delay readings and liveness from
    self-queued load so saturation is never misread as intrinsic link failure or
    slowness.
*   **Non-shrinking capacity under sustained demand:** Ensure overload never
    withdraws routes or retires serving links on the hot path, instead preserving
    existing links and adding parallel capacity when demand persists.
*   **Damped multi-timescale feedback:** Order reactions from fast sender rate
    pacing to medium path-lease migration to slow underlay link additions so
    coupled control loops settle without fighting one another.

## Considered options

*   **In-node QoS priority queuing alone:** Prioritize control and probe packets
    in the node's outbound scheduler without pacing aggregate link egress.
*   **Operator-configured link bandwidth shaping:** Shape each node's egress to
    a manually configured upload rate.
*   **Hop-by-hop credit / pause flow control or in-network reservations:**
    Throttle upstream neighbors via link-level credits/pauses or reserve per-flow
    bandwidth along paths.
*   **Endhost-only ECN propagation across overlay tunnels:** Copy congestion
    marks into endhost tunnel payloads and rely solely on endhost transports to
    back off.
*   **Per-link bottleneck braking, ECN return marking, sender rate pacing,
    load-isolated liveness and link readings, and staged path/link capacity
    growth.**

## Decision outcome

Chosen option: **Per-link bottleneck braking, ECN return marking, sender rate
pacing, load-isolated liveness and link readings, and staged path/link capacity
growth**, realized as follows:

1.  **Per-link bottleneck braking with in-node control priority:** Each node
    measures next-hop link delivery and paces bulk data egress to the link's
    estimated capacity while scheduling control and probe frames ahead of the
    paced data queue. Keeping egress at or below the external bottleneck pulls
    the standing queue back inside the node where priority scheduling remains
    effective.
2.  **End-to-end SCION ECN marking and sender pacing (fast stage):** When a
    link's internal data queue builds, the transit node marks SCION ECN bits and
    echoes congestion marks back to sending nodes, which pace offered traffic per
    destination before external underlay buffers overflow.
3.  **Load-isolated liveness and link readings:** Serving links switch BFD to
    demand mode when heavy load drops control frames while congestion echoes
    confirm reachability, and topology/beacon delay readings hold or track
    unqueued troughs so self-inflicted load neither flaps liveness nor triggers
    link retirement or cap eviction.
4.  **Staged path migration and topology capacity growth (medium and slow
    stages):** When sender pacing still holds back sustained demand on a path,
    endpoints migrate path leases onto unthrottled alternate paths (medium
    stage); when sustained load saturates existing paths between nodes, topology
    selection promotes additional underlay links to expand capacity (slow
    stage).

### Positive consequences

*   Pulling queues inside the node restores control-over-data isolation over
    unowned underlays, keeping BFD sessions up and preventing load from inflating
    topology prices or retiring busy links.
*   Hot-path capacity holds steady under transient bursts and expands across
    alternate paths and new links under sustained demand, regardless of whether
    endhost traffic uses responsive TCP or unresponsive UDP.

### Negative consequences

*   Estimating moving bottleneck rates from active probes and tuning multi-stage
    thresholds without under-utilizing links or leaking queues into external
    buffers requires continuous validation in bandwidth-shaped simulation labs.

## Pros and cons of the options

### In-node QoS priority queuing alone

*   Good, because local priority queues require no rate estimation or ECN loop.
*   Bad, because unpaced egress overflows into external underlay FIFO buffers
    where local QoS disappears, corrupting probe RTT readings, dropping BFD
    packets, and causing topology selection to shrink hot-path capacity under
    load.

### Operator-configured link bandwidth shaping

*   Good, because fixed token-bucket shaping keeps queues inside the node when
    the true uplink rate is static and known.
*   Bad, because manual rate configuration violates automatic convergence and
    goes stale whenever shared home or cloud uplink capacity fluctuates.

### Hop-by-hop credit flow control or in-network reservations

*   Good, because per-hop credits prevent buffer overflow deterministically.
*   Bad, because pausing an upstream neighbor stalls unrelated transit paths
    across independent operators (head-of-line blocking), and reservations add
    stateful transit admission machinery and remove autonomous sender path
    choice.

### Endhost-only ECN propagation across overlay tunnels

*   Good, because endhost TCP stacks natively adjust congestion windows when
    marks reach them.
*   Bad, because unresponsive endhost UDP flows ignore marks, encrypted relay
    hops do not inspect inner transports, and endhost congestion control alone
    cannot trigger inter-AS path shifts or underlay link additions.

### Per-link braking, ECN sender pacing, load-isolated readings, and staged growth

*   Good, because it keeps queues inside the node without configured rates,
    preserves link liveness and readings under load, and scales capacity across
    paths and links across separated timescales.
*   Bad, because closed-loop coordination across dataplane braking, ECN pacing,
    path leases, and topology selection increases behavioral interaction surface.
