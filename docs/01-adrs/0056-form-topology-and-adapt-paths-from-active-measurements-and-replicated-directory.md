# Form topology and adapt paths via active measurements and node directory

*   Status: accepted
*   Date: 2026-11-22
*   Intents: [product](/docs/00-intent/product.md), [engineering](/docs/00-intent/engineering.md), [governance](/docs/00-intent/governance.md)
*   Specs: [architecture](/docs/02-specs/architecture.md), [security](/docs/02-specs/security.md)
*   Supersedes: [ADR-0017](/docs/01-adrs/0017-form-topology-with-measured-neighbor-utility.md), [ADR-0027](/docs/01-adrs/0027-tag-the-nodes-peers-cannot-dial.md), [ADR-0030](/docs/01-adrs/0030-punch-through-both-nats.md), [ADR-0032](/docs/01-adrs/0032-replicate-the-node-directory-on-every-node.md), [ADR-0035](/docs/01-adrs/0035-choose-paths-by-measured-health.md), [ADR-0037](/docs/01-adrs/0037-coordinate-link-changes-through-the-node-directory.md), [ADR-0039](/docs/01-adrs/0039-let-paths-react-links-settle-and-clusters-hold-still.md), [ADR-0041](/docs/01-adrs/0041-describe-nodes-by-tags-their-sources-apply.md), [ADR-0044](/docs/01-adrs/0044-keep-a-dialable-neighbor-in-each-directory-on-a-passive-link.md)

[TOC]

## Context and problem statement

Under the [product intent](/docs/00-intent/product.md),
[engineering intent](/docs/00-intent/engineering.md), and
[governance intent](/docs/00-intent/governance.md), nodes join across
heterogeneous UDP/IP reachability — public addresses, asymmetric or symmetric
NATs, and regional latency clusters — and must automatically discover peers,
establish resilient bounded-degree underlay links, detect link failures
promptly, and route endpoints around loss or degraded paths without oscillating
or blackholing in-flight traffic.

How should peer discovery, NAT traversal, link lifecycle, liveness, and endpoint
path selection coordinate across timescales?

## Decision drivers

*   **Automatic convergence after admission (`product`):** Form and heal
    underlay topology automatically by default while supporting explicit static
    link-set configuration when desired.
*   **Empirical runtime adaptation and endpoint path agency (`product`):** Drive
    link liveness, endpoint path leases, and link promotion/retirement from
    active runtime probes rather than static link weights.
*   **Fault containment and local reasoning (`engineering`):** Confine candidate
    probing and link retirement away from active transit paths so peer trials
    and planned link teardowns do not blackhole live traffic or create central
    directory single points of failure.
*   **Stratified commitment (`governance`):** Fix decidable cross-component
    contracts (replicated signed directory entries, `active` versus `passive`
    beacon gating, and BFD link verdicts) in Layer 2 while leaving staging
    rules, probe intervals, quantiles, trough formulas, cluster thresholds, and
    timescale tuning to Layer 3 policy.
*   **Damped multi-timescale feedback:** Let fast endpoint path-lease switches
    react ahead of slower underlay link promotions and retirements (and slower
    cluster membership shifts) so coupled routing and topology loops do not
    oscillate.

## Considered options

*   **Static operator-configured peering tables only:** Require operators to
    configure neighbor addresses and link weights manually on every node.
*   **Full-mesh underlay links among all discovered nodes:** Dial and maintain
    active beacon-carrying links between every pair of nodes in the network.
*   **Uncoordinated single-timescale link and path switching:** Promote and
    retire active links directly on short-term RTT/loss fluctuations without
    passive link staging or directory coordination.
*   **Replicated per-scope directory, reflector-assisted passive-to-active link
    lifecycle, BFD liveness, and fast endpoint path leases separated in
    timescale from topology changes.**

## Decision outcome

Chosen option: **Replicated per-scope directory, reflector-assisted
passive-to-active link lifecycle, BFD liveness, and multi-timescale path
leases**, realized as follows:

1.  **Flooded per-scope node directory and local node-bus tags:** Nodes
    replicate signed directory entries (reachability, dialability, cluster, and
    peer link state) along links within each connectivity scope so every node
    shares a consistent view for peer discovery, clustering, and coordinated
    link changes without a central directory SPOF, while publishing locally
    derived node tags on the in-process node bus for route selection.
2.  **Reflector-assisted NAT traversal and passive link staging:** Nodes behind
    NATs coordinate UDP hole-punching via dialable reflector peers in their
    directory scope, maintaining passive reachability to a dialable reflector.
    Candidate peer trials above the active neighbor floor stage in a `passive`
    mode (carrying probes, data, and joiner bootstrap beacons while suppressing
    transit beacons to enrolled peers and link-cap eviction) until measurement
    confirms promotion to `active` (while nodes below their neighbor floor or
    bridging a stranded tier activate directly), and planned retirements of
    healthy links drain through `passive` until advertised segments age out
    (while sustained down links retire immediately).
3.  **BFD link liveness:** Each serving link runs Bidirectional Forwarding
    Detection to drive fast forwarding up/down verdicts within the current
    data-plane generation without rebuilding sockets on transient flaps.
4.  **Separated timescales across path leases and topology links:** Endpoints
    maintain per-destination path leases probed via SCMP echoes and switch paths
    rapidly on confident loss or degradation, whereas the topology module
    promotes and retires underlay links on slower, settled evidence coordinated
    through directory announcements.

### Positive consequences

*   Sparse, bounded-degree topologies form automatically across public and NATed
    nodes and heal across partitions without manual neighbor tables.
*   Passive staging and passive drain eliminate routing blackholes during link
    probing and teardown, while timescale separation prevents routing-topology
    oscillation.
*   Concrete statistical estimators, timers, and thresholds remain tunable in
    Layer 3 under whole-network lab verification.

### Negative consequences

*   Coordinating directory replication, passive/active link states, BFD
    sessions, and SCMP path probes creates closed-loop interactions that must be
    verified continuously in deterministic simulation labs.

## Pros and cons of the options

### Static operator-configured peering tables only

*   Good, because underlay links never change unexpectedly.
*   Bad, because manual neighbor configuration violates zero-coordination
    convergence (retained only as an explicit opt-in static topology provider).

### Full-mesh underlay links among all nodes

*   Good, because every pair has a 1-hop path without link selection policy.
*   Bad, because socket, probe, and beacon overhead grows quadratically and
    fails across mutually undialable NAT pairs.

### Uncoordinated single-timescale link and path switching

*   Good, because implementation state is simpler than passive staging.
*   Bad, because advertising unverified links blackholes traffic, tearing links
    down abruptly breaks in-flight paths, and reacting at one timescale causes
    peers to oscillate.

### Replicated directory, passive-to-active links, and multi-timescale leases

*   Good, because it achieves zero-configuration NAT-capable topology formation
    and fast endpoint failover without routing blackholes or oscillation.
*   Bad, because tuning policy parameters requires empirical whole-network
    benchmarking rather than local unit inspection alone.
