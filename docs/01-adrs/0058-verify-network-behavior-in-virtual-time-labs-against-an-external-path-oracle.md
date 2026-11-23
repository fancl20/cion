# Verify network behavior in virtual-time labs against an external path oracle

*   Status: accepted
*   Date: 2026-11-22
*   Intents: [product](/docs/00-intent/product.md), [engineering](/docs/00-intent/engineering.md), [governance](/docs/00-intent/governance.md)
*   Specs: [engineering](/docs/02-specs/engineering.md)
*   Supersedes: [ADR-0025](/docs/01-adrs/0025-judge-network-behavior-by-the-paths-it-serves.md)

[TOC]

## Context and problem statement

Under the [product intent](/docs/00-intent/product.md),
[engineering intent](/docs/00-intent/engineering.md), and
[governance intent](/docs/00-intent/governance.md), closed-loop distributed
behaviors — topology settling, path-lease failover, NAT traversal, multi-core
failover, and congestion-driven link growth across dozens of minutes of
simulated network life — cannot be verified reliably using wall-clock sleeps,
isolated unit mocks, or assertions on internal link counts that can look healthy
even while chosen end-to-end paths detour wildly or blackhole traffic.

How should whole-network correctness and routing quality be verified
deterministically across changes to topology, beaconing, congestion, and path
policies?

## Decision drivers

*   **Endpoint path agency and empirical runtime adaptation (`product`):** Judge
    the network by the end-to-end paths endpoints actually receive across
    dynamic underlay faults and delay shifts, graded against ground-truth
    underlay physics outside the node's own estimators.
*   **External behavioral evidence (`engineering`):** Verify multi-node
    protocols by externally observable end-to-end delivery and path quality
    rather than isolated internal mocks or internal link-table counts.
*   **Stratified commitment and boundary-aligned autonomy (`governance`):**
    Execute multi-minute scenarios reproducibly under deterministic mechanical
    verification, separating pass/fail CI reachability invariants from
    benchmarked latency stretch, churn, throughput, and memory metrics.

## Considered options

*   **Component unit tests and real wall-clock container integration tests:**
    Test packages in isolation and run multi-container smoke tests in real time.
*   **Virtual-time labs asserting internal link-set properties:** Simulate nodes
    in virtual time and assert link counts or internal table state per scenario.
*   **Virtual-time whole-network labs grading served end-to-end paths against an
    external shortest-path oracle, separating hard invariants from benchmark
    metrics.**

## Decision outcome

Chosen option: **Virtual-time whole-network labs grading served end-to-end paths
against an external shortest-path oracle**, realized as follows:

1.  **In-process virtual-time network fabric:** Whole-network labs boot full
    nodes through the production composition root over a simulated userspace
    packet fabric shaping per-pair latency, jitter, loss, bandwidth, and NAT
    behavior inside deterministic virtual time.
2.  **End-to-end reachability gates and external oracle benchmarks:** Pass/fail
    CI labs verify topology settling (non-oscillation), endpoint chosen-path
    reachability, and fault/partition recovery across multi-node scenarios,
    while benchmark labs grade the paths endpoints actually serve against
    shortest-path references (including single-link cuts, stretch, churn,
    throughput, and memory) computed directly from the fabric's ground-truth
    underlay delays, independent of the nodes' internal estimates.

### Positive consequences

*   Hours of multi-node protocol convergence, link cuts, and load shifts execute
    deterministically in continuous integration without wall-clock sleeps.
*   Policy changes across topology, beaconing, congestion, and path selection
    are evaluated on one objective end-to-end yardstick rather than brittle
    internal implementation assertions.

### Negative consequences

*   Whole-network virtual-time labs are CPU-intensive and require serialized
    non-overlapping test execution to keep resource measurements accurate.

## Pros and cons of the options

### Unit mocks and wall-clock container integration tests

*   Good, because real OS sockets exercise kernel networking stacks directly.
*   Bad, because multi-minute convergence and loss windows are slow and flaky in
    wall-clock time.

### Virtual-time labs asserting internal link-set properties

*   Good, because virtual time makes multi-minute runs fast and deterministic.
*   Bad, because healthy-looking link counts can hide severe path stretch,
    unusable stale segments, or broken endpoint path selection.

### Virtual-time labs grading served paths against an external oracle

*   Good, because deterministic execution pairs directly with end-to-end
    black-box grading of what traffic experiences.
*   Bad, because maintaining a faithful userspace packet/bandwidth fabric adds
    simulation harness engineering work.
