# Partition node into core, libraries, modules, and applications

*   Status: accepted
*   Date: 2026-11-22
*   Intents: [product](/docs/00-intent/product.md), [engineering](/docs/00-intent/engineering.md), [governance](/docs/00-intent/governance.md)
*   Specs: [architecture](/docs/02-specs/architecture.md), [security](/docs/02-specs/security.md)
*   Supersedes: [ADR-0009](/docs/01-adrs/0009-keep-a-minimal-node-core-and-move-everything-else-to-apps.md), [ADR-0013](/docs/01-adrs/0013-file-the-nodes-seams-as-modules.md), [ADR-0014](/docs/01-adrs/0014-select-resident-applications-by-name.md), [ADR-0018](/docs/01-adrs/0018-file-every-package-under-the-roof-of-its-kind.md), [ADR-0019](/docs/01-adrs/0019-give-link-liveness-a-core-package-of-its-own.md), [ADR-0020](/docs/01-adrs/0020-file-the-scion-native-channel-as-a-library.md), [ADR-0031](/docs/01-adrs/0031-publish-node-state-as-events-on-a-node-bus.md), [ADR-0040](/docs/01-adrs/0040-decide-from-measured-evidence-in-one-library-and-record-every-change.md), [ADR-0042](/docs/01-adrs/0042-file-the-beacon-policy-as-a-module.md), [ADR-0050](/docs/01-adrs/0050-compress-rpc-responses-of-a-kilobyte-or-more-with-snappy.md)

[TOC]

## Context and problem statement

Under the [product intent](/docs/00-intent/product.md), all functions of an
Autonomous System collapse into one process while operators vary local policies
and optional services. Under the
[engineering intent](/docs/00-intent/engineering.md) and
[governance intent](/docs/00-intent/governance.md), components interact through
narrow locally understandable contracts, contain optional faults away from
essential operations, and separate settled boundaries from empirically tuned
heuristics.

Collapsing forwarding, control RPCs, link liveness, trust PKI, storage,
topology formation, congestion pacing, beacon selection, host gateways,
coordination, and operator portals into a single process creates tension between
single-binary simplicity and internal isolation:

*   Optional host or operator services can entangle or crash core packet
    forwarding, violating fault containment.
*   Pluggable policies and storage backends can reach across one another's
    concrete internals, breaking local reasoning and clarity.
*   Asynchronous state sharing can degenerate into cyclic callback wires and
    duplicated statistical comparisons across subsystems.

How should the single-process node be partitioned so mandatory interoperability
mechanisms, shared building blocks, replaceable policy/storage seams, and
optional services remain decoupled and mechanically verifiable?

## Decision drivers

*   **Minimal operational footprint and automatic convergence (`product`):** Run
    an entire AS in one unprivileged binary that infers compatible resident
    services by default while permitting minimal-core deployments.
*   **Operator sovereignty (`product`):** Expose explicit policy seams where
    admission, membership, storage, and topology choices vary per operator.
*   **Fault containment and soundness (`engineering`):** Isolate
    mandatory forwarding and trust machinery from optional host, proxy, and
    operator services while rejecting invalid explicit service combinations
    immediately at startup.
*   **Local reasoning and clarity (`engineering`):** Keep each component's role
    and dependency direction understandable from local contracts, exchanging
    evolving runtime state without cyclic cross-subsystem callbacks.
*   **Canonical authority, stratified commitment, and external behavioral
    evidence (`governance`, `engineering`):** Share statistical evidence logic
    in one canonical library, isolate empirically tuned heuristics behind fixed
    module contracts, and verify component-roof boundaries deterministically.

## Considered options

*   **Flat feature packages wired directly:** Organize subsystems side-by-side
    by domain feature without tiered dependency roofs or a central application
    table.
*   **Plugin dynamic loading / out-of-process RPC extensions:** Isolate modules
    and applications into separate OS processes or dynamically loaded binaries.
*   **Four enforced package roofs (`core`, `libs`, `modules`, `apps`) wired by a
    composition root and decoupled by an in-process event bus.**

## Decision outcome

Chosen option: **Four enforced package roofs wired by a composition root and
decoupled by an in-process event bus**, realized as follows:

1.  **Four component roofs with one-way dependencies:**
    *   **Core** holds the fixed set of engines every node owes the rest of the
        network regardless of local policy (data plane, control plane, link
        liveness, echo responder, trust engine, and bootstrap WebPKI). Core
        depends only on shared libraries and module contracts, never on module
        implementations or applications.
    *   **Libraries** hold stateless or self-contained building blocks shared
        across boundaries (SCION sockets/path provider, authenticated SCION RPC
        channel negotiating rolling-compatible Snappy stream compression ahead
        of gzip, SCMP echo mechanics, statistical evidence comparisons, event
        bus, segment/identity/underlay types, and atomic state files). Libraries
        depend only on sibling libraries and pure module contracts, never on
        core engines, module implementations, or applications.
    *   **Modules** hold replaceable storage, admission, membership, beacon,
        congestion, and topology seams, separating each module's public contract
        from its isolated provider implementations.
    *   **Applications** hold optional node-resident services (WireGuard mesh
        and host gateway, coordination, internet egress, proxy provider,
        operator voting/passkey portals, and active path probing), registered in
        a single ordered table that infers compatible defaults when unspecified
        and validates explicit selections strictly at startup.
2.  **Composition root and mechanical enforcement:** A private composition layer
    binds concrete module implementations and selected applications at startup,
    while structural tests on each roof verify package membership and import
    directions automatically.
3.  **Event-bus state distribution and shared evidence primitives:** Components
    publish state transitions and ordered operational change records on a shared
    in-process node bus rather than wiring cross-component callbacks, and weigh
    noisy runtime measurements through a shared statistical-evidence library.

### Positive consequences

*   Core forwarding and trust remain minimal, auditable, and unaffected when
    optional applications are omitted or fail.
*   Import cycles and layer violations across core, libraries, module contracts,
    module implementations, and applications are caught deterministically by
    structural tests.
*   Cross-component state reactive flows and measurement confidence logic have a
    single canonical mechanism rather than scattered bespoke callbacks and
    ad-hoc thresholds.

### Negative consequences

*   Introducing a new cross-cutting capability requires classifying it cleanly
    into one of the four roofs and defining explicit contract types or bus
    events rather than reaching across package internals.

## Pros and cons of the options

### Flat feature packages wired directly

*   Good, because initial feature prototyping requires fewer interface packages.
*   Bad, because dependency tangles between core forwarding, concrete storage,
    and optional host services erode failure isolation and architectural
    readability over time.

### Out-of-process RPC extensions

*   Good, because OS process boundaries enforce hard memory and crash isolation.
*   Bad, because multi-binary orchestration, local IPC serialization, and
    cross-process supervision violate single-process operational simplicity.

### Four enforced package roofs with composition root and event bus

*   Good, because compile-time and structural-test boundaries preserve
    modularity inside a single unprivileged binary.
*   Good, because the closed application table supports both zero-configuration
    inference and explicit minimal-core deployments.
*   Bad, because strict roof rules require deliberate seam design before sharing
    state across subsystems.
