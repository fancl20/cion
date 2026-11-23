# Adopt fail-fast Go contracts and deterministic verification toolchain

*   Status: accepted
*   Date: 2026-11-22
*   Intents: [product](/docs/00-intent/product.md), [engineering](/docs/00-intent/engineering.md), [governance](/docs/00-intent/governance.md)
*   Specs: [engineering](/docs/02-specs/engineering.md)
*   Supersedes: [ADR-0050](/docs/01-adrs/0050-compress-rpc-responses-of-a-kilobyte-or-more-with-snappy.md)

[TOC]

## Context and problem statement

Under the [product intent](/docs/00-intent/product.md),
[engineering intent](/docs/00-intent/engineering.md), and
[governance intent](/docs/00-intent/governance.md), CION deploys as a
self-contained unprivileged node integrating SCION cryptographic packet
processing, QUIC/HTTP control transport, userspace WireGuard and TCP/IP
networking, and passkey web services, while requiring local code clarity,
soundness, fault containment, external behavioral evidence, and deterministic
mechanical verification.

Selecting the implementation language and leaving external dependency
boundaries, validation, error-handling, and testing conventions implicit creates
recurring trade-offs across ecosystem reuse, dependency sprawl, binary
portability, internal defensive boilerplate, and test determinism.

Which implementation toolchain, external dependency gate, boundary-validation
and failure-propagation model, and verification discipline should govern Layer 3
code?

## Decision drivers

*   **Minimal operational footprint (`product`):** Produce a single
    cross-platform unprivileged node binary without C toolchains or external
    runtime daemons.
*   **Local reasoning and clarity (`engineering`):** Favor Go standard-library
    packages where sufficient, straightforward control flow, explicit error
    values, uniform formatting, timeless non-redundant comments, and plain
    standard-library test assertions without opaque mock or DSL frameworks.
*   **Soundness (`engineering`):** Establish input validity at explicit entry
    boundaries and surface operational errors or violated internal invariants
    immediately rather than concealing bad state behind defensive internal
    fallbacks.
*   **Fault containment (`engineering`):** Separate fatal mandatory-engine
    failures that abort the node from optional-service or peer failures that
    degrade locally without interrupting core forwarding.
*   **External behavioral evidence and boundary-aligned autonomy (`engineering`,
    `governance`):** Gate new direct external module dependencies on principal
    precedent while verifying concurrent and time-dependent behavior through
    observable contracts under deterministic virtual time, race detection, and
    non-overlapping verification gates.
*   **Protocol library ecosystem reuse:** Directly integrate maintained
    userspace protocol, cryptographic, storage, CLI, and observability packages
    where reimplementing wire or cryptographic stacks from scratch is unsafe or
    impractical.

## Considered options

*   **Rust systems toolchain:** Implement the node in Rust with compile-time
    ownership and algebraic error types, building custom SCION, Tailscale
    control, and userspace netstack integrations.
*   **Go toolchain with un-gated utility dependencies, defense-in-depth internal
    re-validation, and mock/DSL test frameworks:** Implement in Go while
    allowing ad-hoc helper dependencies, re-checking arguments defensively
    across internal layers, and testing via mocked interfaces and third-party
    assertion libraries.
*   **Go toolchain with ADR-gated direct external dependencies, single-entry
    boundary validation, explicit `error` propagation, supervised fault
    isolation, and sequential standard-library virtual-time verification.**

## Decision outcome

Chosen option: **Go toolchain with ADR-gated direct external dependencies,
single-entry boundary validation, explicit `error` propagation, supervised fault
isolation, and sequential standard-library virtual-time verification**, realized
as follows:

1.  **Go toolchain, ADR-gated direct dependencies, uniform style, and timeless
    comments:** Production and test code use Go for single-binary
    cross-compilation, built-in race detection, and runtime virtual-time
    testing, governed by a single external style baseline, automated
    formatting/import normalization, and static linting. Code prefers the Go
    standard library where functionally sufficient (integrating dedicated
    external modules for SCION wire/PKI processing,
    QUIC/Connect/Protobuf/CBOR/Snappy transport, ACME/WebAuthn authentication,
    embedded key-value storage, userspace WireGuard/netstack/Tailscale
    coordination, CLI command parsing, and OpenTelemetry/Prometheus telemetry);
    introducing or replacing any direct external Go module dependency requires
    an accepted ADR precedent calibrated against prior accepted and rejected
    candidates. Comments describe current behavior and non-obvious invariants in
    place without historical narration or bridge citations.
2.  **Validate at entry boundaries, propagate operational errors, fail fast on
    broken invariants:** Untrusted CLI, file, and network inputs are validated
    where they enter before mutating state or trusting authority while avoiding
    redundant internal re-validation. Operational failures propagate through
    explicit `error` values unless governed by an explicit best-effort drop,
    retry, or log/metric policy, reserving `panic` for unreachable internal
    invariant violations or fatal startup entropy preconditions on code paths
    with no `error` return.
3.  **Supervised fault containment:** Node task supervision separates fatal
    mandatory tasks (which immediately cancel the supervision group on error)
    from degradable optional services (which recover panics, log failures, and
    leave core forwarding running).
4.  **Standard-library virtual-time tests and sequential verification gates:**
    Tests use Go's standard test runner, structural value comparison over
    low-level reflection, and deterministic virtual-time bubbles or explicit
    readiness signals instead of wall-clock sleeps or third-party assertion/mock
    libraries. Pre-commit verification runs import/code formatting, static
    vetting, and linting first, followed sequentially by race-enabled
    unit/integration tests and whole-network behavior labs so concurrent lab
    runs never interfere.

### Positive consequences

*   CION integrates dedicated protocol, cryptographic, and userspace networking
    stacks into one portable Go binary while keeping the direct dependency set
    bounded through explicit ADR precedents rather than arbitrary numeric caps
    or un-gated drift.
*   Internal code stays concise and locally readable because entry validation is
    canonical and broken internal invariants surface immediately during
    deterministic virtual-time testing.

### Negative consequences

*   Garbage-collected runtime memory overhead requires explicit buffer sizing in
    high-throughput packet paths compared to non-GC languages, and adding a new
    direct external dependency pauses for principal ADR alignment.
*   Omitting validation at an external entry boundary can expose internal code
    that deliberately omits redundant defensive checks, requiring strict entry
    validation discipline and sequential pre-commit lab execution.

## Pros and cons of the options

### Rust systems toolchain

*   Good, because compile-time ownership eliminates GC overhead and enforces
    exhaustive sum-type error handling.
*   Bad, because re-implementing and maintaining wire-compatible SCION PKI/path
    libraries, Tailscale client coordination, and userspace netstack egress from
    scratch adds massive protocol maintenance risk.

### Go with un-gated dependencies, defense-in-depth, and mock frameworks

*   Good, because local convenience packages and redundant internal checks
    reduce immediate authoring friction.
*   Bad, because un-gated utility additions erode dependency minimalism,
    scattered validation obscures canonical preconditions, and mocks couple
    tests to internal structure rather than observable behavior.

### Go with ADR-gated dependencies, single-entry validation, and virtual-time gates

*   Good, because it combines ecosystem compatibility and single-binary
    portability with Go's built-in race and virtual-time testing under soundness
    and fault containment.
*   Bad, because entry boundaries, dependency additions, and packet-buffer
    allocations require deliberate engineering discipline.
