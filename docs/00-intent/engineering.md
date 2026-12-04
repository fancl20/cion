# Software engineering intent

Software engineering shapes how node components compose, handle faults, and
demonstrate correctness as the codebase evolves, and how claims about what is
built are settled with limited effort.

[TOC]

## Domain model

*   **Components, contracts, and invariants:** Software comprises interacting
    components with local context, explicit boundary contracts, internal
    invariants, and evolving runtime state.
*   **External inputs, authority, and faults:** Execution encounters untrusted
    external inputs, authority and configuration preconditions, and runtime
    failures in external peers or optional capabilities alongside essential
    operations.
*   **Externally observable behavior:** Program correctness and resource
    behavior manifest as externally observable outcomes across component
    contracts and end-to-end system boundaries.
*   **Limited effort:** Building, checking, and changing artifacts consume time,
    compute, and attention, and each is limited.
*   **Stakes of a change:** A change to an artifact differs from another in how
    much it touches and in what a defect in it would cost once accepted, and
    some defects escape every check applied before acceptance.
*   **Claims and evidence:** A claim about an artifact — that a parameter is
    right, that code behaves as intended, or that a rule catches what it is
    meant to catch — is supported by reasoning from stated constraints or by
    observing the artifact when it is exercised.

## Reasoning axioms

*   **Local reasoning and clarity:** Components interact through explicit,
    narrow contracts and state their invariants directly so each component is
    understandable and replaceable from local context alone.
*   **Soundness:** Preconditions and authority are explicit, and invalid
    inputs, unverified authority, or violated invariants fail immediately and
    visibly.
*   **Fault containment:** Runtime failures in external peers or optional
    capabilities remain confined to the affected scope while independent
    essential operations continue.
*   **External behavioral evidence:** Component and system correctness are
    judged by externally observable outcomes across contracts and end-to-end
    boundaries.
*   **Proportionate assurance:** Effort spent checking a change follows what the
    change touches and puts at risk, and what is left unchecked is stated.
*   **Evidence matched to the claim:** A claim that reasoning from stated
    constraints can settle is settled by reasoning; any other claim about how an
    artifact behaves is settled by observing it exercised.
