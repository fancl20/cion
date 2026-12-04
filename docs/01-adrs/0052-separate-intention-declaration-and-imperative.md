# Separate intention, declaration, and imperative across two bridges

*   Status: superseded by [ADR-0066](/docs/01-adrs/0066-separate-intention-declaration-and-imperative.md)
*   Date: 2026-11-22
*   Intents: [governance](/docs/00-intent/governance.md)
*   Specs: [governance](/docs/02-specs/governance.md)
*   Supersedes: [ADR-0000](/docs/01-adrs/0000-use-madr.md)

[TOC]

## Context and problem statement

Under the [governance intent](/docs/00-intent/governance.md), the repository
coordinates principals, discretionary agents, and mechanical executors across
deductive boundaries and empirical network behavior, governed by canonical
authority, self-contained present state with preserved history, stratified
commitment, boundary-aligned autonomy, and self-hosted governance.

Recording architectural decisions in MADR alone, paired with prose design
overviews and pre-code proposals, revealed recurring structural failure modes as
the codebase grew:

*   Boundary decision records absorbed concrete estimator quantiles, timers, and
    package layouts, forcing dozens of partial narrowing amendments whenever
    empirical lab experiments tuned a policy.
*   System and security design documents mixed qualitative guiding principles
    with normative obligations and concrete algorithm descriptions, obscuring
    which statements were hard invariants versus tunable heuristics.
*   Pre-code proposal schemas framed closed-loop protocol realization as a
    frozen upfront plan rather than an empirically co-evolved transition record.
*   Governance rules lived across root markdown files outside the record system
    they regulated.

What repository artifact architecture satisfies all five governance axioms
across both the network system and the governance framework itself?

## Decision drivers

*   **Canonical authority:** Give each value framing, boundary contract, and
    concrete mechanism one authoritative home while keeping entrypoints and
    compliance checks subordinate to it.
*   **Self-contained present state and preserved history:** Keep present intent,
    contracts, and code complete and mutually consistent at every mainline state
    without citing or replaying history, while preserving rejected options and
    falsified experiments separately.
*   **Stratified commitment:** Separate qualitative framing, deterministic
    contracts, and executable mechanisms into forms matched to each.
*   **Boundary-aligned autonomy:** Gate value and boundary shifts on principal
    alignment while enabling autonomous empirical iteration under deterministic
    verification.
*   **Self-hosted governance:** Express and evolve governance itself within the
    chosen artifact architecture.

## Considered options

*   **MADR records, prose design overviews, and pre-code proposals:** Retain the
    prior layout without separating qualitative intent from normative RFC 2119
    specifications or banishing heuristics from active ADRs.
*   **Two living layers (`Declaration` and `Imperative`) with `ADRs` and commit
    logs:** Maintain specifications and code bridged by ADRs, folding intent
    into specifications and relying on commit logs for realization history.
*   **Three living state layers (`Intention`, `Declaration`, `Imperative`) with
    one unified transition log:** Separate the three state strata while
    recording both boundary decisions and empirical realizations in a single
    chronological stream.
*   **Three living state layers (`Intention`, `Declaration`, `Imperative`)
    connected by two distinct transition bridges (`ADR` and `Change`).**

## Decision outcome

Chosen option: **Three living state layers connected by two distinct transition
bridges**, realized as follows:

1.  **Three living state layers, separated into distinct artifacts, edited in
    place, and free of historical bridge citations:**
    *   **Intention** holds strictly upstream, positive, non-normative,
        non-tautological framing (closed-world domain models and mutually
        independent reasoning axioms whose negations are coherent alternatives,
        with no downstream links or reverse-engineered concrete practices).
    *   **Declaration** holds rule-deterministic specifications of entity
        definitions, component boundaries, contracts, security gates, wire
        schemas, and governance rules using RFC 2119 / RFC 8174 modality
        (`MUST`, `MUST NOT`, `SHOULD`, `MAY`) — pairing qualitative repo-wide
        defaults with mechanically decidable escalation triggers — verified
        wherever decidable by automated compliance checks that defer to Layer 2
        as canonical authority.
    *   **Imperative** holds executable source, build, and verification code —
        the sole canonical representation for concrete algorithms, heuristics,
        and tunable parameters.
    *   **External and derived artifacts outside governed state:** Imported
        third-party references (protocol drafts, style guides, Conventional
        Commits, and license text) and derived human/agent entrypoints sit
        outside governed state and define no independent rules.
2.  **Two immutable transition bridges matched to distinct lifecycles:**
    *   **ADR (`Intention -> Declaration`)** records discretionary boundary
        precedents in MADR structure, naming applicable `Intention` domains and
        bound `Declaration` specifications while permitting explicit unanchored
        local drivers whose recurrence signals candidate `Intention` revisions.
        Novel boundary choices and explicit `Declaration` escalation triggers
        pause for principal alignment (`proposed`, then `accepted` or `rejected`
        so both positive and negative boundary precedents remain discoverable
        per specification). Overturning an existing decision supersedes the
        earlier ADR in full (`superseded`), narrow orthogonal precedents append
        first and periodically compact into consolidated ADRs, and obsolete
        boundaries transition to `retired`.
    *   **Change (`Declaration -> Imperative`)** records the motivation, design,
        candidate alternatives, and verification or falsifying evidence solely
        for substantive `Imperative` realizations, verification harnesses, and
        falsified experiments (`proposed`, `implemented`, or `rejected`).
        `Change` records co-evolve with empirical testing, do not wrap pure
        `Intention` or `Declaration` updates, and do not establish architectural
        precedent.
3.  **Self-hosted governance and commit discipline:** Governance framing
    (`Intention`) and contracts (`Declaration`) inhabit the same layers and
    bridges as product and engineering domains. Automated agents pause for
    principal review prior to committing changes on the repository, and mainline
    commits carry a single one-line Conventional Commit summary (with `(change
    NNNN)` when landing or rejecting a Change) so multi-paragraph empirical
    rationale resides canonically in `Change` records rather than commit bodies.

### Positive consequences

*   Empirical tuning of estimators, timers, and buffer sizes touches only
    `Imperative` code and a `Change` record, while pure `Intention` or
    `Declaration` updates land with their `ADR` precedent alone without
    redundant `Change` wrappers.
*   Living `Intention`, `Declaration`, and `Imperative` files stand complete at
    `HEAD` without historical citations or amendment replay.
*   Automated structural tests verify document schemas, link hygiene, and
    supersession integrity alongside code tests, while `accepted` and `rejected`
    ADRs calibrate qualitative boundary gates per specification.

### Negative consequences

*   Contributors and agents must classify work across layers upfront and pause
    whenever novel boundary reasoning or a `Declaration` escalation trigger
    requires principal alignment.
*   Appending narrow `ADR` precedents requires periodic consolidation to keep
    the active `accepted` set per specification concise.

## Pros and cons of the options

### MADR records, prose design overviews, and pre-code proposals

*   Good, because it requires no migration of historical documents.
*   Bad, because prose overviews conflate principles with contracts, and
    heuristic leakage into ADRs creates overlapping partial-narrowing chains.

### Two living layers with ADRs and commit logs

*   Good, because ADRs and specifications capture boundary contracts with fewer
    record types.
*   Bad, because folding `Intention` into specifications mixes open trade-off
    axioms with normative rules, and commit logs omit unmerged falsified
    experiments and structured benchmark comparisons.

### Three state layers with one unified transition log

*   Good, because it satisfies all five axioms with a single transition schema.
*   Bad, because mixing long-lived boundary decisions with frequent empirical
    tuning obscures active boundary rationales and complicates whole-boundary
    supersession tracking.

### Three state layers with ADR and Change bridges

*   Good, because each living layer and each transition bridge matches one
    epistemic role and lifecycle.
*   Good, because self-hosted governance grounds repository workflow rules and
    automated doc auditing inside the framework itself.
*   Bad, because maintaining discipline across five artifact roles requires
    review and automated compliance checks.
