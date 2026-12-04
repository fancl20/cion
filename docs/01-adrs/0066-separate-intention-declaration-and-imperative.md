# Separate intention, declaration, and imperative across two bridges

*   Status: accepted
*   Date: 2026-12-03
*   Intents: [governance](/docs/00-intent/governance.md)
*   Specs: [governance](/docs/02-specs/governance.md)
*   Supersedes: [ADR-0052](/docs/01-adrs/0052-separate-intention-declaration-and-imperative.md)

[TOC]

## Context and problem statement

Under the [governance intent](/docs/00-intent/governance.md), a repository
coordinates principals, discretionary agents, and mechanical executors across
deductive boundaries and empirical behavior, governed by canonical authority,
self-contained present state with preserved history, stratified commitment,
boundary-aligned autonomy, and self-hosted governance.

Executable code provides canonical authority for concrete mechanisms yet erases
rejected boundaries and falsified candidates, and cannot separate binding
invariants from incidental implementation details. Conversely, unstructured or
poorly stratified documentation fails in predictable ways:

*   When boundary decisions capture detail they do not decide, such as
    heuristics or parameters, routine change forces partial amendment chains
    that break self-contained present state.
*   When qualitative framing and testable contracts share flat prose, open
    trade-offs masquerade as mechanical rules or concrete practices leak upward
    into intent.
*   When concrete mechanism plans are frozen prior to execution, empirical work
    violates stratified commitment by fixing execution-dependent behavior before
    observation.
*   When all transitions share a single undifferentiated log, long-lived
    boundary rationales become buried inside high-frequency mechanism changes.

What artifact architecture satisfies all five governance axioms across both
regulated domains and the governance framework itself?

## Decision drivers

*   **Canonical authority:** Give each value framing, boundary contract, and
    concrete mechanism one authoritative home while keeping entrypoints and
    compliance checks subordinate to it.
*   **Self-contained present state and preserved history:** Keep present intent,
    contracts, and code complete and mutually consistent at every accepted
    mainline state without citing or replaying history, while preserving
    rejected options and falsified experiments separately.
*   **Stratified commitment:** Separate qualitative framing that boundaries can
    be evaluated against, deterministic contracts, and executable mechanisms
    into forms matched to each, and record each transition between them in a
    form matched to its kind: a boundary decision as precedent that later
    decisions consult, kept whole and current, and an empirical realization as
    evidence that binds nothing later.
*   **Boundary-aligned autonomy:** Gate value and boundary shifts on principal
    alignment while enabling autonomous realization under deterministic
    verification.
*   **Self-hosted governance:** Express and evolve governance itself within the
    chosen artifact architecture.
*   **Established conventions (unanchored):** Build on widely used external
    conventions for normative keywords, decision-record structure, style, and
    commit messages instead of defining local ones.
*   **Readable mainline history (unanchored):** Keep one line per transition on
    the mainline, with a realization's rationale and evidence in its `Change`
    record rather than repeated in a commit body.

## Considered options

*   **Code and version-control history alone:** Keep all rationale in commit
    logs and inline comments, with no separate intent, contract, or transition
    artifacts.
*   **Two living layers (`Declaration` and `Imperative`) with `ADRs` and commit
    logs:** Maintain specifications and code bridged by ADRs, folding intent
    into specifications and relying on commit logs for realization history.
*   **Append-only specification stream:** Publish numbered specifications that
    amend earlier specifications through `Updates` chains.
*   **Three living state layers (`Intention`, `Declaration`, `Imperative`) with
    one unified transition log:** Separate the three state strata, recording
    both boundary decisions and empirical realizations in a single chronological
    record stream.
*   **Three living state layers (`Intention`, `Declaration`, `Imperative`)
    connected by two distinct transition bridges (`ADR` and `Change`).**

## Decision outcome

Chosen option: **Three living state layers connected by two distinct transition
bridges**, realized as follows:

1.  **Three living state layers, separated into distinct artifacts, edited in
    place, and free of historical bridge citations:**
    *   **Intention** holds strictly upstream, non-normative framing that
        boundaries can be evaluated against.
    *   **Declaration** holds rule-deterministic specifications stating only
        what boundary decisions fix, grounded in explicit `Intention` domains
        and verified by compliance checks that defer to the specification as
        canonical authority, together with the wire and RPC schemas the
        repository partition designates.
    *   **Imperative** holds executable source, build, and verification code —
        the sole canonical representation of concrete mechanisms.
2.  **Two immutable transition bridges matched to distinct lifecycles:**
    *   **ADR (`Intention -> Declaration`)** records discretionary boundary
        precedents, each holding only what its decision turns on and naming the
        `Intention` domains it applies and the `Declaration` specifications it
        binds. Novel boundary choices and explicit `Declaration` escalation
        gates pause for principal alignment, and accepted and declined decisions
        both remain discoverable per specification. Changing an existing
        decision supersedes the earlier ADR in full, and removing one retires
        it.
    *   **Change (`Declaration -> Imperative`)** records what was built or tried
        and the verification or falsifying evidence for it. `Change` records
        co-evolve with empirical work, do not wrap pure `Intention` or
        `Declaration` updates, and do not establish architectural precedent.
3.  **External and derived artifacts outside governed state:** External
    conventions adopted for normative keywords, record structure, style, and
    commit messages, and derived human/agent entrypoints, sit outside the three
    governed state layers and define no independent rules.
4.  **Self-hosted governance:** Governance framing (`Intention`) and contracts
    (`Declaration`) inhabit the same layers and bridges as regulated domains.
5.  **One-line commit summaries:** A mainline commit message is a single
    one-line Conventional Commit summary, so that the rationale of a
    realization resides in its `Change` record alone and not in a commit body
    as well.

### Positive consequences

*   Mechanism and parameter tuning touch only `Imperative` code and a `Change`
    record, while `Declaration` updates land with their `ADR` precedent alone;
    neither they nor pure `Intention` updates carry a redundant `Change`
    wrapper.
*   Living `Intention`, `Declaration`, and `Imperative` artifacts stand complete
    at `HEAD` without citing or replaying `ADRs` or `Changes`.
*   Separating `ADRs` from non-precedential `Changes` bounds qualitative gates
    through accepted and declined precedents per specification and keeps the
    boundary rationale still in force apart from realization history.
*   An `ADR` that holds only what its decision turns on is superseded when the
    reasoning moves, not when a detail it never decided changes.

### Negative consequences

*   Contributors and agents must classify work across layers upfront and pause
    whenever novel boundary reasoning or a `Declaration` escalation trigger
    requires principal alignment.
*   An `ADR` does not show the rule it shaped: the specification holds the
    current shape, and an earlier one is found only in version-control history.

## Pros and cons of the options

### Code and version-control history alone

*   Good, because concrete behavior has zero prose duplication.
*   Bad, because rejected boundaries and unmerged falsified experiments are
    lost, and invariants cannot be distinguished from incidental code details.

### Two living layers with ADRs and commit logs

*   Good, because ADRs and specifications capture boundary contracts with fewer
    record types.
*   Bad, because folding `Intention` into specifications mixes open trade-off
    axioms with normative rules, and commit logs omit unmerged falsified
    experiments.

### Append-only specification stream

*   Good, because RFC 2119 modality separates invariants from implementation
    freedom.
*   Bad, because `Updates` patch chains require historical replay to reconstruct
    present state.

### Three state layers with one unified transition log

*   Good, because one transition schema is simpler to learn and to check.
*   Bad, because one schema and lifecycle cannot fit both a precedent, which the
    principal rules on and which stays in force until superseded as a whole or
    retired, and a realization, which lands autonomously and binds nothing
    later; mixing them also obscures which boundary rationales remain active.

### Three state layers with ADR and Change bridges

*   Good, because each living layer and each transition bridge matches one
    epistemic role and lifecycle.
*   Good, because self-hosted governance grounds bootstrap and future workflow
    evolution inside the framework itself.
*   Bad, because maintaining discipline across three layers and two bridges
    requires review and automated compliance checks.
