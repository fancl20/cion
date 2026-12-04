# Enforce continuous governance through cold-start four-test review

*   Status: superseded by [ADR-0067](/docs/01-adrs/0067-enforce-continuous-governance-through-cold-start-review.md)
*   Date: 2026-11-23
*   Intents: [governance](/docs/00-intent/governance.md)
*   Specs: [governance](/docs/02-specs/governance.md)

[TOC]

## Context and problem statement

Under the [governance intent](/docs/00-intent/governance.md), repository
commitments span qualitative value priorities, deterministic boundary
predicates, and empirical mechanisms, maintained by principals, discretionary
agents under bounded context, and mechanical executors.

[ADR-0052](/docs/01-adrs/0052-separate-intention-declaration-and-imperative.md)
establishes the three-layer, two-bridge artifact partition and mandates
automated compliance checks for mechanically decidable `HEAD`-tree invariants.
However, mechanical executors can evaluate only closed syntactic and
already-coded runtime predicates. Left to automated checks and informal author
self-review alone, the governance framework decays across three predictable
failure modes:

*   **Shared-context blindness:** An author or agent reviewing inside its own
    authoring session retains unwritten intent and rationalizations in working
    context, reading what was meant rather than what stands on disk and masking
    violations of bounded-context local readability.
*   **Semantic cross-layer drift:** Mechanical checks cannot tell when Layer 3
    code silently crosses an undeclared architectural boundary or contradicts a
    prose specification predicate on an untested path, when a specification
    disguises subjective craft or unattainable physical goals as `MUST`
    invariants, or when a new ADR leaves overridden clauses standing in an
    earlier `accepted` ADR.
*   **Single-pass fix drift:** Edits made to resolve initial review findings
    routinely introduce subtle secondary contradictions or redundancies unless
    re-verified to convergence.

What discretionary review process and evaluation rubric enforce semantic
governance continuously across transitions at bounded per-commit cost without
relying on subjective "review harder" exhortations?

## Decision drivers

*   **Self-contained present state and preserved history (`governance`):** Test
    directly whether repository artifacts on disk stand locally readable and
    internally consistent under bounded context without authoring history, while
    preserving mainline invariants inductively across transitions.
*   **Stratified commitment (`governance`):** Delegate closed syntactic and
    runtime checks to deterministic executors, focus discretionary review on
    semantic layer boundaries and modality rules within the transition's blast
    radius, and state the review gates themselves as objective predicates.
*   **Canonical authority (`governance`):** Eliminate duplicated commitments,
    schema transcriptions, derivable clauses, and historical scar prose across
    layers and derived entrypoints.
*   **Boundary-aligned autonomy (`governance`):** Catch silent boundary shifts
    and modality trade-offs so they escalate to the principal, while letting
    in-scope fixes converge autonomously.
*   **Self-hosted governance (`governance`):** Express the review protocol
    within the governance specification and apply its criteria uniformly across
    all repository roles, including governance changes themselves.

## Considered options

*   **Mechanical compliance checks and author self-check alone:** Rely on CI
    test suites, linters, and the authoring contributor or agent reviewing its
    own diff in-session.
*   **Ad-hoc peer review without a fixed falsification rubric:** Require a
    second reviewer or subagent to inspect diffs using open-ended judgment.
*   **Per-directory procedural checklists or whole-repository sweeps per
    commit:** Enumerate separate multi-point checklists per directory role or
    re-audit the entire repository corpus on every transition.
*   **Context-isolated ("cold-start") blast-radius review across four universal
    falsification tests (`Conformance`, `Consistency`, `Sufficiency`,
    `Necessity`) iterated to closed finding disposition.**

## Decision outcome

Chosen option: **Context-isolated cold-start blast-radius review across four
universal falsification tests iterated to closed finding disposition**, realized
as follows:

1.  **Cold-start isolation and inductive blast-radius scope:** Every mainline
    commit outside purely mechanical maintenance undergoes review in an
    independent context supplied solely with the repository working tree and
    version-control diff/history on disk, without any authoring-session context,
    summaries, or reasoning transcripts. Per-commit review derives its read set
    from the diff and [root `AGENTS.md`](/AGENTS.md) rather than an
    author-curated file list, inspecting modified artifacts — plus direct
    callers, dependents, or paired specifications when a seam changes, and
    existing `accepted` or `rejected` ADRs sharing `Specs:` when `ADR` or
    `Declaration` artifacts change — against routed `Intention` and
    `Declaration` targets while omitting untouched subsystems, unrelated
    specifications and historical records, and unaffected compliance-test
    harnesses once applicable automated checks pass (reserving whole-repository
    sweeps for periodic audits).
2.  **Four orthogonal, role-agnostic falsification tests (within the evaluated
    scope):**
    *   **Conformance (vertical fidelity):** The transition as a whole and every
        added or modified artifact satisfy all applicable obligations in
        `Declaration` and upstream commitments in `Intention`.
    *   **Consistency (horizontal coherence):** Enacted state (governed living
        state, `accepted` ADRs, derived entrypoints, and any `implemented`
        Change landed in the transition) holds zero contradictions across
        co-existing files or clauses within a file, while added or modified
        `proposed` and `rejected` records remain internally coherent (and
        `proposed` Changes remain consistent with settled `Intention`,
        `Declaration`, and `accepted` ADRs).
    *   **Sufficiency (closure):** No required artifact, boundary, or check is
        omitted — required ADR, Change, and automated compliance-check artifacts
        accompany their corresponding edits, boundary predicates cover their
        declared state space, and Layer 3 behavioral changes carry deterministic
        tests that fail when the claimed behavior is mutated.
    *   **Necessity (ablation):** No clause, check, test, or comment is
        superfluous — any element whose removal weakens no canonical commitment
        at its rightful layer, opens no unvalidated boundary precondition, stops
        catching no distinct failure class, and drops no locally non-derivable
        fact is omitted.
3.  **Closed finding disposition and terminating convergence:** Every finding
    from a cold-start pass resolves under one of four closed dispositions:
    (a) factually refuted against working-tree or version-control state on disk
    (no repository edit), (b) justified local `SHOULD` / `SHOULD NOT` departure
    retained as-is (no repository edit), (c) pre-existing defect residing solely
    in untouched out-of-scope files (preserving valid `Declaration` predicates
    and reporting or tracking the defect without weakening specifications), or
    (d) in-scope resolution (pausing for principal alignment when boundary- or
    modality-altering, then applying in-scope repository edits prior to
    landing). Whenever repository files are modified, automated checks and
    cold-start review re-run over the updated transition's blast radius; review
    converges on a pass requiring zero further repository edits (all findings,
    if any, fall solely under (a)–(c)).

### Positive consequences

*   Cold-start isolation directly operationalizes bounded-context readability:
    any assumption present only in the author's head surfaces immediately as a
    conformance, consistency, or sufficiency failure.
*   Deriving per-commit scope inductively from the diff and
    [root `AGENTS.md`](/AGENTS.md) bounds review cost to the transition's blast
    radius without trusting author-selected context.
*   Four orthogonal operators replace sprawling per-directory checklists while
    catching both over-specification (`Necessity`) and silent boundary,
    artifact, or test omissions (`Sufficiency`), and terminating on a zero-edit
    pass eliminates fix drift cleanly.

### Negative consequences

*   Running independent cold-start review passes across multi-round fixes still
    adds review latency and compute/human cost compared to single-pass author
    checks.
*   Inductive per-commit scoping relies on accurate routing in
    [root `AGENTS.md`](/AGENTS.md) and periodic whole-repository audits to
    surface latent drift across untouched files, while borderline `Sufficiency`
    and `Necessity` craft judgments still require principal escalation when
    contested.

## Pros and cons of the options

### Mechanical checks and author self-check alone

*   Good, because zero extra review pass or context setup is required.
*   Bad, because shared authoring context masks unstated assumptions, silent
    boundary crossings, and untested specification contradictions.

### Ad-hoc peer review without a fixed rubric

*   Good, because a fresh reader avoids the author's session bias.
*   Bad, because unfocused review gravitates toward surface prose nits while
    missing modality misclassifications, cross-file contradictions, and missing
    boundary escalations.

### Per-directory checklists or whole-repository sweeps per commit

*   Good, because concrete folder checklists name common errors and full sweeps
    compare every file pair directly.
*   Bad, because directory-specific lists grow reactively after past mistakes,
    and whole-repository sweeps scale with total repository size rather than
    transition blast radius.

### Cold-start blast-radius four-test review iterated to convergence

*   Good, because context isolation, reviewer-routed blast-radius scoping,
    closed terminating dispositions, and four dual logical tests (`Conformance`,
    `Consistency`, `Sufficiency`, `Necessity`) cover every repository role at
    bounded per-commit cost.
*   Bad, because iterative convergence across non-trivial transitions requires
    disciplined multi-pass execution.
