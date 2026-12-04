# Enforce continuous governance through cold-start four-test review

*   Status: accepted
*   Date: 2026-12-03
*   Intents: [governance](/docs/00-intent/governance.md),
    [engineering](/docs/00-intent/engineering.md)
*   Specs: [governance](/docs/02-specs/governance.md)
*   Supersedes: [ADR-0061](/docs/01-adrs/0061-enforce-continuous-governance-through-cold-start-review.md)

[TOC]

## Context and problem statement

Under the [governance intent](/docs/00-intent/governance.md), repository
commitments span qualitative value priorities, deterministic boundary
predicates, and empirical mechanisms, maintained by principals, discretionary
agents under bounded context, and mechanical executors. Under the
[engineering intent](/docs/00-intent/engineering.md), which this decision
extends, checking those commitments draws on limited effort, and a claim about
how a rule behaves that reasoning cannot settle is settled by observing it
exercised.

[ADR-0066](/docs/01-adrs/0066-separate-intention-declaration-and-imperative.md)
establishes the three-layer, two-bridge artifact partition, and compliance
checks verify what is mechanically decidable. However, mechanical executors can
evaluate only closed syntactic and already-coded runtime predicates. Left to
automated checks and informal author self-review alone, the governance framework
decays across four predictable failure modes:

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
*   **Unexamined rationale:** A decision record can pass every check on what it
    commits to while its stated reasons fail to carry the decision — a driver
    restates the outcome under an axiom's name, an option is rejected for a
    reason that reaches only part of it, or a claimed consequence does not
    follow. Required sections show that reasoning was written down, not that it
    holds.

What discretionary review process and evaluation rubric enforce semantic
governance continuously across transitions at a per-pass cost that follows the
transition's blast radius without relying on subjective "review harder"
exhortations?

## Decision drivers

*   **Self-contained present state and preserved history (`governance`):** Keep
    what stands on disk locally readable and internally consistent for a reader
    who holds no authoring history, at every mainline transition.
*   **Stratified commitment (`governance`):** Delegate closed syntactic and
    runtime checks to deterministic executors, focus discretionary review on
    semantic layer boundaries and modality rules, and state the review gates
    themselves as objective predicates.
*   **Canonical authority (`governance`):** Eliminate duplicated commitments,
    schema transcriptions, derivable clauses, and historical scar prose across
    layers and derived entrypoints.
*   **Boundary-aligned autonomy (`governance`):** Catch silent value bindings,
    boundary shifts, and modality trade-offs so they escalate to the principal,
    while letting fixes within settled boundaries proceed autonomously.
*   **Self-hosted governance (`governance`):** Express the review protocol
    within the governance specification and hold governance changes to it like
    any other change.
*   **Proportionate assurance (`engineering`):** Keep the effort of each review
    pass proportional to the transition's blast radius rather than to repository
    size, and state what review leaves unchecked.
*   **Evidence matched to the claim (`engineering`):** Judge a rule by what
    independent reviewers catch under it: a rule changed after a defect slipped
    through can read well, pass review, and still miss that defect.

## Considered options

*   **Mechanical compliance checks and author self-check alone:** Rely on CI
    test suites, linters, and the authoring contributor or agent reviewing its
    own diff in-session.
*   **Ad-hoc peer review without a fixed falsification rubric:** Require a
    second reviewer or subagent to inspect diffs using open-ended judgment.
*   **Per-directory procedural checklists or whole-repository sweeps per
    commit:** Enumerate separate multi-point checklists per directory role or
    re-audit the entire repository corpus on every transition.
*   **Context-isolated ("cold-start") blast-radius review across four
    falsification tests (`Conformance`, `Consistency`, `Sufficiency`,
    `Necessity`) iterated to closed finding disposition.**

## Decision outcome

Chosen option: **Context-isolated cold-start blast-radius review across four
falsification tests iterated to closed finding disposition**, realized as
follows:

1.  **Cold-start isolation and blast-radius scope:** Every commit proposed for
    mainline is reviewed before landing by a reviewer that holds only what is on
    disk, takes its scope from the diff and the routing entrypoint rather than
    from the author, and states what it left unchecked; the entrypoint routes to
    every `Intention` and `Declaration` document.
2.  **Four falsification tests:** Every repository role is held to the same four
    tests: `Conformance` to `Declaration` and `Intention`, `Consistency` of what
    stands on disk, `Sufficiency` of cases, grounds, and tests, and `Necessity`
    of everything present.
3.  **Closed finding disposition and convergence:** Every finding closes under
    one of a closed set of dispositions: the author settles what lies within
    settled boundaries and reports each closure made without an edit, and value
    bindings and boundary or modality trade-offs go to the principal. Review
    repeats after every edit, over what the edit touches, until a pass needs
    none.
4.  **Replay of escaped defects:** A rule changed because a defect escaped
    review is tested against that defect, by a reviewer not told of it, before
    it lands.

### Positive consequences

*   Cold-start isolation operationalizes bounded-context readability: a reviewer
    holding only what is on disk cannot supply an assumption that lives only in
    the author's head, so the gap it leaves is open to a conformance,
    consistency, or sufficiency finding rather than being filled in silently.
*   Deriving scope from the diff, with the routing entrypoint reaching every
    `Intention` and `Declaration` document, keeps each pass proportional to the
    transition's blast radius without an author-selected file list.
*   Four tests shared by every repository role replace per-directory checklists,
    with a named test for over-specification (`Necessity`) and for silent
    boundary, ground, or test omissions (`Sufficiency`), and re-reviewing after
    every edit until a pass is followed by none means no fix lands unreviewed.
*   Reporting closures made without an edit puts a second reader on the author's
    refutations, and replaying an escaped defect tests a changed rule against
    the case that prompted it.
*   Because every commit is reviewed, a reviewer checks any claim that an edit
    is mechanical, whether that a specification edit needs no ADR or that a
    Layer 3 commit needs no Change record.

### Negative consequences

*   Running independent cold-start review passes across multi-round fixes still
    adds review latency and compute/human cost compared to single-pass author
    checks, and nothing bounds the number of passes, so a review can need the
    principal's ruling to end.
*   Inductive per-commit scoping does not surface latent drift outside the
    transition's blast radius, and what the author closes without an edit
    reaches the principal only in the closure report.
*   Testing a record's grounds is weighed judgment: it exposes some conclusions
    that lack stated support, different reviewers expose different ones, and it
    cannot establish that the stated grounds are true or that the options were
    genuinely weighed.
*   What the author reports to the principal, what the principal rules without
    an edit, and whether a replay ran leave no trace in the repository beyond
    what an ADR states, so they rest on the author and the principal, and a
    later review can raise the same finding again; that is the accepted price of
    keeping review bookkeeping out of the preserved record.
*   A review judges what it can see when it runs: a transition rebased without
    conflict onto a mainline that has moved lands on a base it was not reviewed
    against, and two transitions that each passed can disagree once both have
    landed.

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
*   Bad, because directory-specific lists restate shared commitments once per
    directory and drift apart, and whole-repository sweeps scale with total
    repository size rather than transition blast radius.

### Cold-start blast-radius four-test review iterated to convergence

*   Good, because context isolation, reviewer-routed blast-radius scoping,
    closed dispositions, and four tests (`Conformance`, `Consistency`,
    `Sufficiency`, `Necessity`) cover every repository role with each pass
    proportional to the transition's blast radius.
*   Bad, because convergence across non-trivial transitions takes several passes
    and can need the principal to end it.
