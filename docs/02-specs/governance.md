# Repository governance specification

This document is the normative **Declaration** of the repository's engineering
and documentation governance, grounded in the
[governance intent](/docs/00-intent/governance.md) and the
[engineering intent](/docs/00-intent/engineering.md).

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD",
"SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this
document are to be interpreted as described in BCP 14
[RFC 2119](https://www.ietf.org/rfc/rfc2119.txt)
[RFC 8174](https://www.ietf.org/rfc/rfc8174.txt) when, and only when, they
appear in all capitals, as shown here.

[TOC]

## Repository partition and roles

Every path in the repository belongs to exactly one role:

*   `/docs/00-intent/` — **Layer 1 (`Intention`)**: strictly upstream,
    non-normative documents defining domain models and reasoning axioms
    (starting with the [governance intent](/docs/00-intent/governance.md), plus
    further intents as added).
*   `/docs/01-adrs/` — **Bridge `1->2` (`ADR`)**: immutable architectural
    decision records (precedents) binding open `Intention` and practical context
    into closed `Declaration` boundaries across design discretion.
*   `/docs/02-specs/` — **Layer 2 (`Declaration`)**: rule-deterministic RFC 2119
    specifications of entity definitions, component boundaries, contracts,
    invariants, and repository governance (starting with this document, plus
    domain specifications as added), together with the **designated
    `Declaration` schemas**: CION's non-vendored Protocol Buffer wire and RPC
    schemas (`/proto/**/*.proto`, excluding `/proto/crypto/`).
*   `/docs/03-changes/` — **Bridge `2->3` (`Change`)**: immutable,
    non-precedential realization records capturing empirical Layer 3
    (`Imperative`) design, candidate mechanisms, falsified experiments, and
    verification evidence within settled Layer 2 (`Declaration`) contracts.
*   **Outside governed state:** `/docs/99-external/` (read-only imported
    third-party specifications, IETF SCION drafts, and style guides),
    `/proto/crypto/` (read-only imported SCION cryptographic `.proto` schemas),
    `/LICENSE` (imported license
    text), [root `README.md`](/README.md) (derived human orientation),
    [root `AGENTS.md`](/AGENTS.md) (derived agent routing entrypoint), and
    version-control metadata (`.gitignore`, `.gitmodules`, and `.gitkeep` in
    empty scaffold directories, including the directories above). Derived
    entrypoints MUST start with an H1 (`# `) title, MUST NOT contain uppercase
    RFC 2119 keywords, MUST NOT cite specific ADR or Change records, and MUST
    NOT reference or link to `/docs/01-adrs/` or `/docs/03-changes/`, and
    [root `AGENTS.md`](/AGENTS.md) MUST route to every document under
    `/docs/00-intent/` and `/docs/02-specs/`, by link or by directory.
*   **Layer 3 (`Imperative`)**: all remaining repository paths (`/cmd/`,
    `/internal/`, `/pkg/`, `/proto/**/*.pb.go`, `/proto/**/*.connect.go`,
    `/docs/walk_test.go`, `go.mod`, `go.sum`, `buf.gen.yaml`, `.devcontainer/`,
    and `.github/`), such as source, generated code, build, container,
    continuous-integration, and test files (including any package-level
    documentation inside source trees). Layer 3 is the sole canonical
    representation for concrete policies, algorithms, heuristics, and tunable
    parameters; any automated compliance tests in Layer 3 defer to
    Layer 2 as canonical authority for the invariants they verify.

In the rules below, **governed living state** refers collectively to Layer 1
(`/docs/00-intent/`), Layer 2 (`/docs/02-specs/` and the designated
`Declaration` schemas), and Layer 3 (`Imperative`).

## Layer purity and modality invariants

### Intention invariants (`/docs/00-intent/`)

Every document under `/docs/00-intent/` MUST start with an H1 (`# `) title, a
non-empty context paragraph, `[TOC]` prior to the first H2, and two non-empty H2
sections in order:

1.  `## Domain model` — defines the irreducible primitives and environmental or
    epistemic conditions recognized by the domain (under closed-world semantics:
    concepts not introduced in the domain model do not exist in scope).
2.  `## Reasoning axioms` — states the mutually independent commitments used to
    derive downstream decisions consistently.

Every document under `/docs/00-intent/` obeys two syntactic invariants and three
semantic framing defaults:

*   **Non-normative grammar:** Files under `/docs/00-intent/` MUST NOT contain
    uppercase RFC 2119 keywords (`MUST`, `REQUIRED`, `SHALL`, `SHOULD`,
    `RECOMMENDED`, `MAY`, `OPTIONAL`).
*   **Upstream-erasure hygiene:** Files under `/docs/00-intent/` MUST NOT link
    to or reference `/docs/01-adrs/`, `/docs/02-specs/`, `/docs/03-changes/`,
    `/docs/99-external/`, `/proto/`, or Layer 3 paths, filenames, test
    identifiers, or CLI flags, and MUST NOT cite specific ADR or Change records.
*   **Closed-world positivity:** Domain primitives and reasoning axioms SHOULD
    be stated positively; negative lists of excluded concepts SHOULD NOT appear
    unless a domain boundary is intrinsically defined by negation.
*   **Mutual independence and coherent-opposite invariance:** Entries SHOULD be
    mutually independent (omitting clauses derivable from remaining entries),
    and each axiom's negation SHOULD represent a coherent alternative design
    rather than defective practice.
*   **Non-tautological generality:** Reasoning axioms SHOULD state general value
    priorities that admit multiple distinct downstream boundary designs, leaving
    concrete boundary trade-offs to `/docs/01-adrs/`.

### Declaration invariants (`/docs/02-specs/`)

*   Every Markdown file under `/docs/02-specs/` MUST start with an H1 (`# `)
    title, MUST carry `[TOC]` prior to the first H2, MUST link before `[TOC]` to
    at least one governing `/docs/00-intent/` document (`governance.md` MUST
    link `/docs/00-intent/governance.md`), and MUST carry the RFC 2119 / RFC
    8174 boilerplate before `[TOC]`, using normative modality to separate
    invariants from implementation freedom:
    *   `MUST` / `MUST NOT` state absolute requirements: predicates at a
        component, schema/wire, or system boundary that hold unconditionally
        across all conforming states and executions, whether or not a mechanical
        check can decide them.
    *   `SHOULD` / `SHOULD NOT` state defaults that hold unless a weighed
        justification supports a departure; a repository-wide or cross-component
        departure MUST be declared in `/docs/02-specs/` through an `accepted`
        ADR (calibrated against `accepted` and `rejected` ADRs, promoting
        settled sub-cases to `MUST` / `MUST NOT`).
    *   `MAY` (or explicit delegation) grants permissions and hands
        implementation freedom — internal algorithms, heuristics, tunable
        parameters, and continuous quality or performance trade-offs — to Layer
        3 (`Imperative`), while qualitative design goals are recorded in
        `/docs/01-adrs/`.
*   Specifications under `/docs/02-specs/` MUST NOT link to `/docs/01-adrs/` or
    `/docs/03-changes/` or cite specific ADR or Change records (and domain
    specifications outside `governance.md` MUST NOT reference `/docs/01-adrs/`
    or `/docs/03-changes/` paths); specifications SHOULD define entities and
    component boundaries as black boxes, stating only what would need a decision
    to change, without restating `/docs/00-intent/` value framing or copying
    what a schema, an interface, or Layer 3 already defines.

### Living-state editing invariants

*   Designated `Declaration` schema comments, Layer 3 source comments, and
    non-code Layer 3 files MUST NOT cite specific ADR or Change records or
    reference `/docs/01-adrs/` or `/docs/03-changes/` paths (automated
    compliance test code verifying those directories MAY reference them in test
    logic and fixtures).
*   Governed living-state prose and comments SHOULD be edited in place to
    describe current design without historical narration.
*   Markdown documents in governed living state and derived root entrypoints
    ([root `README.md`](/README.md) and [root `AGENTS.md`](/AGENTS.md)) MUST NOT
    describe unimplemented commands, interfaces, schemas, or behavior as current
    reality.

## Bridge triggers and lifecycle

### ADR requirements

Whenever a change modifies `/docs/02-specs/` (or designated `Declaration`
schemas) outside mechanical typo, formatting, or broken-link fixes, or crosses
an ADR escalation trigger declared in `/docs/02-specs/`, an ADR MUST be proposed
to establish (`Status: accepted`) or decline (`Status: rejected`) a precedent
with principal alignment (including when an update to `/docs/00-intent/` alters
boundaries in Layer 2), and the change MUST NOT land on mainline before that ADR
is accepted. This specification declares the following triggers:

*   introducing, redrawing, or retiring subsystem or component-roof boundaries,
*   changing trust gates, authority boundaries, or security models,
*   adopting, replacing, or retiring direct external dependencies, imported
    specifications, languages, or wire/storage architectural models,
*   changing cross-cutting system, engineering, or governance invariants.

An ADR MUST NOT be created for Layer 3 policy tuning, heuristic adjustments,
timer/threshold changes, or internal code reorganization that leaves Layer 2
specifications and schemas unchanged.

Every active (`proposed` or `accepted`) ADR obeys two grounding rules:

*   **Intent grounding and bottom-up signal:** Whenever an active ADR cites one
    or more `/docs/00-intent/` documents in `Intents:`, its body (after `[TOC]`)
    MUST link to each declared intent document and SHOULD ground the
    corresponding `Decision drivers` in those axioms, as the `Sufficiency` test
    of continuous review states. When a decision also or solely depends on local
    practical context or an emerging concern not covered by `/docs/00-intent/`,
    the ADR MAY state explicit unanchored `Decision drivers` (omitting
    `Intents:` when no existing intent applies); when two or more active ADRs
    share the same unanchored driver, an update to `/docs/00-intent/` MAY be
    proposed for principal alignment.
*   **Own discretion over imported specifications:** Once an ADR adopts an
    external specification under `/docs/99-external/`, subsequent ADRs SHOULD
    record only choices that narrow, depart from, or bind open degrees of
    freedom left by that external specification.

### Change requirements

Mainline commits that modify Layer 3 paths MUST create or transition a Change
record to `Status: implemented`, except that Layer 3 commits MAY omit a Change
record when they perform purely mechanical maintenance (formatting, symbol/file
renames without behavioral changes, dependency patch or minor updates to
already-accepted dependencies, or comment/typo fixes) or fix a localized defect
or test so Layer 3 conforms to an already-declared Layer 2 invariant.

Mainline commits that do not modify Layer 3 paths MUST NOT create or transition
a Change record to `Status: implemented`.

### Mainline sequencing and authority gates

All lifecycle and commit invariants apply to commits on the repository's
accepted mainline branch:

1.  **Principal-alignment gates:** Contributors and agents MUST NOT modify
    `/docs/00-intent/`, `/docs/02-specs/`, or designated `Declaration` schemas
    (outside mechanical typo, formatting, or broken-link fixes) or accept,
    reject, supersede, or retire an ADR without prior principal alignment (a
    draft ADR committed to seek it uses `Status: proposed`, after checking
    existing `accepted` and `rejected` ADRs matching `Specs:`). When a task
    conflicts with current Layer 2 contracts, work MUST pause to surface the
    conflict rather than violating the contract.
2.  **Supersession, incremental precedents, compaction, and retirement:**
    *   Replacing or altering what an earlier `accepted` ADR decided MUST
        supersede that ADR in full (`Supersedes:` / `Status: superseded by ...`)
        rather than leaving overridden clauses in an `accepted` ADR.
    *   A focused, orthogonal precedent on an existing specification (such as
        accepting or rejecting a candidate direct external dependency, or
        binding an open seam) MAY land first as its own small self-contained ADR
        naming the affected specification in `Specs:`; multiple related
        `accepted` ADRs on a specification MAY later be compacted with principal
        alignment into a consolidated `accepted` ADR that `Supersedes:` the
        constituent ADRs, while `rejected` ADRs remain as negative precedents.
    *   Removing everything an earlier `accepted` ADR decided, without
        replacement, MUST mark that ADR `Status: retired`; the ADR that records
        the removal does not supersede it.
3.  **Co-evolved Change realization:** A Change record MAY be drafted with
    `Status: proposed` or co-developed alongside Layer 3 implementation on a
    working branch as empirical results emerge. Before landing its resolution on
    mainline, the Change record MUST be edited in place to reflect the landed
    design, falsified candidates, and verification (`Status: implemented`), or
    the falsifying evidence for, or reason for abandoning, an unmerged
    experiment (`Status: rejected`).
4.  **Atomic landing and draft/rejection isolation:**
    *   Enacted ADR creations or status transitions (`accepted`,
        `superseded by ...`, or `retired`) MUST land atomically in the same
        mainline commit as their corresponding Layer 2 updates (and any
        accompanying Layer 1 updates).
    *   A mainline commit that leaves a record it creates or edits at
        `Status: proposed` or `Status: rejected` MUST NOT modify governed living
        state and MUST NOT mutate any `accepted` ADR (mechanical broken-link
        updates or governance-schema migrations on existing records during a
        maintenance or governance-schema commit are permitted).
    *   Committed ADRs and Changes MUST NOT be deleted; an abandoned `proposed`
        record MUST transition to `Status: rejected`.

## Record formats and schemas

Record filenames MUST match `NNNN-kebab-case-slug.md` with contiguous four-digit
numbers starting at `0000` (`0000, 0001, ..., NNNN`) in separate namespaces for
`/docs/01-adrs/` and `/docs/03-changes/`. `/docs/03-changes/` MUST contain
either an empty `.gitkeep` file (before any Change record exists) or contiguous
Change records starting at `0000` with `.gitkeep` removed. Each record's
`Status:` metadata bullet MUST serve as the sole representation of status, and
`/docs/01-adrs/` and `/docs/03-changes/` MUST NOT contain `README.md` index
files.

### ADR schema

Every ADR under `/docs/01-adrs/` MUST start with an H1 (`# `) title followed
immediately by metadata bullets in exact order, `[TOC]` prior to the first H2,
and five non-empty [MADR](https://adr.github.io/madr/) H2 sections in order:

*   `Status:` `proposed` | `accepted` | `rejected` |
    `superseded by [ADR-NNNN](/docs/01-adrs/NNNN-...)` *(comma-separated links
    when superseded by multiple ADRs)* | `retired`
*   `Date: YYYY-MM-DD`
*   `Intents: [domain](/docs/00-intent/domain.md)` *(OPTIONAL when resting
    solely on unanchored local drivers; comma-separated unique links to
    `/docs/00-intent/` documents, which MUST exist at `HEAD` on `proposed` and
    `accepted` ADRs)*
*   `Specs: [domain](/docs/02-specs/domain.md)` *(REQUIRED on every `accepted`
    ADR; SHOULD be included on `proposed` or `rejected` ADRs targeting existing
    `/docs/02-specs/` documents, omitted when proposing a new specification file
    not yet on mainline, and OPTIONAL on `superseded` or `retired` ADRs;
    comma-separated unique links to `/docs/02-specs/` documents, which MUST
    exist at `HEAD` on `proposed`, `accepted`, and `rejected` ADRs)*
*   `Supersedes: [ADR-MMMM](/docs/01-adrs/MMMM-...)` *(REQUIRED when proposing
    or accepting the replacement or compaction of one or more earlier ADRs,
    omitted otherwise; comma-separated unique links; every target MUST satisfy
    `MMMM < NNNN`. When an ADR has `Status: accepted`, `superseded by ...`, or
    `retired`, target `ADR-MMMM` MUST appear in its `Supersedes:` list if and
    only if this ADR appears in `ADR-MMMM`'s `Status: superseded by ...` list;
    when an ADR has `Status: proposed` or `rejected`, it MUST NOT appear in any
    ADR's `Status: superseded by ...` list)*
*   Sections in order: `## Context and problem statement`,
    `## Decision drivers`, `## Considered options`, `## Decision outcome`
    (containing non-empty `### Positive consequences` and
    `### Negative consequences`), and `## Pros and cons of the options`.

Active (`proposed` or `accepted`) ADRs MUST NOT reference Layer 3 source or test
paths, `/proto/` paths, filenames, test identifiers, or CLI flags, MUST NOT
reference or link to `/docs/03-changes/`, and SHOULD record only what their
decisions turn on: a recorded fact that could change without changing an ADR's
reasoning belongs in `/docs/02-specs/` or Layer 3. An ADR's `Status:` MUST NOT
change except from `proposed` to `accepted` or `rejected` and from `accepted` to
`superseded by ...` or `retired`. Aside from those `Status:` transitions,
factual/broken-link corrections, or mechanical structural migrations when a
governance update changes this schema, an ADR that is no longer `proposed` MUST
NOT be modified.

### Change schema

Every Change under `/docs/03-changes/` MUST start with an H1 (`# `) title
followed immediately by metadata bullets in exact order, `[TOC]` prior to the
first H2, and five non-empty H2 sections in order:

*   `Status:` `proposed` | `implemented` | `rejected` (`rejected` preserves
    falsified Layer 3 experiments and abandoned proposals whose living-state
    changes were deliberately not landed)
*   `Date: YYYY-MM-DD`
*   `Specs: [domain](/docs/02-specs/domain.md)` *(OPTIONAL; comma-separated
    unique links to `/docs/02-specs/` documents realized or exercised by this
    Change, which MUST exist at `HEAD` on `proposed` and `implemented` Changes)*
*   `ADRs: [ADR-NNNN](/docs/01-adrs/NNNN-...)` *(OPTIONAL; comma-separated
    unique links to existing ADRs realized by this Change; every ADR cited on an
    `implemented` Change MUST have `Status: accepted`, `superseded by ...`, or
    `retired` at `HEAD`, never `proposed` or `rejected`)*
*   Sections in order:
    1.  `## Summary` — overview of the Layer 3 realization or experiment.
    2.  `## Motivation` — problem context, containing non-empty `### Goals` (and
        OPTIONAL non-empty `### Non-goals`).
    3.  `## Design` — mechanism and policy realization at component/algorithm
        level (SHOULD NOT transcribe private code line-by-line).
    4.  `## Alternatives` — other candidate realizations evaluated and rejected
        or falsified (or `"None"` when the Change evaluated a single candidate).
    5.  `## Verification` — deterministic compliance checks, test results, or
        empirical evidence supporting an `implemented` Change, falsifying
        evidence or the reason for abandonment for a `rejected` Change, or
        planned checks for a `proposed` Change.

Once `implemented` or `rejected`, a Change record MUST NOT be modified except
for factual/broken-link corrections or mechanical structural migration when a
governance update changes this schema.

## Documentation and commit contracts

*   Markdown documents outside `/docs/99-external/` SHOULD follow the formatting
    conventions in
    [Google's Markdown style guide](/docs/99-external/styleguide/docguide/style.md)
    unless this specification defines an explicit structural rule, in which case
    this specification takes precedence.
*   In Markdown documents outside `/docs/99-external/`, cross-file internal
    links MUST use explicit normalized paths from the repository root
    (same-document `#fragment` anchor links MAY be relative). Every internal
    link in governed living-state Markdown files,
    [root `README.md`](/README.md), [root `AGENTS.md`](/AGENTS.md), and
    `proposed` or `accepted` ADRs, as well as every link targeting
    `/docs/01-adrs/` or `/docs/03-changes/` in any non-external file, MUST
    resolve to an existing target at `HEAD`, following submodules to their
    pinned commits.
*   Before committing repository changes, contributors and agents MUST run the
    verification pipeline declared in the
    [engineering specification](/docs/02-specs/engineering.md) and confirm a
    clean result.
*   Mainline history MUST remain linear (no merge commits). Mainline commit
    messages MUST follow the
    [Conventional Commits specification](/docs/99-external/conventionalcommits.md)
    as a single one-line summary; a commit that creates or transitions a Change
    record to `Status: implemented` or `Status: rejected` (at most one such
    Change per commit) MUST end its summary with `(change NNNN)`, and all other
    commits MUST NOT carry a `(change NNNN)` suffix.

## Continuous review and convergence

*   **Cold-start isolation and blast-radius scope:** Before landing on mainline,
    every transition (each commit proposed for mainline) MUST undergo cold-start
    review: code review in an independent context supplied solely with the
    repository working tree and version-control diff/history on disk, without
    any authoring-session context, summaries, or reasoning transcripts.
    Cold-start review MUST derive its read set from the repository diff and
    [root `AGENTS.md`](/AGENTS.md), as routed both before and after the
    transition when the transition modifies it, rather than an author-curated
    file list, and inspect the transition's blast radius — the added, modified,
    or removed artifacts, together with direct callers, dependents, or paired
    specifications when a component boundary or contract changes or a path is
    removed, and existing `accepted` or `rejected` ADRs that cite a changed
    intent or specification in `Intents:` or `Specs:` or share `Specs:` with a
    changed ADR — against the routed `/docs/00-intent/` and `Declaration`
    targets; once any declared automated checks pass, it MAY otherwise omit
    untouched subsystems, unrelated domain specifications and historical
    records, and compliance-test harnesses unaffected by the transition, and
    SHOULD state what it left unchecked.
*   **Four falsification tests:** Within the evaluated scope, cold-start review
    MUST evaluate the transition and the tree it produces, not landed history,
    across four criteria. **Enacted state** is governed living state, `accepted`
    ADRs, derived entrypoints, and any Change record the transition creates as,
    or moves to, `implemented`. When the transition changes Layer 1 or Layer 2,
    the resulting tree is judged under the changed text, and the transition
    itself under the lifecycle, commit, and review rules in force before it.
    1.  **Conformance (vertical fidelity):** The transition as a whole and every
        added or modified artifact MUST satisfy the applicable obligations in
        `/docs/02-specs/` (and designated `Declaration` schemas) at their stated
        modality, and enacted state MUST NOT contradict upstream commitments in
        `/docs/00-intent/`.
    2.  **Consistency (horizontal coherence):** Enacted state MUST hold no
        contradiction across co-existing files or clauses within a file; every
        added or modified `proposed` or `rejected` record MUST remain internally
        coherent, and every added or modified `proposed` Change MUST also remain
        consistent with settled `/docs/00-intent/` and `/docs/02-specs/` (and
        designated `Declaration` schemas).
    3.  **Sufficiency (closure):** A boundary predicate that declares a closed
        set of cases MUST cover every case in it and SHOULD cover further cases
        in proportion to what the transition puts at risk, each ADR the
        transition creates and each ADR with pre-transition `Status: proposed`
        that it modifies SHOULD rest its conclusions on stated grounds (each
        `Decision driver` either is stated as unanchored or, when negated,
        conflicts with an axiom of an intent the ADR declares; negating an
        option's acceptance or rejection or an element of `Decision outcome`
        conflicts with a stated driver; and negating a stated consequence
        conflicts with the outcome), and Layer 3 behavioral changes SHOULD carry
        tests that fail when the claimed behavior is mutated.
    4.  **Necessity (ablation):** Clauses, checks, tests, or comments SHOULD be
        omitted whenever removing them weakens no canonical commitment at its
        rightful layer, opens no unvalidated boundary precondition, stops
        catching no distinct failure class, and drops no locally non-derivable
        fact.
*   **Finding disposition and convergence:** The transition's author MUST
    resolve every finding emitted by a cold-start pass prior to landing under
    one of four closed dispositions:
    1.  **Factually refuted:** The finding is contradicted by actual
        working-tree or version-control state on disk (citing the refuting path,
        line range, or repository evidence, with no repository edit).
    2.  **Justified local `SHOULD` / `SHOULD NOT` departure:** A local default
        departure is deliberately retained as-is with weighed justification (no
        repository edit; if explanatory context needs to be recorded on disk,
        apply Disposition 4).
    3.  **Out-of-scope pre-existing defect:** A violation already present before
        the transition that the transition neither enacts, worsens, nor depends
        on (no repository edit).
    4.  **In-scope resolution:** Any remaining finding MUST halt landing for
        principal alignment when it exposes an open value binding or a boundary
        or modality trade-off; it closes by an in-scope edit applied prior to
        landing or, when the principal rules that no edit is warranted, without
        one.

    The author MUST report every closure under Dispositions 1 to 3 to the
    principal before landing, with its citation or justification and whether an
    earlier pass over the same transition raised the same finding. Whenever the
    transition is edited after a pass, including to resolve a conflict when it
    is rebased, automated checks and cold-start review MUST re-run over the
    blast radius of those edits; review converges on a pass followed by no edit.
*   **Replay of escaped defects:** A transition that changes Layer 2 so that
    cold-start review catches a defect that landed despite it SHOULD land only
    after a cold-start review of the transition that carried the defect —
    replayed on the tree as it stood before that transition with the changed
    Layer 2, and any Layer 1 change it lands with, applied, and given neither
    the candidate ADR nor any description of the defect — reports that defect,
    and its ADR SHOULD name that transition and state what the replay reported.
    Where that transition itself wrote text the candidate changes, the changed
    text is placed beside the tree instead of applied to it, and the replay
    judges the transition and the tree it produces as if the changed text had
    been in force.

## Automated compliance auditing

*   `docs/walk_test.go` MUST enforce all mechanically decidable `HEAD`-tree
    invariants of this specification (excluding `/docs/99-external/` and
    `/proto/crypto/` from content and link checks) as part of `go test ./...` in
    continuous integration alongside product tests.
*   The mechanically decidable mainline commit-history invariants of this
    specification SHOULD be enforced in continuous integration unless the CI
    checkout provides only a shallow working-tree snapshot without commit
    history.
