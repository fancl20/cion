# Repository governance specification

This document is the normative **Declaration** of the repository's documentation
and transition governance, grounded in the
[governance intent](/docs/00-intent/governance.md).

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD",
"SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be
interpreted as described in [RFC 2119](https://www.ietf.org/rfc/rfc2119.txt)
and [RFC 8174](https://www.ietf.org/rfc/rfc8174.txt).

[TOC]

## Repository partition and roles

Every path in the repository belongs to exactly one role:

*   `/docs/00-intent/` — **Layer 1 (`Intention`)**: strictly upstream,
    non-normative documents defining domain models and reasoning axioms (in the
    [governance intent](/docs/00-intent/governance.md),
    [product intent](/docs/00-intent/product.md), and
    [engineering intent](/docs/00-intent/engineering.md)).
*   `/docs/01-adrs/` — **Bridge `1->2` (`ADR`)**: immutable architectural
    decision records (precedents) binding open `Intention` and practical context
    into closed `Declaration` boundaries across design discretion.
*   `/docs/02-specs/` and non-vendored `/proto/**/*.proto` (excluding
    `/proto/crypto/`) — **Layer 2 (`Declaration`)**: rule-deterministic RFC 2119
    specifications (this document, the
    [engineering specification](/docs/02-specs/engineering.md), the
    [system architecture specification](/docs/02-specs/architecture.md), and
    the [security specification](/docs/02-specs/security.md)) together with
    CION's Protocol Buffer wire and RPC schemas.
*   `/docs/03-changes/` — **Bridge `2->3` (`Change`)**: immutable,
    non-precedential realization records capturing empirical Layer 3
    (`Imperative`) design, candidate mechanisms, falsified experiments, and
    verification evidence within settled Layer 2 (`Declaration`) contracts.
*   **Outside governed state:** `/docs/99-external/` (read-only imported
    third-party specifications, IETF SCION drafts, and style guides),
    `/proto/crypto/` (read-only imported SCION cryptographic `.proto` schemas),
    `/LICENSE` (imported license text), [root `README.md`](/README.md) (derived
    human orientation), [root `AGENTS.md`](/AGENTS.md) (derived agent routing
    entrypoint), and version-control metadata (`.gitignore`, `.gitmodules`, and
    `.gitkeep` in empty scaffold directories). Derived entrypoints MUST start
    with an H1 (`# `) title, MUST NOT contain uppercase RFC 2119 keywords, MUST
    NOT cite specific ADR or Change records, and MUST NOT reference or link to
    `/docs/01-adrs/` or `/docs/03-changes/`.
*   **Layer 3 (`Imperative`)**: all remaining repository source, generated
    code, build, container, continuous-integration, and test paths (`/cmd/`,
    `/internal/`, `/pkg/`, `/proto/**/*.pb.go`, `/proto/**/*.connect.go`,
    `/docs/walk_test.go`, `go.mod`, `go.sum`, `buf.gen.yaml`, `.devcontainer/`,
    and `.github/`). Layer 3 is the sole canonical representation for concrete
    policies, algorithms, heuristics, and tunable parameters; automated
    compliance tests in Layer 3 verify Layer 2 invariants while deferring to
    Layer 2 as canonical authority.

In the rules below, **governed living state** refers collectively to Layer 1,
Layer 2, and Layer 3.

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
semantic framing defaults (any non-typo modification to `/docs/00-intent/`
requires prior principal alignment):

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
    title, MUST link before `[TOC]` to at least one governing `/docs/00-intent/`
    document (`governance.md` MUST link `/docs/00-intent/governance.md`), and
    MUST carry the RFC 2119 / RFC 8174 boilerplate before `[TOC]`, using
    normative modality to separate invariants from implementation freedom:
    *   `MUST` / `MUST NOT` state closed, deterministically decidable predicates
        at a component, schema/wire, or system boundary that hold
        unconditionally across all conforming states and executions.
    *   `SHOULD` / `SHOULD NOT` state default obligations whose exceptions
        require weighed judgment: repository-wide or cross-component defaults
        MUST pair with an objective structural trigger requiring an `accepted`
        ADR to cross (calibrated against `accepted` and `rejected` ADRs,
        promoting settled sub-cases to `MUST` / `MUST NOT`), whereas local
        single-component defaults are evaluated in code review.
    *   `MAY` (or explicit delegation) hands implementation freedom — internal
        algorithms, heuristics, tunable parameters, and continuous quality or
        performance trade-offs — to Layer 3 (`Imperative`), while qualitative
        design goals are recorded in `/docs/01-adrs/`.
*   Specifications under `/docs/02-specs/` MUST NOT link to `/docs/01-adrs/` or
    `/docs/03-changes/` or cite specific ADR or Change records (and domain
    specifications outside `governance.md` MUST NOT reference `/docs/01-adrs/`
    or `/docs/03-changes/` paths); specifications SHOULD define entities and
    component boundaries as black boxes without restating `/docs/00-intent/`
    value framing or transcribing fields and method signatures already defined
    in `/proto/` or Go interfaces.

### Living-state editing invariants

*   Governed living-state Markdown files, non-vendored `/proto/` comments,
    Layer 3 Go comments, and non-Go Layer 3 files MUST NOT cite specific ADR or
    Change records; non-vendored `/proto/` comments, Layer 3 Go comments, and
    non-Go Layer 3 files MUST NOT reference `/docs/01-adrs/` or
    `/docs/03-changes/` paths (`docs/walk_test.go` MAY reference them in
    compliance test logic and fixtures).
*   Governed living-state prose and comments SHOULD be edited in place to
    describe current design without historical narration, and `/docs/00-intent/`
    and `/docs/02-specs/` SHOULD NOT duplicate concrete Layer 3 heuristics or
    tunable parameters.
*   Markdown documents in governed living state and derived root entrypoints
    ([root `README.md`](/README.md) and [root `AGENTS.md`](/AGENTS.md)) MUST NOT
    describe unimplemented commands, interfaces, schemas, or behavior as current
    reality.

## Bridge triggers and lifecycle

### ADR requirements

Whenever a change modifies `/docs/02-specs/` or non-vendored `/proto/` schemas
outside mechanical typo or broken-link fixes, or crosses an ADR escalation
trigger declared in `/docs/02-specs/`, an ADR MUST be proposed to establish
(`Status: accepted`) or decline (`Status: rejected`) a precedent with principal
alignment (including when an update to `/docs/00-intent/` alters boundaries in
Layer 2). Typical triggers include:

*   introducing, redrawing, or retiring subsystem or component-roof boundaries,
*   changing trust gates, authority boundaries, or security models,
*   adopting, replacing, or retiring direct external dependencies, languages, or
    wire/storage architectural models,
*   changing cross-cutting system, engineering, or governance invariants.

An ADR MUST NOT be created for Layer 3 policy tuning, heuristic adjustments,
timer/threshold changes, or internal code reorganization that leaves Layer 2
specifications and `/proto/` schemas unchanged.

Every active (`proposed` or `accepted`) ADR obeys two grounding rules:

*   **Intent grounding and bottom-up signal:** Whenever an active ADR cites one
    or more `/docs/00-intent/` documents in `Intents:`, its body (after `[TOC]`)
    MUST link to each declared intent document and SHOULD ground the
    corresponding `Decision drivers` in those axioms. When a decision also or
    solely depends on local practical context or an emerging concern not covered
    by `/docs/00-intent/`, the ADR MAY state explicit unanchored
    `Decision drivers` (omitting `Intents:` when no existing intent applies);
    when two or more active ADRs share the same unanchored driver, an update to
    `/docs/00-intent/` SHOULD be proposed for principal alignment.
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

A standalone Change record with `Status: rejected` MAY be committed without
modifying governed living state whenever preserving a falsified Layer 3
experiment benefits future work.

Mainline commits that do not modify Layer 3 paths MUST NOT create or transition
a Change record to `Status: implemented`.

### Mainline sequencing and authority gates

All lifecycle and commit invariants apply to commits on the repository's
accepted mainline branch:

1.  **Principal-alignment and commit-review gates:** Contributors and agents
    MUST NOT modify `/docs/00-intent/`, `/docs/02-specs/`, or non-vendored
    `/proto/` schemas (outside mechanical typo or broken-link fixes) or create,
    supersede, or retire an ADR without prior principal alignment (using
    `Status: proposed` when committing draft ADRs or Changes for review, after
    checking existing `accepted` and `rejected` ADRs matching `Specs:`). When a
    task conflicts with current Layer 2 contracts, work MUST pause to surface
    the conflict rather than violating the contract. Agents MUST pause and wait
    for principal review before committing changes to the codebase (working
    branches or staging areas MAY hold review-ready changes prior to mainline
    commit; amending a local unpushed commit is permitted when refining an
    earlier local commit).
2.  **Supersession, incremental precedents, compaction, and retirement:**
    *   Overturning or altering what an earlier `accepted` ADR decided MUST
        supersede that ADR in full (`Supersedes:` / `Status: superseded by ...`)
        rather than leaving overridden clauses in an `accepted` ADR.
    *   A focused, orthogonal precedent on an existing specification (such as
        accepting or rejecting a candidate direct external dependency, or
        binding an open seam) MAY land first as its own small self-contained ADR
        naming the affected specification in `Specs:`; multiple related
        `accepted` ADRs on a specification MAY later be compacted with principal
        alignment into a consolidated `accepted` ADR that `Supersedes:` the
        constituent ADRs, while `rejected` ADRs remain as negative precedents.
    *   Removing an accepted boundary without replacement (or retiring an
        obsolete ADR) MUST mark the ADR `Status: retired`.
3.  **Co-evolved Change realization:** A Change record MAY be drafted with
    `Status: proposed` or co-developed alongside Layer 3 implementation on a
    working branch as empirical results emerge. Before committing its resolution
    on mainline, the Change record MUST be edited in place to reflect the landed
    design, falsified candidates, and verification (`Status: implemented`), or
    the falsifying evidence for an unmerged experiment (`Status: rejected`).
4.  **Atomic landing and draft/rejection isolation:**
    *   Enacted ADR creations or status transitions (`accepted`,
        `superseded by ...`, or `retired`) MUST land atomically in the same
        mainline commit as their corresponding Layer 2 updates (and any
        accompanying Layer 1 updates).
    *   A mainline commit that modifies Layer 3 outside the Change-omission
        exemptions MUST atomically create or transition exactly one Change
        record to `Status: implemented` alongside the Layer 3 changes (and any
        accompanying Layer 1, Layer 2, or ADR updates); mainline commits that do
        not modify Layer 3 paths MUST NOT create or transition a Change record
        to `Status: implemented`.
    *   A mainline commit that creates a `Status: proposed` record, edits a
        `proposed` record, or transitions a record to `Status: rejected` MUST
        NOT modify governed living state and MUST NOT mutate any `accepted` ADR
        (mechanical broken-link updates or governance-schema migrations on
        existing `proposed`, `rejected`, or terminal records during a
        maintenance or governance-schema commit are permitted).
    *   Committed ADRs and Changes MUST NOT be deleted; an abandoned `proposed`
        record MUST transition to `Status: rejected`.

## Record formats and schemas

Record filenames MUST match `NNNN-kebab-case-title.md` with contiguous
four-digit numbers starting at `0000` (`0000, 0001, ..., NNNN`) in separate
namespaces for `/docs/01-adrs/` and `/docs/03-changes/`. `0000` in
`/docs/01-adrs/` MUST hold the repository's initial governance bootstrap ADR;
`/docs/03-changes/` MUST contain either an empty `.gitkeep` file (before any
Change record exists) or contiguous Change records starting at `0000` with
`.gitkeep` removed. Each record's `Status:` metadata bullet MUST serve as the
sole representation of status; `/docs/01-adrs/` and `/docs/03-changes/` MUST NOT
contain `README.md` index files.

### ADR schema

Every ADR under `/docs/01-adrs/` MUST start with an H1 (`# `) title followed
immediately by metadata bullets in exact order, `[TOC]` prior to the first H2,
and five non-empty MADR H2 sections in order:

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
    `retired`, target `ADR-MMMM` appears in its `Supersedes:` list if and only
    if this ADR appears in `ADR-MMMM`'s `Status: superseded by ...` list; when
    an ADR has `Status: proposed` or `rejected`, it MUST NOT appear in any
    ADR's `Status: superseded by ...` list)*
*   Sections in order: `## Context and problem statement`,
    `## Decision drivers`, `## Considered options`, `## Decision outcome`
    (containing non-empty `### Positive consequences` and
    `### Negative consequences`), and `## Pros and cons of the options`.

Active (`proposed` or `accepted`) ADRs MUST NOT reference Layer 3 source or test
paths, `/proto/` paths, filenames, test identifiers, or CLI flags, MUST NOT
reference or link to `/docs/03-changes/`, and SHOULD NOT duplicate concrete
tunable parameters or internal heuristics. Once `accepted`, an ADR's `Status:`
MAY transition only to `superseded by ...` or `retired`; once `rejected`,
`superseded by ...`, or `retired`, an ADR's `Status:` MUST NOT change. Aside
from those permitted `Status:` transitions on `accepted` ADRs,
factual/broken-link corrections, or mechanical structural migrations when a
governance update changes this schema, terminal (`accepted`, `rejected`,
`superseded`, or `retired`) ADRs MUST NOT be modified.

### Change schema

Every Change under `/docs/03-changes/` MUST start with an H1 (`# `) title
followed immediately by metadata bullets in exact order, `[TOC]` prior to the
first H2, and five non-empty H2 sections in order:

*   `Status:` `proposed` | `implemented` | `rejected` (`rejected` preserves
    falsified Layer 3 experiments whose living-state changes were deliberately
    not landed)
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
        level (`SHOULD NOT` transcribe private code line-by-line).
    4.  `## Alternatives` — other candidate realizations evaluated and rejected
        or falsified (or `"None"` when a standalone `rejected` Change evaluates
        a single falsified candidate).
    5.  `## Verification` — deterministic compliance checks, test results, or
        empirical evidence supporting an `implemented` Change, falsifying
        evidence for a `rejected` Change, or planned checks for a `proposed`
        Change.

Once `implemented` or `rejected`, a Change record MUST NOT be modified except
for factual/broken-link corrections or mechanical structural migration when a
governance update changes this schema.

## Documentation and commit contracts

*   Markdown documents outside `/docs/99-external/` SHOULD follow the formatting
    conventions in
    [Google's Markdown style guide](/docs/99-external/styleguide/docguide/style.md)
    unless this specification defines an explicit structural rule (metadata
    before `[TOC]` in ADRs and Changes, mandatory `[TOC]` in `/docs/00-intent/`,
    and root-relative linking), in which case this specification takes
    precedence.
*   In Markdown documents outside `/docs/99-external/`, cross-file internal
    links MUST use explicit normalized paths from the repository root
    (same-document `#fragment` anchor links MAY be relative). Every internal
    link in governed living-state Markdown files,
    [root `README.md`](/README.md), [root `AGENTS.md`](/AGENTS.md), and
    `proposed` or `accepted` ADRs, as well as every link targeting
    `/docs/01-adrs/` or `/docs/03-changes/` in any non-external file (and
    `Intents:` or `Specs:` metadata links where required by the ADR and Change
    schemas above), MUST resolve to an existing target at `HEAD`.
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
    every repository commit — except commits confined to purely mechanical
    maintenance (formatting, symbol/file renames without behavioral changes,
    dependency patch or minor updates to already-accepted dependencies, or
    mechanical typo/broken-link fixes) — MUST undergo review in an independent
    context supplied solely with the repository working tree and version-control
    diff/history on disk, without any authoring-session context, summaries, or
    reasoning transcripts. Per-commit review MUST derive its read set from the
    repository diff and [root `AGENTS.md`](/AGENTS.md) rather than an
    author-curated file list, inspecting the modified artifacts — together with
    direct callers, dependents, or paired specifications when a seam changes,
    and existing `accepted` or `rejected` ADRs sharing `Specs:` when
    `/docs/01-adrs/` or Layer 2 changes — against the routed `/docs/00-intent/`
    and Layer 2 targets; once applicable automated checks pass, per-commit
    review MAY omit untouched subsystems, unrelated domain specifications and
    historical records, and compliance-test harnesses unaffected by the
    transition (reserving whole-repository sweeps for periodic audits).
*   **Four falsification tests:** Within the evaluated scope, cold-start review
    MUST evaluate the transition across four criteria:
    1.  **Conformance (vertical fidelity):** The transition as a whole and every
        added or modified artifact MUST satisfy all applicable obligations in
        Layer 2 (`/docs/02-specs/` and non-vendored `/proto/` schemas) and
        upstream commitments in `/docs/00-intent/`.
    2.  **Consistency (horizontal coherence):** Enacted state (governed living
        state, `accepted` ADRs, derived entrypoints, and any `implemented`
        Change record created or transitioned in the commit) MUST hold no
        contradiction across co-existing files or clauses within a file; every
        added or modified `proposed` or `rejected` record MUST remain internally
        coherent, and `proposed` Changes MUST remain consistent with settled
        `/docs/00-intent/`, Layer 2, and `accepted` ADRs.
    3.  **Sufficiency (closure):** Required ADR, Change, and automated
        compliance-test artifacts (per the trigger and auditing sections of this
        specification) MUST accompany their corresponding edits, boundary
        predicates MUST cover their declared state space, and Layer 3 behavioral
        changes SHOULD carry deterministic tests that fail when the claimed
        behavior is mutated.
    4.  **Necessity (ablation):** Clauses, checks, tests, or comments SHOULD be
        omitted whenever removing them weakens no canonical commitment at its
        rightful layer, opens no unvalidated boundary precondition, stops
        catching no distinct failure class, and drops no locally non-derivable
        fact.
*   **Finding disposition and convergence:** Every concrete finding emitted by a
    cold-start pass MUST be resolved prior to landing under one of four closed
    dispositions:
    1.  **Factually refuted:** The finding is contradicted by actual
        working-tree or version-control state on disk (citing the refuting path,
        line range, or repository evidence, with no repository edit).
    2.  **Justified local `SHOULD` / `SHOULD NOT` departure:** A local default
        departure is deliberately retained as-is with weighed justification (no
        repository edit; if explanatory context needs to be recorded on disk,
        apply Disposition 4).
    3.  **Out-of-scope pre-existing defect:** A violation resides solely in
        untouched files outside the transition's scope; valid Layer 2 predicates
        MUST be preserved rather than weakened, and the defect MUST be reported
        or tracked explicitly (no repository edit).
    4.  **In-scope edit:** Any remaining finding MUST halt landing for principal
        alignment when it exposes a boundary or modality trade-off, and all
        in-scope edits (including post-escalation edits) MUST be applied prior
        to landing.
    Whenever repository files are modified under Disposition 4, automated checks
    and cold-start review MUST re-run over the updated transition's blast
    radius; review converges on a pass requiring zero Disposition 4 edits (all
    findings, if any, fall solely under Dispositions 1–3).

## Automated compliance auditing

*   `docs/walk_test.go` MUST enforce all mechanically decidable `HEAD`-tree
    invariants of this specification (excluding `/docs/99-external/` and
    `/proto/crypto/` from content and link checks) — repository partition and
    `/docs/` layout, derived-entrypoint purity, `/docs/00-intent/` section
    order, non-emptiness, uppercase RFC 2119 ban, and link/citation hygiene,
    `/docs/02-specs/` preamble `/docs/00-intent/` links, RFC 2119 boilerplate,
    and bridge-citation/path bans, `/proto/` and Layer 3 bridge-citation/path
    bans, contiguous `0000..N` ADR and Change numbering (or `.gitkeep`-only
    `/docs/03-changes/` prior to `0000`), absence of directory `README.md`
    indexes, ADR (`Intents:` body links and `Specs:` included) and Change
    metadata/section schemas and non-emptiness, active-ADR code/flag/test/change
    bans, bidirectional ADR supersession integrity, and `HEAD` link resolution —
    as part of `go test ./...` in continuous integration.
*   Mainline commit-history invariants (linear history, Conventional Commit
    formatting, `(change NNNN)` suffix correspondence, atomic landing, and
    draft/rejection/immutability isolation) SHOULD be enforced in continuous
    integration unless the CI checkout provides only a shallow working-tree
    snapshot without commit history.
