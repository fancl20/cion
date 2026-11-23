# Adopt stratified governance and specification framework

*   Status: implemented
*   Date: 2026-11-23
*   Specs: [governance](/docs/02-specs/governance.md), [engineering](/docs/02-specs/engineering.md), [architecture](/docs/02-specs/architecture.md), [security](/docs/02-specs/security.md)
*   ADRs: [ADR-0052](/docs/01-adrs/0052-separate-intention-declaration-and-imperative.md), [ADR-0053](/docs/01-adrs/0053-adopt-single-node-per-as-scion-architecture.md), [ADR-0054](/docs/01-adrs/0054-partition-node-into-core-libraries-modules-and-applications.md), [ADR-0055](/docs/01-adrs/0055-anchor-network-trust-in-founder-governed-trc-and-membership-chains.md), [ADR-0056](/docs/01-adrs/0056-form-topology-and-adapt-paths-from-active-measurements-and-replicated-directory.md), [ADR-0057](/docs/01-adrs/0057-serve-hosts-and-operators-through-tailnet-coordination-wireguard-relays-and-passkey-portal.md), [ADR-0058](/docs/01-adrs/0058-verify-network-behavior-in-virtual-time-labs-against-an-external-path-oracle.md), [ADR-0059](/docs/01-adrs/0059-adopt-fail-fast-go-contracts-and-deterministic-verification-toolchain.md), [ADR-0060](/docs/01-adrs/0060-regulate-link-load-and-grow-capacity-via-braking-and-ecn.md)

[TOC]

## Summary

Implement the `docs/walk_test.go` repository compliance verifier and migrate
CION's documentation corpus onto the self-hosted three-layer (`Intention`,
`Declaration`, `Imperative`) and two-bridge (`ADR`, `Change`) architecture
defined by
[ADR-0052](/docs/01-adrs/0052-separate-intention-declaration-and-imperative.md):
establish numbered `/docs/` directories (`00-intent`, `01-adrs`, `02-specs`,
`03-changes`, `99-external`), author upstream governance, product, and
engineering intent documents and grounded RFC 2119 specifications free of
concrete heuristic leakage, consolidate fragmented historical ADRs into nine
intent- and spec-linked ADRs (`0052`–`0060`) while retiring eight
pure-heuristic ADRs and rejecting unimplemented `ADR-0016`, normalize proposals
`0000`–`0162` into `03-changes/`, and convert root `README.md` and `AGENTS.md`
into derived entrypoints.

## Motivation

Over 52 ADRs and 163 proposals, concrete estimator quantiles, timers, and
package details leaked into ADRs and prose design docs, producing dozens of
overlapping partial-narrowing clauses (such as trough-estimator ADRs `0048`,
`0049`, and `0051`), while pre-code proposal rules conflicted with empirical
lab-driven protocol development and governance rules lived outside the spec
system in `AGENTS.md` and `docs/README.md`.

### Goals

*   Separate upstream non-normative framing (`/docs/00-intent/governance.md`,
    `/docs/00-intent/product.md`, and `/docs/00-intent/engineering.md`) from
    normative RFC 2119 specifications (`/docs/02-specs/governance.md`,
    `/docs/02-specs/engineering.md`, `/docs/02-specs/architecture.md`, and
    `/docs/02-specs/security.md`).
*   Consolidate CION's active architectural and engineering precedents into
    nine self-contained, code- and flag-free ADRs (`0052`–`0060`) carrying
    `Intents:` and `Specs:` metadata, mark pure-heuristic ADRs (`0026`, `0036`,
    `0038`, `0045`, `0047`, `0048`, `0049`, `0051`) `Status: retired`, and mark
    unimplemented draft `ADR-0016` `Status: rejected`.
*   Preserve all historical ADRs (`0000`–`0051`) and empirical Change records
    (`0000`–`0162`) under uniform metadata and section schemas while narrowing
    future Change records strictly to non-precedential Layer 3 (`Imperative`)
    realizations, verification harnesses, and experiments.
*   Implement `docs/walk_test.go` in Layer 3 to enforce all mechanically
    decidable `HEAD`-tree documentation, schema, link, and supersession
    invariants alongside `pkg/*/walk_test.go`.

### Non-goals

*   Modifying existing Go or Protocol Buffer files under `/pkg/`, `/internal/`,
    `/cmd/`, or `/proto/` on this branch — package-boundary and comment
    adjustments follow separately once this governance baseline lands.

## Design

*   **Directory reorganization:**
    *   Moved external references (`styleguide` submodule,
        `conventionalcommits.md`, and SCION internet-drafts) under
        `/docs/99-external/` and updated `.gitmodules`.
    *   Moved `/docs/adrs/` to `/docs/01-adrs/` and `/docs/proposals/` to
        `/docs/03-changes/`, removing `/docs/README.md` and `/docs/design/`.
*   **Layer 1 (`Intention`):** Authored
    [governance intent](/docs/00-intent/governance.md),
    [product intent](/docs/00-intent/product.md), and
    [engineering intent](/docs/00-intent/engineering.md) using the closed-world
    `Domain model` and mutually independent, non-tautological `Reasoning axioms`
    schema.
*   **Layer 2 (`Declaration`):** Authored
    [governance specification](/docs/02-specs/governance.md) (defining the
    Common Law ADR precedent and periodic compaction lifecycle, `Intents:` and
    `Specs:` ADR bridge headers, crisp escalation triggers for qualitative
    defaults, non-precedential `2->3` Change scope, non-vendored `/proto/`
    schema classification, standard one-line Conventional Commits, and the
    pre-commit principal review gate),
    [engineering specification](/docs/02-specs/engineering.md) (declaring Go
    coding, ADR-gated direct external dependencies in `go.mod`, boundary-once
    fail-fast validation, timeless comments, and sequential virtual-time
    verification),
    [system architecture specification](/docs/02-specs/architecture.md), and
    [security specification](/docs/02-specs/security.md) in strict RFC 2119
    modality with zero historical bridge citations or concrete magic constants.
*   **ADR consolidation and retirement (`/docs/01-adrs/`):**
    *   Enacted `ADR-0052`..`ADR-0060` (`0052`–`0060` superseding `0000`–`0005`,
        `0009`–`0011`, `0013`–`0015`, `0017`–`0025`, `0027`, `0029`–`0035`,
        `0037`, `0039`–`0044`, `0046`, and `0050`, while grounding CION's Go
        dependency gate, boundary-once fail-fast validation, and virtual-time
        verification contracts); backfilled `Intents:` across `0000`–`0051`
        (`Specs:` included on rejected `0016`) and historical `Supersedes:`
        bullets on `0008`, `0009`, `0017`, `0024`, and `0032`; normalized `0002`
        to MADR sections; marked `0016` `rejected`; and marked `0026`, `0036`,
        `0038`, `0045`, `0047`, `0048`, `0049`, and `0051` `retired`.
*   **Historical Change migration (`/docs/03-changes/0000..0162`):**
    Mechanically migrated all 163 prior proposals to carry `Status:`, `Date:`,
    and optional `ADRs:` metadata and the five-section Change schema (marking
    unlanded proposals `0010`, `0092`, and `0103` `Status: rejected`) while
    preserving all prose and benchmark tables intact.
*   **Layer 3 compliance test (`docs/walk_test.go`):** Added automated checks
    for `/docs/` layout, root entrypoint purity, `/docs/00-intent/` and
    `/docs/02-specs/` modality/link invariants, contiguous `0000..N` numbering
    (allowing `.gitkeep`-only `/docs/03-changes/` prior to `0000`), ADR
    (`Intents:` and `Specs:` included) and Change schemas, active-ADR hygiene,
    bidirectional supersession integrity, and `HEAD` link resolution, backed by
    negative fixture tests.

## Alternatives

*   **Clean-slate epoch resetting `01-adrs/` and `03-changes/` to `0000`:**
    Rejected because deleting `0000`–`0162` from `HEAD` removes empirical
    benchmark tables and falsified design context from `/docs/03-changes/`.
*   **Leaving `0000`–`0162` in legacy proposal format via range grandfathering
    in `02-specs/governance.md`:** Rejected because chronological schema
    exceptions violate self-contained present state and complicate mechanical
    auditing in `docs/walk_test.go`.
*   **Using `/docs/03-changes/` to wrap pure `Intention` and `Declaration`
    commits or carry architectural precedent:** Rejected because mixing boundary
    precedent into high-frequency realization logs forces unbounded scanning and
    duplicates ADR rationale.

## Verification

*   Implemented `docs/walk_test.go` (`TestWalk` and `TestWalkFixtures`)
    verifying all mechanically decidable `HEAD`-tree governance invariants
    across all 61 ADRs, 164 Changes, 3 Intent files, 4 Specification files,
    `/proto/` and Go comments, and root entrypoints.
*   Ran iterative cold-start adversarial reviews to fixed-point convergence
    across the Intent, Specification, ADR, and Change corpus, followed by
    `goimports`, `go fmt`, `go fix`, `go vet`, `golangci-lint run ./...`, and
    sequential `go test -race -count=2 -timeout 20m ./...` and
    `go test -count=2 -timeout 20m ./internal/testnetwork/behavior/`.
