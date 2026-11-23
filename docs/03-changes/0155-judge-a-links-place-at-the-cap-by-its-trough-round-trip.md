# Judge a link's place at the cap by its trough round trip

*   Status: implemented
*   Date: 2026-11-22
*   ADRs: [ADR-0049](/docs/01-adrs/0049-judge-a-links-place-at-the-cap-by-its-trough-round-trip.md)

[TOC]

## Summary

This proposal implements
[ADR-0049](/docs/01-adrs/0049-judge-a-links-place-at-the-cap-by-its-trough-round-trip.md):
the cap's eviction weighs an up link at its trough round trip, as the
useless test does since
[proposal 0153](/docs/03-changes/0153-judge-a-link-useless-by-its-trough-round-trip.md),
rather than at its bounds. No wire message, stored field, or run argument
changes.

Today ([selection.go](/pkg/modules/topology/impl/measured/selection.go);
[tiers.go](/pkg/modules/topology/impl/measured/tiers.go)):

*   **`evict` hands each up link's bounds to `yields`.** For a link the
    clustering allows, that asks whether it would not earn its place today,
    `byBand(direct, survivors)` not better, or whether the candidate's gain
    outgains what it saves, `survivors.Sub(direct)` beaten by the band.
*   **The useless test takes the trough** through `beatsTrough`, which
    weighs it as an estimate of the survivors' kind.

This proposal changes:

*   **`evict` hands each up link's trough to `yields`.**
*   **`yields` and `outgained` take the trough,** in the survivors' kind
    through `troughAs`, which `beatsTrough` shares.

## Motivation

### Goals

*   **A link a queue lifts keeps its slot:** at the cap, a link lifted past
    its route on all but two of every ten probes does not yield to a
    candidate that outgains no other link.
*   **A link short of its place at its trough still yields,** to a candidate
    that outgains nothing.
*   **Nothing else changes:** the harm, the ties, the floor, a loaded link's
    skip, and the clustering's test stand.

### Non-goals

*   **The candidate's gain,** which reads the candidate's own bounds: the
    candidate carries none of the node's traffic yet.
*   **A lab of an eviction.** No lab sets a cap of its own or checks an
    eviction.

## Design

### The trough's kind

`troughAs(trough, e)` returns the trough with `e`'s kind, its bounds at its
value as `TroughEstimate` sets them. `beatsTrough` weighs the survivors
against `troughAs(trough, survivors)`, as before.

### The eviction

*   **`evict`** passes `samples[ia].trough` to `selection.yields`.
*   **`yields`** weighs `troughAs(trough, survivorsOf[ia])` against the
    survivors to the link's own neighbor by the band.
*   **`outgained`** takes the neighbor's saving as the survivors' price less
    `troughAs(trough, survivorsOf[ia])`.

### Packages touched

| Package                              | Change                       |
| :----------------------------------- | :--------------------------- |
| `pkg/modules/topology/impl/measured` | The eviction weighs a trough |

## Alternatives

No separate alternatives section was recorded prior to the Change 0163 schema migration.

## Verification

### Test plan

*   **The cap at a link's trough** (`TestSelectionCapWeighsTheTrough`): A,
    B, and C each reach over Peer's link at 22 ms, and A's and C's links read
    15 ms. B's link is lifted to 28 ms on all but every fifth probe, which
    keeps it in their tier and past its route by its bounds.
    *   **At a trough of 15 ms,** a candidate whose 15 ms round trip gains
        7 ms on its 22 ms price finds no victim, and B stays. With the
        bounds, B yields and drains.
    *   **At a trough of 19 ms,** B saves its neighbor less than the band, so
        a candidate gaining 4.5 ms, which outgains no link, still displaces
        it.
*   **The selection fixture** keeps a sample's own estimates where the test
    sets them, so a test can lift one link's bounds and trough alone.
*   **The cap tests** pass as before: on steady links the trough equals the
    bounds.
*   **Mutations.**
*   **The labs with flows and drains.**
*   **The pipeline.**

### Implementation history

*   **The code:** `evict` and `selection.yields` in
    [selection.go](/pkg/modules/topology/impl/measured/selection.go);
    `yields`, `outgained`, and `troughAs` in
    [tiers.go](/pkg/modules/topology/impl/measured/tiers.go). The test and the
    fixture's kept estimates are in
    [selection_test.go](/pkg/modules/topology/impl/measured/selection_test.go).
    The architecture overview's load section follows.
*   **Mutations:** 5 of 5 killed: the eviction weighing the bounds; `yields`
    and `outgained` each left without the trough; and each taking the trough
    in its own kind, which the comparison rejects as a mismatch of kinds.
*   **The labs with flows and drains** passed twice, and the behavior labs
    once.
*   **The pipeline passed.**
