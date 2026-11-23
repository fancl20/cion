# Judge a link useless by its trough round trip

*   Status: implemented
*   Date: 2026-11-21
*   ADRs: [ADR-0048](/docs/01-adrs/0048-judge-a-link-useless-by-its-trough-round-trip.md)

[TOC]

## Summary

This proposal implements
[ADR-0048](/docs/01-adrs/0048-judge-a-link-useless-by-its-trough-round-trip.md):
the useless test weighs the survivors to a link's neighbor against the link's
trough round trip, the 20th percentile of its last ten cool samples, rather
than its bounds. The retirement hold waits on the trough, and the record of a
useless retirement weighs it as the link's side. No wire message, stored
field, or run argument changes.

Today ([selection.go](/pkg/modules/topology/impl/measured/selection.go);
[tiers.go](/pkg/modules/topology/impl/measured/tiers.go)):

*   **The useless test weighs the direct side's bounds.** `judge` compares
    the survivors to the neighbor with `scion.BoundsEstimate` of the link's
    cool echoes: the 80th percentile of the last `BoundSamples`, thirty,
    within `BoundSpan`, fifteen minutes, with its bounds at
    `BoundConfidence`. The link is useless once the survivors' upper bound
    lies at or below the direct side's lower bound.
*   **The retirement hold waits on the bounds,** and the record of a useless
    retirement weighs them as `direct`
    ([records.go](/pkg/modules/topology/impl/measured/records.go)).

This proposal changes:

*   **`scion.TroughEstimate` reads the trough:** the 20th percentile by
    nearest rank of the round trips answered among the last `TroughSamples`,
    ten, within `BoundSpan`, divided by their delivery, its bounds at its
    value.
*   **A window's sample keeps the direct side's trough** beside its reading
    and bounds.
*   **`judge` weighs the survivors to the neighbor against the trough.** The
    hold waits on it, and the record weighs it as `direct`.

## Motivation

### Goals

*   **A queue that drains as it fills keeps its link:** a link lifted past
    the route around it on all but two of every ten probes is neither
    announced nor drained.
*   **A lasting rise still retires a link,** announced at its ninth slow
    sample.
*   **Nothing else changes:** the readings, the bounds, the declared delays,
    the directory reports, the tiers, the promotions, the cap's eviction,
    and the comparisons of the routes crossing the link.

### Non-goals

*   **A queue every echo meets for minutes.** It lifts the trough as it
    lifts the bounds; only a load signal tells it from a slower link.
*   **The readings and the declared delays under a queue the marks miss.**
    They still rise.
*   **The cap's eviction,** which weighs a link's bounds, and only while a
    promotion needs the place.
*   **A lab in the tree for a queue on a link's own path.** The fabric's
    lines sit at a host's access, where a queue slows every route to or from
    the host alike, so the useless test cannot flip on it. The test plan's
    run draws a line on one pair's path for itself and keeps neither the line
    nor the lab: a run drains the link now and then, so the lab could assert
    no outcome.

## Design

### The trough

[provider.go](/pkg/libs/scion/provider.go) gains:

*   **`TroughSamples`**, `BoundSamples / 3`: ten.
*   **`TroughEstimate(samples, now)`**, the estimate of the kind
    `{Quantile: 0.2, Confidence: BoundConfidence, Span: BoundSpan, Count:
    TroughSamples}`, with `Lo` and `Hi` at its value once a sample answered.
    By nearest rank, the 20th percentile is the second shortest of six to
    ten answered round trips and the shortest of five or fewer.

### The sample

`sample` gains `trough`. `measure` sets it from the instrument's cool
outcomes, the window's included, on the probe's path and on the tests' seam
alike: `troughOf(hs, now)` reads them as `TroughEstimate` does. A candidate
the window reads from its history keeps none, as the useless test weighs
established links alone. `readingOf` and `troughOf` share `cool`, which turns
the outcomes taken while cool into samples.

### The useless test

*   **`judge`** takes the trough. Its first verdict is
    `beatsTrough(ex.survivorsOf[ia], trough)`: `compare` against the trough
    taken for an estimate of the survivors' kind, whose bounds lie at its
    value. An unanswered trough decides nothing, as `compare` has it.
*   **`count`** passes `samples[ia].trough` to `judge` and to the retirement
    hold's `Stands`.
*   **`uselessWeighed`** weighs the trough as `direct`.

### Packages touched

| Package                              | Change                                        |
| :----------------------------------- | :-------------------------------------------- |
| `pkg/libs/scion`                     | `TroughSamples` and `TroughEstimate`          |
| `pkg/modules/topology/impl/measured` | The sample's trough, read by the useless test |

## Alternatives

No separate alternatives section was recorded prior to the Change 0163 schema migration.

## Verification

### Test plan

*   **The trough** (`TestTroughEstimate`):
    *   none for no sample;
    *   two of ten at 20 ms among 60 ms read 20 ms at both bounds, over ten
        answered;
    *   one of ten at 20 ms reads 60 ms;
    *   two shorter samples before the last ten change nothing;
    *   half the last ten lost doubles it.
*   **A queue that drains as it fills**
    (`TestSelectionKeepsALinkAQueueLifts`): a link read at 10 ms, lifted to
    30 ms on all but every fifth probe, past a route of 14 ms, is neither
    announced nor drained over thirty windows. Weighed by its bounds, it is
    announced at the thirteenth.
*   **A lasting rise** (`TestSelectionRetirementWaitsForTheHistory`): a link
    read fast twenty times, then slower than its route, is announced at its
    ninth slow sample and drains two windows later.
*   **The records** (`TestSelectionRecordsRetirements`): a useless
    retirement weighs the trough as `direct`.
*   **Mutations.**
*   **The cut lab, once,** against today's network: the lab of ADR-0048, its
    line drawn on the path from one node to the other alone. The trough is
    logged beside the minimum and the bounds.
*   **The pipeline.**

### Implementation history

*   **The code:** `TroughSamples` and `TroughEstimate` in
    [provider.go](/pkg/libs/scion/provider.go); the sample's trough and
    `count` in [selection.go](/pkg/modules/topology/impl/measured/selection.go);
    `judge` and `beatsTrough` in
    [tiers.go](/pkg/modules/topology/impl/measured/tiers.go); the record in
    [records.go](/pkg/modules/topology/impl/measured/records.go). The tests
    are in [provider_test.go](/pkg/libs/scion/provider_test.go),
    [selection_test.go](/pkg/modules/topology/impl/measured/selection_test.go),
    and [records_test.go](/pkg/modules/topology/impl/measured/records_test.go).
    The architecture overview's load section follows.
*   **Mutations:** 9 of 9 killed: the useless test weighing the bounds; the
    trough at the minimum, at the median, and over thirty samples; the trough
    keeping its kind's bounds; either path of `measure` leaving the trough
    unset; the record weighing the bounds; and the comparison reversed. The
    probe's path fell to `TestDrainKeepsTheFlow`, which drains a link over
    real echoes.
*   **The cut lab,** on `88369af` and on the change applied to it:

    | Build      | Queue  | Runs | Retirement announced | Drained |
    | :--------- | :----- | :--- | :------------------- | :------ |
    | `88369af`  | 50 ms  | 2    | 2                    | 1       |
    | `88369af`  | 100 ms | 2    | 0                    | 0       |
    | The change | 50 ms  | 8    | 3                    | 1       |
    | The change | 100 ms | 5    | 0                    | 0       |

    *   Over 192 loaded windows of four logged runs at 50 ms, the trough
        stood at or past the 108 ms route in 7, at most 3 in a row. The
        bounds' lower bound stood there in 117, up to 22 in a row, and the
        minimum, logged in three of the runs, in 3 of 138.
    *   Two announcements were withdrawn a window later. The drain followed
        three minutes in which every echo found the queue 27 ms deep or more:
        the trough read 113 to 117 ms for three windows, and the minimum
        108.03 to 108.10 ms.
*   **The labs with flows and drains** passed twice. In
    `TestDrainKeepsTheFlow`, the raised link announced its retirement 2.6 and
    6.9 minutes after its promotion, against 3 to 7 minutes on `88369af`.
*   **The pipeline passed.**
