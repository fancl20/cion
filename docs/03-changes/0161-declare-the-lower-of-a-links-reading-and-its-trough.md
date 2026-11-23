# Declare the lower of a link's reading and its trough

*   Status: implemented
*   Date: 2026-11-22
*   ADRs: [ADR-0051](/docs/01-adrs/0051-declare-the-lower-of-a-links-reading-and-its-trough.md)

[TOC]
## Summary

This proposal implements
[ADR-0051](/docs/01-adrs/0051-declare-the-lower-of-a-links-reading-and-its-trough.md),
which has a link declare half the lower of its reading and its trough round
trip, so that neither a queue its own traffic fills and drains nor echoes
queued between the brake's throttles lift the delay its beacons carry. The
topology selection computes the declaration where it computes it today. No
stored state or run argument changes; the beacons' latency extension carries
the new value.

Today:

*   **Two sites declare a link's delay,** both half the direct side's
    reading: the window's `declare`, for every established link, active or
    passive, and `propose`, for the link it proposes, at once.
*   **The direct side's reading** is the 80th percentile of the link's cool
    echoes over five minutes, kept at its last value while load lies within
    the span; its **trough**, the 20th percentile of its last ten cool
    samples, is read beside it for the useless test and the cap's eviction.
*   **The benchmark of a link its own traffic queues** reports the highest
    delay the joiner declared for its link, read every half minute under
    the load.

This proposal:

*   **Reads the declaration in one place,** `sample.declared`: half the
    lower of the reading and the trough, nothing when the window read no
    direct side. Both sites take it.
*   **Has the benchmark report the mean declaration** beside the highest.

## Motivation

### Goals

*   **A queue that drains as it fills declares less:** the benchmark's 50 ms
    queue, under which the joiner declared 60 to 63 ms for its 40 ms link.
*   **The brake's line still declares nothing:** the thin uplink's
    loaded-link lab passes as today.
*   **A steady link declares its trough,** about its reading on the labs'
    steady links.

### Non-goals

*   **The readings the link policy weighs.** The tiers, the promotions, and
    the directory reports read the reading and its bounds as today.
*   **A queue every echo meets,** which lifts the reading and the trough
    alike.
*   **The far end.** The peer declares its own side of the link from its own
    echoes.

## Design

[selection.go](/pkg/modules/topology/impl/measured/selection.go) adds
`sample.declared`: half the reading, or half the trough when the trough
answered and lies below it; zero when the window read no direct side.
`declare` publishes it for each established link, and `propose`, in
[modes.go](/pkg/modules/topology/impl/measured/modes.go), for the link it
proposes, from the candidate's direct side: the binding requests' trough
where the window probed the candidate, the reading alone where the window
read it from its history, which keeps no trough.

`TestBenchRenoQueuesItsLink`, in
[queuedlink_test.go](/internal/testnetwork/queuedlink_test.go), reports the
mean of the half-minute declarations, the empty ones left out, beside their
highest.

### Packages touched

| Package                              | Change                        |
| :----------------------------------- | :---------------------------- |
| `pkg/modules/topology/impl/measured` | The declaration               |
| `internal/testnetwork`               | The benchmark's mean declared |

## Alternatives

No separate alternatives section was recorded prior to the Change 0163 schema migration.

## Verification

### Test plan

*   **The declarations:** `TestSampleDeclared` reads a sample's: the
    trough halved below a lifted reading, the reading halved below a lifted
    trough or with no trough, and nothing with no direct side.
    `TestSelectionDeclaresLatency` adds the first two as windows, and its
    other cases stand: a steady link declares its round trip halved, a window
    that reads nothing declares nothing, and a proposal declares at once.
*   **The brake's line:** `TestLoadedLinkDeclaresItsUnloadedDelay`, repeated.
*   **The benchmark:** `TestBenchRenoQueuesItsLink`, four runs per queue with
    today's declaration and with the change, alternated: the 50 ms queue's
    declarations fall toward 40 ms, and the 100 ms queue's hold there.
*   **The labs:** the race suite and the behavior labs pass.
*   **Mutations:** the reading alone; the trough alone; the higher of the
    two; a trough with no answers taken.
*   **The pipeline.**

### Implementation history

*   **The code:** `sample.declared` in
    [selection.go](/pkg/modules/topology/impl/measured/selection.go), taken
    by `declare` there and by `propose` in
    [modes.go](/pkg/modules/topology/impl/measured/modes.go);
    `TestSampleDeclared` and the new windows of
    `TestSelectionDeclaresLatency` in
    [selection_test.go](/pkg/modules/topology/impl/measured/selection_test.go);
    the benchmark's mean in
    [queuedlink_test.go](/internal/testnetwork/queuedlink_test.go).
*   **What the plan left open:** a window that read no direct side declares
    nothing without a check of its own: its reading is zero, which the lower
    of the two keeps.
*   **Mutations:** 5 of 5 killed: the reading alone, the trough alone, the
    higher of the two, a trough with no answers taken, and the window's
    declaration left on the reading.
*   **The benchmark,** `TestBenchRenoQueuesItsLink`, four runs each with
    today's declaration and with the change, alternated on one build, in ms:

    | Queue  | Declared mean, before | Declared mean, after | Declared max, before | Declared max, after |
    | :----- | :-------------------- | :------------------- | :------------------- | :------------------ |
    | 50 ms  | 52.7 to 57.3          | 43.6 to 45.0         | 58.7 to 60.9         | 49.4 to 56.0        |
    | 100 ms | 40.2                  | 40.2                 | 40.2                 | 40.2                |

    *   Under the 50 ms queue, the line ran 97% full and the brake
        throttled the link for 0 to 3 seconds a run, before and after alike.
        One run with the change announced the link's retirement, as two of
        proposal 0154's four did; the useless test reads the trough, which
        this change leaves as it was.
    *   Under the 100 ms queue, one run with the change carried 1.96 Mbit/s
        against 5.0 to 6.6 in the others, its lease moving twice rather
        than four times, while its declarations held at 40.2 ms as in every
        run.
    *   With the trough alone, two runs: the 50 ms queue's declarations
        averaged 43.5 and 43.9 ms, and the 100 ms queue's peaked at 56.4 and
        58.2 ms.
*   **The brake's line:** `TestLoadedLinkDeclaresItsUnloadedDelay` passed
    10 runs of 10 with the change, and 4 of 10 with the trough alone, which
    declared up to 12.4 to 58.0 ms for the braked link against 10.2 ms
    unloaded.
*   **The pipeline passed.**
