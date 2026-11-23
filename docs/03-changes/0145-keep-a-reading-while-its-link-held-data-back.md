# Keep a reading while its link held data back

*   Status: implemented
*   Date: 2026-11-18
*   ADRs: [ADR-0043](/docs/01-adrs/0043-grow-capacity-between-nodes-under-load.md)

[TOC]

## Summary

This proposal grounds on decision 5 of
[ADR-0043](/docs/01-adrs/0043-grow-capacity-between-nodes-under-load.md), the
prices that remove stay unloaded, and narrows the last value of
[proposal 0139](/docs/03-changes/0139-keep-the-link-and-beacon-prices-unloaded.md):
a reading keeps its last value while its span holds a loaded sample, or while
the node's link its samples leave by held data back within the span. No wire
message, stored field, run argument, or constant changes.

Proposal 0139 keeps a reading's last value while its span holds a loaded
sample: one whose answer came back marked, or that left by a link of the
node's while the link was throttled
([selection.go](/pkg/modules/topology/impl/measured/selection.go),
[health.go](/pkg/libs/scion/health.go)). A sample counts as loaded only when
its own timing meets a throttle.

Under a flow twice the line, the flow lab's brake does not hold through the
load. It brakes, the marks slow the joiner's flow under the brake's rate, the
rate holds nothing back, and the brake releases; the flow then speeds up,
fills the uplink's queue beyond the node, and the brake brakes again, every 10
to 30 seconds. An echo that goes between two throttles waits in the full
queue, up to 100 ms more, and counts as cool.

The selection echoes each neighbor three times a window, every 30 seconds.
While some window's echoes meet a throttle every five minutes, the reading
keeps its last value. When none does, the cool samples taken between throttles
make up the reading. In 40 instrumented runs of
`TestLoadedLinkDeclaresItsUnloadedDelay` at `7fa6a02`, two failed:

*   In one, no echo of the joiner's met a throttle for four and a half minutes
    after the load began. Its reading rose from 23.2 to 30.3 ms over samples
    of 116 to 120 ms, and the joiner declared 15.2 ms for the link against
    11.6 unloaded.
*   In the other, the echoes met throttles in the load's first two minutes
    alone. Once those samples left the span, the reading read 93.9 to 107.2
    ms, and the joiner declared 53.6 ms against 11.0.

A route's probes meet the same odds: a path probed a minute apart or less
often takes five samples a span or fewer, and a span whose samples all fall
between throttles reads the queue.

## Motivation

### Goals

*   A link whose rate holds data back declares its unloaded delay throughout
    the load, whichever windows its echoes meet a throttle in: in the flow lab,
    within the band of what it declared before, in every run.
*   A route that leaves by such a link keeps its last value the same way.
*   One account of load within the span serves every reader of it: the
    readings' last values, the window's record that load reaches a neighbor's
    link, and a route's report of itself loaded.

### Non-goals

*   **The brake's cycle.** The brake releases once its rate holds nothing back
    for a step, and the sources speed up once the marks stop; how the two
    settle is the congestion module's.
*   **The far end's readings.** The core's echoes to the joiner come back
    across the joiner's full uplink, and no link of the core's was throttled:
    in the instrumented runs, the core's reading of the link rose to 34.9 ms in
    one that passed and to 99.8 ms in one that failed. Proposal 0139 leaves the
    queues the marks miss out of scope, and so does this one.
*   **The candidates' binding requests and punch probes**, which cross no
    link: they read their samples alone, as today.

## Design

*   **Load within the span.** Load lies within `ReadingSpan` of now for a set
    of samples when one of them within the span was taken while loaded, or
    when the node's link they leave by was throttled within the span: its
    throttle stands, or its last one ended `ReadingSpan` before now or later.
    The throttle topic already answers the second as it stands:
    `LinkThrottles.Throttled(ifID, now - ReadingSpan)`.
*   **A neighbor's reading.** The selection's `loaded` reads load within the
    span over an instrument's outcomes and, for a link's echoes, the link of
    the instrument's interface. The direct side's reading keeps its last value
    while `loaded` holds, and the window's record that load reaches the
    neighbor's link, which the useless test and the cap's eviction pass over,
    reads the same.
*   **A route's reading.** The path provider gains `Throttles`, the node's link
    throttle topic, which the services wire as they wire the selection's; each
    call's view reads it once. A path's reading keeps its last value while load
    lies within the span over its record's probes and the record's first link,
    the node's interface the path leaves by, by which the prober stamps each
    probe. `Candidate.Loaded` reports the same.
*   **After the load.** A link last throttled at `t` keeps its readings until
    `t + ReadingSpan`; the readings then take the cool samples within their
    span, every one taken after `t`.

## Alternatives

No separate alternatives section was recorded prior to the Change 0163 schema migration.

## Verification

### Test plan

*   **Load within the span**, for a link's echoes: a loaded outcome within the
    span; the link's throttle standing, or ended within the span, its edge
    included; and not for cool outcomes alone, a throttle that ended past the
    span, another link's throttle, the binding requests beside a standing
    throttle, or no topic.
*   **A neighbor's reading.** A link's reading keeps its last value and its
    bounds while every outcome in its span came cool but its link was
    throttled within it, and the window records the link loaded, the span's
    edge included. Once the throttle's end lies past the span, the link reads
    unloaded and the reading takes the cool outcomes in its span.
*   **A route's reading.** A path whose record leaves by a link whose throttle
    stands, or ended within the span, keeps its last value beside cool probes
    that waited in a line, and reports itself loaded; a throttle that ended
    past the span, another link's throttle, and no topic leave it reading its
    cool probes, unloaded.
*   **The lab.** `TestLoadedLinkDeclaresItsUnloadedDelay`, 80 runs, against
    two failures in 40 today.
*   **The benchmarks.** The hub benchmarks, which count the links promoted,
    drained, and retired under load and after it, five runs against today's
    build.

### Implementation history

*   **The code:** `loaded`, which the direct side's reading and the window's
    record of a loaded link read, in
    [selection.go](/pkg/modules/topology/impl/measured/selection.go); the
    record's first link in a route's reading, in
    [health.go](/pkg/libs/scion/health.go); `PathProvider.Throttles` and the
    view's read of it, in [provider.go](/pkg/libs/scion/provider.go), which
    the services wire in
    [controlplane.go](/internal/services/controlplane.go).
*   **The lab,** against `7fa6a02`: none of 80 runs failed, against two of
    40.
*   **The hub benchmarks,** 13 runs of the loaded hub and five of the falling
    rate, against `7fa6a02`. Under load the link policy promoted 9.6 links a
    run against 9.9, and drained and retired none, as today. The transit
    flows delivered 0.86 of their datagrams on average against 0.89, the
    medians 0.88 and 0.89: two runs fell to 0.69 and 0.80, the other eleven
    within today's 0.85 to 0.93. The hub's own flow delivered 0.93, as today,
    and the falling rate's phases fared as today.
*   **The declarations under load,** instrumented over three runs of each
    build and two more of this one. Across every node's links, a fifth of the
    declarations under load exceeded one and a half times their unloaded
    value, in both builds. The hub's links throttled within the span declared
    their unloaded delay in 152 of their 153 windows, and 8.1 ms against 5.1
    in the other. Its links whose own rate held nothing back declared up to
    29, 55, and 96 ms: their echoes waited in the uplink queue the other links
    filled, a queue no throttle of theirs reports.
*   **Mutations:** 7 of 7 killed.
