# Benchmark a link its own traffic queues

*   Status: implemented
*   Date: 2026-11-22
*   ADRs: [ADR-0048](/docs/01-adrs/0048-judge-a-link-useless-by-its-trough-round-trip.md)

[TOC]

## Summary

This proposal hardens
[ADR-0048](/docs/01-adrs/0048-judge-a-link-useless-by-its-trough-round-trip.md),
whose promise that a queue that drains as it fills no longer retires its link
rests on a lab run once. It narrows a non-goal of
[proposal 0153](/docs/03-changes/0153-judge-a-link-useless-by-its-trough-round-trip.md):
the tree keeps that lab, as a benchmark, which reports what the link policy
did rather than asserting it, since a run drains the link now and then. It
adds a line on one direction's path to the lab fabric. No production code
changes.

Today:

*   **The fabric's lines sit at a host's access**
    ([lines.go](/internal/testnetwork/fabric/lines.go)). An uplink carries
    every packet its hosts send to other hosts, and a downlink every packet
    they receive from them. A queue there delays every route to or from the
    host alike, so the useless test cannot flip on it.
*   **ADR-0048's lab ran once,** on a scratch line and a scratch test, and
    the tree keeps neither.

This proposal adds:

*   **A path line:** a line on the packets one host sends another and on no
    others, which they cross as they leave the sender's uplink, before the
    taps between them.
*   **A benchmark of ADR-0048's lab** at two queues on the link's path: one
    the brake never marks, and one it does.

## Motivation

### Goals

*   **The path line paces its direction alone,** after the sender's uplink,
    and drops what does not fit its queue.
*   **The benchmark reports, per queue,** what the useless test did: the
    retirements announced, the drains, and the promotions. Beside them, it
    reports what the brake and the readings saw, what the line held, and
    what the flow carried.

### Non-goals

*   **An outcome asserted.** A run drains the link now and then, so a lab
    that asserted one would flake.
*   **CI.** The benchmark runs only with `CION_BENCH`, a minute or two of
    wall time per queue.
*   **The selection's own estimates.** The benchmark reads the joiner's route
    across the link as the path library prices it from its probes. The trough
    and the bounds the useless test weighs stay inside the selection.

## Design

### The path line

`Fabric.PathLine(rate, queue, src, dst)`, in
[lines.go](/internal/testnetwork/fabric/lines.go), draws a `PathLine`, a
line as an uplink's is, on the packets `src` sends `dst`. A direction holds
one path line at most.

`shape`, in [taps.go](/internal/testnetwork/fabric/taps.go), takes a packet
onto its direction's path line after its source's uplink, at the instant it
leaves the uplink, so the path line sees the packets the uplink spaced. The
taps hold the packet from its departure from both. `line.depart` takes the
instant a packet reaches the line, which for a path line behind an uplink
lies past the fabric's clock.

### The benchmark

`TestBenchRenoQueuesItsLink`, in
[queuedlink_test.go](/internal/testnetwork/queuedlink_test.go):

*   **The network:** `TestDrainKeepsTheFlow`'s core, B, joiner, and X, the
    joiner and X each dialing the core and B. One way, the direct path
    between the joiner and X takes 40 ms, the legs through B 26 ms, and the
    core's legs 80 ms, so the route around the link prices X at 108 ms with
    its transit. A path line of `flowLabRate` sits on the path from the
    joiner to X.
*   **The warm-up,** as in `TestDrainKeepsTheFlow`: the direct path is cut
    for two reading spans, then restored, and the link turns active at both
    ends. A flow of 64 kbit/s then keeps the joiner's lease to X and its
    probes for two reading spans.
*   **The load:** one Reno flow from the joiner to X for fifteen minutes,
    then fifteen minutes without it.
*   **The queues:** 50 ms, under the path's bandwidth-delay product, which
    drains after each loss; and 100 ms, which stands through each loss.
*   **The values, per queue:**
    *   the link's retirements announced, drains, and promotions, and the
        moves of the joiner's lease to X, from the load's start to the
        watch's end;
    *   under the load, the seconds the joiner's link to X was throttled;
    *   read every half minute under the load, the highest bounds of the
        joiner's route to X across the link, and the highest delay the joiner
        declared for the link;
    *   the line's window under the load: its drops, its use, and its mean
        and longest wait;
    *   what the flow carried and lost.

### Packages touched

| Package                       | Change        |
| :---------------------------- | :------------ |
| `internal/testnetwork/fabric` | The path line |
| `internal/testnetwork`        | The benchmark |

## Alternatives

No separate alternatives section was recorded prior to the Change 0163 schema migration.

## Verification

### Test plan

*   **The path line:**
    *   `TestPathLinePacesOnlyItsDirection`: a burst across it leaves a slot
        apart at its rate, while a packet back to the source and one to
        another host pass at once; the window counts the burst alone.
    *   `TestPathLineTakesPacketsAfterTheUplink`: behind an uplink twice its
        rate, the burst leaves the path line two slots apart from the third
        slot, and takes the pair's delay after both lines.
    *   `TestPathLineDropsWhatDoesNotFit`: of a burst, the packets that would
        leave past the queue's bound are dropped and counted.
*   **The benchmark,** repeated on today's network, its values set against
    ADR-0048's lab.
*   **Mutations.**
*   **The pipeline.**

### Implementation history

*   **The code:** the path line in
    [lines.go](/internal/testnetwork/fabric/lines.go) and `shape` in
    [taps.go](/internal/testnetwork/fabric/taps.go), with its tests in
    [lines_test.go](/internal/testnetwork/fabric/lines_test.go); the
    benchmark in [queuedlink_test.go](/internal/testnetwork/queuedlink_test.go).
*   **Mutations:** 5 of 5 killed: the path line timed from the packet's send
    rather than its departure from the uplink, taken in either direction,
    replacing the uplink's hold rather than adding to it, never taken, and
    dropping nothing.
*   **The benchmark,** four runs per queue on `aef0236`:
    *   **50 ms:** no drain, and no move of the lease. Two runs announced the
        link's retirement, at a trough of 108.5 and 109.7 ms against the
        108 ms of the route through B, and withdrew it a window later. The
        brake throttled the link for 4 seconds in one run and not at all in
        the others. The bounds of the joiner's route across the link peaked
        at 119 to 124 ms, and the delay the joiner declared at 60 to 63 ms,
        against 40 ms unloaded. The flow carried 1.68 Mbit/s and lost 0.6% of
        its datagrams; the line ran 97% full, its mean wait 22 ms.
    *   **100 ms:** no announcement or drain. The brake throttled the link
        for 48 to 81 seconds, and the declared delay held at its unloaded
        40 ms. The lease moved four times a run, off the link on price for
        the route through B, which no line limits, and back. So the flow
        carried 5.5 to 6.7 Mbit/s, while the line ran 37% to 52% full.
*   **The pipeline passed.**
