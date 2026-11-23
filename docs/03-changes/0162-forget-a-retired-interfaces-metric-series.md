# Forget a retired interface's metric series

*   Status: implemented
*   Date: 2026-11-23
*   ADRs: [ADR-0017](/docs/01-adrs/0017-form-topology-with-measured-neighbor-utility.md)

[TOC]
## Summary

This proposal grounds on
[ADR-0017](/docs/01-adrs/0017-form-topology-with-measured-neighbor-utility.md),
under which membership changes ride generational replacement: each
generation serves the interfaces the link store holds, and a retired
interface's ID is held back while segments may name it. It reports the data
plane's per-interface counters on observable instruments that read the
interfaces the serving generation holds, so that a retired interface's
series end with its last generation. Today the SDK keeps every series it
ever recorded, which
[proposal 0156](/docs/03-changes/0156-benchmark-a-nodes-memory.md)'s
benchmark reads as the metrics part, settled and under link churn. The
served families keep their names and labels; no wire format, stored state,
or run argument changes.

Today:

*   **The counters are the SDK's.** Each interface binds the data plane's
    six counter families by size class and by drop reason or traffic type,
    and each count is a call into the OpenTelemetry SDK. The SDK keeps a
    series per label set it has recorded, each with an exemplar reservoir as
    large as the CPUs.
*   **The SDK keeps a series for good.** A synchronous instrument has no way
    to end one, and a replacement link takes a fresh interface ID. Each
    replacement therefore leaves the retired interface's series behind: 125
    and 165 KiB per replacement in proposal 0156's churn lab.
*   **The cap merges what comes after.** The SDK holds at most 2000 series
    per instrument and folds every later one into a single overflow series.
    Past a few hundred replacements the busiest instrument reaches the cap,
    and each new interface's counts merge there.
*   **Settled, the series cost 0.65 to 1.09 MiB per node** across the
    benchmark's networks, the metrics part of
    [proposal 0160](/docs/03-changes/0160-keep-only-a-leases-own-candidate.md)'s
    runs.

This proposal:

*   **Counts each interface in atomic counters of its own,** an add where
    the SDK call was.
*   **Reports them on observable counters** with one callback, which
    observes the interfaces the latest generation serves. A collection
    carries only what its callback observed, so a retired interface's series
    end with its last generation, and between collections the SDK holds
    nothing of them.
*   **Carries a serving interface's counters across generations,** so its
    series counts on as today.

## Motivation

### Goals

*   **A retired interface's series end** at the first collection after the
    swap that retired it, and with them what the meter held for them.
*   **A serving interface counts on** across the swap, as its series does
    today.
*   **The metrics part falls** toward zero settled, and stops growing with
    link churn.
*   **The scrape keeps its families:** the six names, their labels, and
    cumulative monotonic sums, each series appearing with its first count.

### Non-goals

*   **Exemplars.** Observable instruments carry none. Nothing records
    traces, so the reservoirs the counters held stayed empty.
*   **The meter provider.** Its reader and its exemplar filter stay as they
    are.
*   **The neighbor label.** Every interface's series carry the zero IA, as
    today.
*   **A retired link's brake state.** The congestion policy keeps the
    samples of every link it measured, about 4 KiB per retired link end in
    the churn lab. Forgetting them is the policy's own change.

## Design

### Counting

[metrics.go](/pkg/core/dataplane/metrics.go)'s `InterfaceMetrics` holds an
atomic count for each family, size class, drop reason, and traffic type,
where it held the SDK's counter bound to its label set, and every call site
adds to the count. `Metrics` creates the six instruments as observable
counters, under the names the synchronous ones had, and registers one
callback over them. `NewMetrics` takes the local IA, which labels every
series. The meter provider no longer touches the forwarding path, so
`BenchmarkPacketMetrics` measures the calls once rather than under each
provider.

### Serving

`Serve` takes the interface IDs a generation serves and returns their
counters: an interface the previous call served keeps its counters, and any
other gets fresh ones. From then on the callback observes these interfaces
alone, each count once it has counted, under the labels the bound counter
carried. [dataplane.go](/internal/services/dataplane.go)'s
`startGeneration` serves the internal link's interface, 0, and every serving
entry's before it builds the links, and hands each link its counters, so an
attempt that fails leaves the next one the same counters. `Close`
unregisters the callback, and the node's group closes the metrics as it
stops.

### Packages touched

| Package                | Change                                                              |
| :--------------------- | :------------------------------------------------------------------ |
| `pkg/core/dataplane`   | Atomic counters on observable instruments; `Serve` and `Close`      |
| `internal/services`    | Each generation serves its interfaces; the group closes the metrics |
| `internal/testnetwork` | The memory benchmark's comment and a part fixture follow            |

## Alternatives

No separate alternatives section was recorded prior to the Change 0163 schema migration.

## Verification

### Test plan

*   **What a collection observes:** each counted series of the served
    interfaces, in the instruments' labels, and nothing uncounted. An
    interface served again keeps its counts, one left out loses its series,
    and one served once more counts from zero. Closed metrics observe
    nothing.
*   **Retirement frees memory:** over 256 interfaces, what the metrics and
    the meter hold once a collection followed the retirement is under a
    quarter of what they held while the interfaces served, read from the
    heap two collections leave.
*   **The swap through the mount:** a link that keeps serving across a swap
    counts on in the scrape, a retired link's series leave it, and the
    node's stop ends its series.
*   **The mount test** reads the counters through the assembled server.
*   **The labs:** the race suite and the behavior labs pass.
*   **The benchmarks:**
    *   `TestBenchMemory` on proposal 0161's tree and twice with the change:
        the metrics part falls toward zero in every network and phase.
    *   `TestBenchMemoryLoads` twice on each: the metrics part per
        replacement falls from 125 to 165 KiB toward zero.
    *   `BenchmarkPacketMetrics` and `BenchmarkForwardPipeline` before and
        after, and the cost of a collection by a scratch benchmark.
*   **Mutations:** a retired interface's counters kept observed, fresh
    counters for an interface served again, zero counts observed, the
    callback left registered, a drop reason observed off another's count,
    the local IA off the labels, the node's metrics left open at its stop,
    the external links counting in the internal link's counters, and the
    generation serving the internal link alone.
*   **The pipeline.**

### Implementation history

*   **The code:** the counters, `Serve`, and `Close` in
    [metrics.go](/pkg/core/dataplane/metrics.go), served by
    `startGeneration` and closed by the node's group in
    [dataplane.go](/internal/services/dataplane.go);
    `TestMetricsObserveTheServedInterfaces` and
    `TestMetricsLetRetiredInterfacesGo` in
    [metrics_test.go](/pkg/core/dataplane/metrics_test.go), and
    `TestGenerationSwapCarriesCounters` in
    [dataplane_test.go](/internal/services/dataplane_test.go). Of the 600 KB
    256 interfaces held while they served, 8 to 25 KB stayed held once they
    retired.
*   **What the plan left open:**
    *   The data plane's tests take their counters from `servedMetrics`,
        whose metrics close as the test ends, and `dataplanetest`'s nodes
        close theirs. Metrics a test left open, made before any meter
        provider, would report into the provider a later test installs
        first.
    *   The mount test serves one fixed IA's interface and closes its
        metrics as it ends, so a rerun observes fresh counters under the
        same labels where it took a fresh IA before.
*   **Mutations:** 9 of 9 killed, those the test plan names.
*   **The memory benchmarks,** on proposal 0161's tree, `823a033`, and with
    the change, in MiB per node:

    | Network  | Heap settled, before | Heap settled, after | Heap lapsed, before | Heap lapsed, after | Metrics, before | Metrics, after |
    | :------- | :------------------- | :------------------ | :------------------ | :----------------- | :-------------- | :------------- |
    | stranded | 4.18                 | 3.52, 3.54          | 4.26                | 3.56, 3.57         | 0.68 to 0.71    | 0.00 to 0.01   |
    | metros   | 4.84                 | 4.28, 4.24          | 4.99                | 4.32, 4.36         | 0.71 to 0.73    | 0.00           |
    | regions  | 6.16                 | 5.14, 5.28          | 6.26                | 5.13, 5.14         | 1.02 to 1.04    | 0.00           |
    | ring     | 7.10                 | 6.32, 6.21          | 7.58                | 6.60, 6.37         | 0.92 to 1.04    | 0.00           |

    *   `TestBenchMemory`, once before and twice after: the heap fell by 0.6
        to 1.2 MiB per node in every network and phase, the metrics part's
        whole. The live heap between collections fell with it: settled, from
        4.5 to 3.7 and 3.8 MiB on average in stranded, and from 6.7 to 5.8
        in ring.
    *   `TestBenchMemoryLoads`, twice each: a link replacement grew the heap
        by 98 and 86 KiB, against 241 and 242, and the metrics part by
        nothing, against 154 and 136 KiB. The churn lab's nodes held 2.97
        and 2.99 MiB before their replacements, against 3.42 and 3.38, and
        the thin uplink's and the elastic lab's metrics part, 0.15 to 0.37
        MiB per node, went to nothing.
*   **Forwarding,** four rounds of five, alternated:
    *   `BenchmarkPacketMetrics`: an add takes 2.4 ns and no allocation,
        against 100 ns and two allocations under a configured provider, and
        42 ns and two under the no-op. A 64-packet batch's output accounting
        takes 215 ns and no allocation, against 433 ns and four, and 312 ns
        and four.
    *   `BenchmarkForwardPipeline`: −0.2% in the geometric mean of its 18
        cases.
    *   `BenchmarkProcessPkt`: +1.2% in the geometric mean, +2.8% at most.
        The processor's 24 methods compile to the same instructions in both
        builds; `processPkt` sits 64 bytes later.
*   **A collection** of ten interfaces' 320 series, by a scratch benchmark:
    380 µs, 275 KB, and 2,610 allocations, against 231 µs, 574 KB, and 333.
    Each collection builds its series' label sets afresh.
*   **The pipeline passed.**
