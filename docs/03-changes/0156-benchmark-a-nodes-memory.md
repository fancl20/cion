# Benchmark a node's memory

*   Status: implemented
*   Date: 2026-11-22
*   ADRs: [ADR-0025](/docs/01-adrs/0025-judge-network-behavior-by-the-paths-it-serves.md)

[TOC]

## Summary

This proposal grounds on
[ADR-0025](/docs/01-adrs/0025-judge-network-behavior-by-the-paths-it-serves.md),
which counts the state a network keeps where it accrues and benchmarks what
grades a network rather than gating it. It extends that count from the
segments a network stores to the memory each node holds: a reading of the
heap of the nodes a lab boots, split by the part of the node that holds it,
and two benchmarks that take it across the behavior labs' networks, under
traffic, and under link churn. No production code changes.

Today:

*   **No lab reads memory.** The benchmarks grade paths, links, flows, and
    lines. What a node holds to serve them shows only in a heap profile taken
    by hand.
*   **A scratch profile** of the labs found a settled node holding 4 to 8 MiB
    of live heap, about 2.3 MiB plus 0.65 MiB per link end, and named what
    grows it:
    *   A lease keeps every candidate of its last evaluation, about 2.3 KiB
        each, so a ring node with a flow to every other holds 4.8 MiB more.
    *   A replaced link leaves about 0.1 MiB of metric series behind.
    *   Between collections, the heap runs at about twice what two
        collections leave, mostly the RPC handlers' idle gzip writers.
    *   Traffic moves it by 0.15 MiB at most.

This proposal adds:

*   **A memory reading** for the labs: the live heap two collections leave
    and the goroutines, the heap split by part of the node, and a watch on
    the live heap the collections mark between readings.
*   **A benchmark of the behavior networks' memory:** settled, under a flow
    between every pair, and once the flows' leases have lapsed.
*   **A benchmark of memory under load:** traffic on the thin uplink and the
    elastic lab, and link churn.

## Motivation

### Goals

*   **Per node.** Every value is the process's share against a reading taken
    before the lab boots, divided by the lab's nodes, so labs of different
    sizes compare and an earlier lab's leftovers drop out.
*   **By part.** The heap splits into the data plane, the metrics, the
    control channels, the control-plane state, the paths, the rest of the
    node, and the lab, so a change to one shows in its own value.
*   **The heap the collector works with.** Beside the heap two collections
    leave, the live heap each natural collection marked, read between them,
    with its mean and its peak over each phase. The heap goal grows from it.
*   **Each growth the profile named:** network size and links, destinations
    in use and their lapse, traffic, and link replacements.

### Non-goals

*   **RSS.** The lab's nodes share one process and one heap, so a node's
    resident set cannot be read apart. The benchmarks read the heap and the
    goroutines.
*   **A bound asserted.** Runs differ by 0.4 MiB per node at rest and more
    under flows. The benchmarks report and assert nothing.
*   **CI.** Both run only with `CION_BENCH`: about thirty minutes of wall
    time for the networks, two for the loads.
*   **Fixing what they find.** Each fix the profile suggests (no gzip on the
    RPCs, a copy of the leased candidate, a smaller interface table, a
    retired interface's series forgotten) lands under a proposal of its own,
    which these benchmarks then measure.

## Design

### The memory reading

[memory.go](/internal/testnetwork/memory.go) holds what both lab packages
read:

*   **`ProfileMemory(t)`** samples the heap profile once per 16 KiB
    allocated, on average, until the test ends, instead of the runtime's
    512 KiB: fine enough to split a node's few MiB.
*   **`ReadMemory()`** collects twice, emptying the `sync.Pool`s, then reads
    the live heap and the goroutines. It splits the heap profile's in-use
    bytes, scaled for its sampling as pprof scales them, into the parts
    below. The innermost frame of an allocation's stack that is either the
    OpenTelemetry SDK or a package of the module decides its part: the SDK
    makes it the metrics', and a package of the module names its part by
    the package. A stack with neither falls to the dependency that
    allocated it.
*   **`Memory.Less(base)`** subtracts a reading taken before the lab boots.
*   **`WatchHeap(t, base, every)`** reads the live heap inside the bubble
    every `every` without collecting, until the test ends. Each `Window`
    returns the mean and the peak since the previous one.

| Part        | Packages                                                      |
| :---------- | :------------------------------------------------------------ |
| `dataplane` | `pkg/core/dataplane`, `liveness`, `responder`; `pkg/libs/underlay`; `pkg/modules/congestion` |
| `metrics`   | The OpenTelemetry SDK                                         |
| `rpc`       | `pkg/libs/scionrpc`, `peeria`; `pkg/core/webpki`; `proto`; QUIC, TLS and crypto, connect, protobuf, compression |
| `control`   | `pkg/core/controlplane`, `trust`; `pkg/libs/segment`; the other modules |
| `paths`     | `pkg/libs/scion`, `bus`, `evidence`                           |
| `lab`       | `internal/testnetwork` and its packages; gVisor, the fabric   |
| `other`     | The rest                                                      |

### The networks' benchmark

`TestBenchMemory`, in
[memory_test.go](/internal/testnetwork/behavior/memory_test.go), boots
stranded, metros, regions, and ring, each in a subtest, and reads three
phases:

*   **settled:** once the network settles;
*   **mesh:** after ten minutes of a 32 kbit/s flow of 500 B datagrams
    between every ordered pair, each node then leasing every other;
*   **lapsed:** seventy minutes after the flows stop.

The watch reads every half minute. Each phase reports, per node, the heap,
each part, the goroutines, and the watch's mean and peak over the phase. The
mesh phase adds the candidates the path library composes per destination
and the share of the flows' datagrams delivered.

### The loads' benchmark

`TestBenchMemoryLoads`, in
[memory_test.go](/internal/testnetwork/memory_test.go), reads:

*   **thin:** the thin uplink's two nodes under its flow that fits, then
    beside a flow twice the uplink, then beside a 50 Mbit/s flow of 1200 B
    datagrams from the core, each load for two minutes;
*   **reno-16 and bbr-4:** the elastic lab's four nodes idle, then under
    sixteen Reno flows or four BBR flows for two minutes;
*   **churn:** `TestDrainKeepsTheFlow`'s four nodes, before and after their
    link between the joiner and X is replaced twelve times. Each time, the
    direct path is restored until the link stands active at both ends, held
    a minute, and cut until the link retires at both, so each replacement
    takes a fresh interface ID at both ends.

Each phase reports the heap, its parts, and the goroutines per node. The
traffic phases add what their flows carried, and churn adds the growth per
replacement of the heap and of each part.

### Packages touched

| Package                         | Change                                  |
| :------------------------------ | :-------------------------------------- |
| `internal/testnetwork`          | The memory reading; the loads' benchmark |
| `internal/testnetwork/behavior` | The networks' benchmark                 |

## Alternatives

No separate alternatives section was recorded prior to the Change 0163 schema migration.

## Verification

### Test plan

*   **The parts:** `TestMemoryPartOf` names the part of stacks given as
    function names:
    *   an allocation inside the OpenTelemetry SDK called from the data
        plane is the metrics';
    *   one in the data plane called back from the SDK is the data plane's;
    *   one in a dependency called from the RPC library is the RPC's;
    *   `pkg/libs/scionrpc` is the RPC's, not the paths';
    *   a stack of QUIC alone is the RPC's, and one of gVisor alone the
        lab's;
    *   generic functions and helpers name no dependency;
    *   a stack of the runtime alone is other.
*   **The watch:** `TestWatchHeapWindows`, in a bubble, counts a reading
    every interval in each window, and opens the next window empty.
*   **The benchmarks,** run on today's tree, their values set against the
    scratch profile.
*   **Mutations.**
*   **The pipeline.**

### Implementation history

*   **The code:** the reading in
    [memory.go](/internal/testnetwork/memory.go), its tests and the loads'
    benchmark in [memory_test.go](/internal/testnetwork/memory_test.go), and
    the networks' benchmark in
    [memory_test.go](/internal/testnetwork/behavior/memory_test.go).
    `Memory.PerNode` and `LiveWindow.PerNode` render a reading's values per
    node.
*   **What the plan left open:**
    *   The goroutines are the process's, so a phase with flows counts the
        flows' own beside the nodes'.
    *   The elastic lab's nodes take fixed ISD-ASes, so the load that runs
        second finds the first's metric series recorded, and its metrics
        part reads low: 0.15 and 0.21 MiB per node for BBR, against 0.30
        and 0.37 for Reno before it.
    *   The RPC part also holds what the RPC handlers decode and the control
        plane keeps, such as the segments registered with a node.
*   **Mutations:** 10 of 10 killed: a function's package read with its type
    arguments, prefixes matched without the path boundary, the SDK deciding
    from anywhere on the stack, no SDK case, the lab's packages unnamed, the
    outermost dependency taken, helpers naming dependencies, the modules
    matched before congestion, a window never reset, and the peak read as a
    window's first reading.
*   **The benchmarks,** two runs each on `fb8efa4`: the networks in 29 and
    30 minutes, the loads in 108 and 109 seconds. The heap, in MiB per node:

    | Network  | Settled    | Mesh         | Lapsed     | Live mean / peak, lapsed | Candidates per destination |
    | :------- | :--------- | :----------- | :--------- | :----------------------- | :------------------------- |
    | stranded | 4.32, 4.23 | 4.60, 4.47   | 4.39, 4.28 | 8.1 / 11.0, 7.9 / 10.8   | 14.5, 8.2                  |
    | metros   | 4.78, 4.97 | 5.60, 6.07   | 4.91, 5.14 | 9.2 / 12.0, 9.5 / 13.3   | 24.1, 35.6                 |
    | regions  | 6.32, 6.20 | 8.11, 8.10   | 6.43, 6.34 | 12.5 / 17.4, 12.0 / 17.4 | 108.1, 113.6               |
    | ring     | 7.59, 7.39 | 11.81, 12.37 | 8.22, 8.02 | 17.3 / 28.6, 17.1 / 27.4 | 183.7, 188.4               |

    *   Every flow delivered every datagram.
    *   The paths part carried the leases. Under the flows it rose from
        about 0.1 MiB per node to 0.14 and 0.17 in stranded and to 3.4 and
        3.7 in ring, and fell back by the lapsed reading.
    *   Ring's lapsed reading held 0.6 MiB per node more than its settled
        one in both runs, most of it in the RPC part.

    | Load    | Phases               | Heap, run 1      | Heap, run 2      | Carried, Mbit/s |
    | :------ | :------------------- | :--------------- | :--------------- | :-------------- |
    | thin    | fits, overload, fast | 2.87, 2.92, 3.23 | 3.04, 2.95, 3.22 | 1.5, 50         |
    | reno-16 | idle, loaded         | 2.99, 3.48       | 2.98, 3.45       | 1.4 to 1.5      |
    | bbr-4   | idle, loaded         | 2.78, 2.90       | 2.75, 2.91       | 1.5             |

    *   Under each load, the node's parts moved by 0.16 MiB per node at
        most. The rest of the heap's rise is the lab's: the flows' windows
        and the fabric's queues.
    *   Churn: twelve replacements grew the heap from 3.46 to 4.07 and from
        3.45 to 4.12 MiB per node, 206 and 229 KiB per replacement: the
        metrics part 125 and 165 KiB, the RPC part 46, and the control-plane
        state 23 and 19.
*   **The pipeline passed.**
