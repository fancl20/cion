# Size each WireGuard device's batches to what it reads

*   Status: implemented
*   Date: 2026-11-22
*   ADRs: [ADR-0005](/docs/01-adrs/0005-serve-endhosts-with-a-wireguard-gateway.md)

[TOC]

## Summary

This proposal grounds on
[ADR-0005](/docs/01-adrs/0005-serve-endhosts-with-a-wireguard-gateway.md),
whose gateway runs a wireguard-go device per mesh peer and one for its hosts,
each on a bind over a shared socket and an in-process pipe. It narrows the
batches the binds and the pipe declare to wireguard-go, which size the
message buffers every device holds for its life:
[proposal 0157](/docs/03-changes/0157-benchmark-the-wireguard-applications-memory.md)'s
benchmark found 2.2 MiB a device. No wire format, stored state, or run
argument changes.

Today:

*   **A device holds a batch of 64 KiB buffers twice.** wireguard-go's
    receive routine holds the bind's batch of message buffers, and its TUN
    reader holds the larger of the bind's and the pipe's batches. Both
    batches are 16, so each device holds 32 buffers: 2 MiB of its 2.2.
*   **The receive batch is never filled.** `meshBind.receive` and
    `hostBind.receive` hand wireguard-go one datagram per call, so 15 of the
    receive routine's 16 buffers stay empty.
*   **The batch also sets the binds' queues.** The shared sockets fan each
    datagram out to its subscriber's channel, dropping it when the channel is
    full, and the channels are `bindBatchSize` deep.
*   **A node holds a device per other WireGuard node,** beside its host
    device: 17.5 MiB per node in proposal 0157's eight-node mesh.

This proposal:

*   **Sets the bind batch to one** and the pipe batch to four, so a device
    holds five buffers, 320 KiB.
*   **Keeps the binds' queues sixteen deep** under a constant of their own.

## Motivation

### Goals

*   **A device's buffers cut from thirty-two to five,** with the throughput
    and the CPU per byte the labs' stream carries unchanged.

### Non-goals

*   **Fewer devices.** A device per mesh peer is ADR-0005's design, and one
    device for all of them is a decision of its own.
*   **What traffic holds in flight.** wireguard-go's encryption and
    decryption queues, 1024 elements each, still hold what a stream fills,
    and release it once the stream ends.
*   **The host peers.** Every node still programs every host onto its host
    device.

## Design

[bind.go](/pkg/apps/wireguard/bind.go) sets `bindBatchSize` to one: the
binds deliver one datagram per call, so wireguard-go's receive routine holds
one buffer. A new `bindQueueDepth` of sixteen sizes the channels the binds
subscribe with, in `meshBind.Open` and `hostBind.Open`, so the fan-out
buffers as much as today.

[pipe.go](/pkg/apps/wireguard/pipe.go) sets the pipe's batch to four through
a `pipeBatchSize` constant. The TUN reader takes up to four packets per read
from the router's half instead of sixteen, and holds four buffers.

A scratch run measured each pair of batches with proposal 0157's stream
scenario, its process's CPU time read around the stream, two runs each:

| Bind / pipe batch | Device | Stream, 16 CPUs | CPU per GiB, 16 CPUs | Stream, 2 CPUs | CPU per GiB, 2 CPUs |
| :---------------- | -----: | --------------: | -------------------: | -------------: | ------------------: |
| 16 / 16, today    | 2.2 MiB | 281–324 Mbit/s | 310–318 s           | 49–53 Mbit/s   | 163–170 s           |
| 1 / 16            | 1.3 MiB | 303–323 Mbit/s | 309–313 s           |                |                     |
| 1 / 4             | 0.53 MiB | 307–314 Mbit/s | 310–315 s          | 46–48 Mbit/s   | 170–175 s           |
| 1 / 1             | 0.35–0.6 MiB | 304–308 Mbit/s | 326–327 s      | 51 Mbit/s      | 168–170 s           |

A pipe batch of one costs about 5% more CPU per byte on sixteen CPUs; four
costs nothing the runs could tell from noise. The stream is one TCP flow
through tsnet hosts, which tops out first, so these runs show no cost below
those rates; a node forwarding many flows faster does up to four times the
pipe reads and lease reads per packet it sends.

So that the benchmark itself shows the trade-off, the stream scenario of
`TestBenchMemoryWireguard` also reports the process's CPU seconds per GiB
the stream carried.

### Packages touched

| Package                | Change                                      |
| :--------------------- | :------------------------------------------ |
| `pkg/apps/wireguard`   | The batches and the queue depth             |
| `internal/testnetwork` | The stream's CPU per GiB in the benchmark   |

## Alternatives

No separate alternatives section was recorded prior to the Change 0163 schema migration.

## Verification

### Test plan

*   **The WireGuard and coordination labs** pass: the mesh exchange, the
    tailnet joins, the relay, and the exits.
*   **The benchmark,** `TestBenchMemoryWireguard` before and after on two
    runs each: the `wireguard` part falls from 2.2 to about 0.5 MiB a
    device, and the stream carries the same at the same CPU per GiB, within
    run-to-run noise.
*   **Mutations:** none apply. The change sets constants, and the benchmark
    measures what they cost.
*   **The pipeline.**

### Implementation history

*   **The code:** the batches and the queue depth in
    [bind.go](/pkg/apps/wireguard/bind.go),
    [hostbind.go](/pkg/apps/wireguard/hostbind.go), and
    [pipe.go](/pkg/apps/wireguard/pipe.go); the stream's CPU per GiB in
    [memory_wireguard_test.go](/internal/testnetwork/memory_wireguard_test.go).
*   **The benchmark,** `TestBenchMemoryWireguard` on `8e18fca` and with the
    change, two runs each, in MiB per node:

    | Scenario      | Heap, before | Heap, after | WireGuard, before | WireGuard, after |
    | :------------ | :----------- | :---------- | :---------------- | :--------------- |
    | mesh, 2 nodes | 7.11, 7.45   | 3.74, 4.35  | 4.41, 4.80        | 1.07, 1.62       |
    | mesh, 4 nodes | 12.43, 11.93 | 5.09, 4.85  | 8.83, 9.05        | 2.28, 1.99       |
    | mesh, 8 nodes | 20.65, 20.83 | 7.42, 7.57  | 17.64, 17.85      | 4.15, 4.21       |
    | hosts, 200    | 11.42, 11.47 | 7.95, 7.90  | 8.84, 9.01        | 5.70, 5.62       |

    *   A device's cost fell from 2.19 to 0.47 MiB; a host's stayed at
        23 KiB.
    *   During the stream, the `wireguard` part read 9.2 and 10.0 MiB per
        node before and 5.7 and 5.2 after; ten seconds after it, 7.3 and 7.5
        before and 2.5 and 1.8 after.
*   **The stream's cost,** six runs each way, four of them interleaved:
    295 to 331 Mbit/s before, median 321, at 304 to 314 CPU seconds per
    GiB, median 310; 266 to 331 Mbit/s after, median 319, at 304 to 328,
    median 311.
*   **The pipeline passed.**
