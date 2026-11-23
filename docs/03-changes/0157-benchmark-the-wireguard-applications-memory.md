# Benchmark the WireGuard application's memory

*   Status: implemented
*   Date: 2026-11-22
*   ADRs: [ADR-0005](/docs/01-adrs/0005-serve-endhosts-with-a-wireguard-gateway.md), [ADR-0025](/docs/01-adrs/0025-judge-network-behavior-by-the-paths-it-serves.md)

[TOC]

## Summary

This proposal measures what
[ADR-0005](/docs/01-adrs/0005-serve-endhosts-with-a-wireguard-gateway.md)
accepted when it gave each mesh peer a device of its own: "a device per peer
and per exit multiplies state". It grounds on
[ADR-0025](/docs/01-adrs/0025-judge-network-behavior-by-the-paths-it-serves.md),
which benchmarks what grades a network rather than gating it, and extends
[proposal 0156](/docs/03-changes/0156-benchmark-a-nodes-memory.md)'s memory
reading with a part for the WireGuard application. No production code
changes.

Today:

*   **No memory benchmark runs WireGuard.** Neither the behavior networks'
    nodes nor the loads' labs run the WireGuard application.
*   **A scratch spike** measured it:
    *   A wireguard-go device holds 2.2 MiB of 64 KiB message buffers, a
        batch of 16 for its receive routine and one for its TUN reader, and
        runs 3 × `NumCPU` workers: 57 goroutines on 16 CPUs, 15 on 2.
    *   A node holds a device for every other node in the WireGuard
        directory, beside its host device, so a node of a 12-node network
        holds 26 MiB of buffers.
    *   Every node programs every host in the directory onto its host
        device, at 24 to 80 KiB and 2 goroutines a host.
    *   A 332 Mbit/s stream between hosts held 4 MiB more per node in
        flight.
    *   A tsnet host, the labs' stand-in for a host, holds 33 MiB.

This proposal adds:

*   **A `wireguard` part** in the memory reading, and the tsnet hosts counted
    as the lab's.
*   **A benchmark of the WireGuard application's memory:** meshes of two,
    four, and eight nodes, two hundred hosts, and a stream between tsnet
    hosts.

## Motivation

### Goals

*   **The mesh's growth.** Per node, the heap, the `wireguard` part, and the
    goroutines at two, four, and eight WireGuard nodes, each node holding a
    device per other node.
*   **The hosts' growth.** Per node and per host, what programming hosts
    onto every node's host device costs.
*   **Traffic.** The nodes during and after a bulk stream between hosts on
    different nodes, and the tsnet hosts' own memory, per host.

### Non-goals

*   **Larger meshes.** The mesh's nodes boot in real time in one process,
    and eight is as many as boot in reasonable time. A device's cost is the
    same in any mesh, so the growth extrapolates.
*   **A bound asserted, and CI.** As in proposal 0156, the benchmark reports
    and runs only with `CION_BENCH`, about two minutes of wall time.
*   **Fixing what it finds.** Smaller batches, one device for all mesh peers,
    and hosts programmed only where they connect each land under a proposal
    of their own, which this benchmark then measures.

## Design

### The `wireguard` part

[memory.go](/internal/testnetwork/memory.go) adds `PartWireGuard`: the
packages `pkg/apps/wireguard` and `proto/wireguard`, and the dependency
`golang.zx2c4.com/wireguard`, whose devices' goroutines carry no frame of the
module. A stack with no frame of the module that runs through Tailscale's
libraries (`tailscale.com`, `github.com/tailscale`) is the lab's: the tsnet
hosts. The DERP server the coordination endpoint runs,
`tailscale.com/derp/derpserver`, stays the node's, under `other`.

A raw host's wireguard-go device would count as the `wireguard` part, for its
stack is a node device's. The benchmark therefore programs hosts through the
registry and drives traffic with tsnet hosts, never with raw hosts.

### The benchmark

`TestBenchMemoryWireguard`, in
[memory_wireguard_test.go](/internal/testnetwork/memory_wireguard_test.go),
reads three scenarios, each on nodes with ISD-ASes of its own, so that no
metric series carries over between them:

*   **mesh, at two, four, and eight nodes:** a static star around a core,
    every node running the WireGuard application alone on a pinned host
    port, read once every node holds a mesh device for every other.
*   **hosts:** the two-node mesh before and after two hundred host entries,
    a hundred in each node's slice, reach the core's registry and both nodes
    program them.
*   **stream:** `TestCoordinationJoin`'s two nodes with a tsnet host on each,
    read during a twenty-second TCP stream between the hosts and ten
    seconds after it.

Each reading reports, per node, the heap, its parts, and the goroutines. The
mesh adds the devices per node. The hosts add, per host on each node, the
growth of the heap, of the `wireguard` part, and of the goroutines. The
stream adds the lab's MiB per tsnet host and what the stream carried.

### Packages touched

| Package                | Change                                     |
| :--------------------- | :----------------------------------------- |
| `internal/testnetwork` | The `wireguard` part; the benchmark        |

## Alternatives

No separate alternatives section was recorded prior to the Change 0163 schema migration.

## Verification

### Test plan

*   **The parts:** `TestMemoryPartOf` adds:
    *   the WireGuard application and its generated services are the
        `wireguard` part's, ahead of `proto`'s RPC;
    *   a wireguard-go device's goroutine is the `wireguard` part's;
    *   Tailscale's WireGuard fork is the lab's, and so is a TLS write under
        Tailscale's control client;
    *   the DERP server's goroutine is `other`.
*   **The benchmark,** run on today's tree, its values set against the
    scratch spike.
*   **Mutations.**
*   **The pipeline.**

### Implementation history

*   **The code:** the `wireguard` part in
    [memory.go](/internal/testnetwork/memory.go), its cases in
    [memory_test.go](/internal/testnetwork/memory_test.go), and the
    benchmark in
    [memory_wireguard_test.go](/internal/testnetwork/memory_wireguard_test.go).
*   **What the plan left open:**
    *   A real-time scenario's nodes wind down after their cleanups return:
        their goroutines exit, and what timers still held of them goes
        within a quarter second. Each scenario's baseline waits for both.
        Without the wait, a first run read −4 MiB of data plane per node in
        the hosts scenario: the eight-node mesh's memory still counted
        against its baseline.
    *   The goroutines are the process's, so the stream's count the tsnet
        hosts' own.
*   **Mutations:** 7 of 7 killed: the WireGuard application unnamed, its
    generated services left to `proto`'s RPC, wireguard-go unnamed, no
    Tailscale rule, no DERP server rule, the DERP server read from the
    innermost Tailscale frame alone, and the Tailscale rule ahead of the DERP
    server's. Proposal 0156's ten still die.
*   **The benchmark,** two runs on `0884615`, each in about 94 seconds, per
    node:

    | Scenario      | Heap, MiB    | WireGuard, MiB | Goroutines |
    | :------------ | :----------- | :------------- | :--------- |
    | mesh, 2 nodes | 7.07, 7.12   | 4.33, 4.50     | 185, 190   |
    | mesh, 4 nodes | 11.91, 11.87 | 9.01, 9.06     | 315, 318   |
    | mesh, 8 nodes | 20.50, 20.51 | 17.56, 17.49   | 548, 548   |
    | hosts, 200    | 11.39, 11.52 | 8.59, 9.12     | 589, 589   |

    *   A device costs a node 2.19 MiB and 60 goroutines on the test host's
        16 CPUs, and each node of the eight-node mesh holds eight.
    *   A host costs every node 23.3 and 24.0 KiB and 2 goroutines.
    *   The stream carried 287 and 317 Mbit/s. The `wireguard` part read
        4.85 MiB per node idle, 11.39 and 10.13 during the stream, and 6.61
        and 6.40 ten seconds after it. A tsnet host held 32.7 and 32.8 MiB
        idle and 36.3 and 36.6 during the stream.
*   **The pipeline passed.**
