# Keep only a lease's own candidate

*   Status: implemented
*   Date: 2026-11-22
*   ADRs: [ADR-0035](/docs/01-adrs/0035-choose-paths-by-measured-health.md)

[TOC]
## Summary

This proposal grounds on
[ADR-0035](/docs/01-adrs/0035-choose-paths-by-measured-health.md), under which
a flow holds a lease on a path per destination while the path serves. It
narrows what a lease keeps between evaluations to the candidate it leases:
today the lease points into its last evaluation's whole enumeration, which
[proposal 0156](/docs/03-changes/0156-benchmark-a-nodes-memory.md)'s
benchmark reads as the paths part under traffic. No wire format, stored
state, or run argument changes.

Today:

*   **A lease points into its enumeration.** Each evaluation composes the
    destination's candidates into one array, and the lease keeps a pointer
    to the candidate it chose. The pointer keeps the whole array alive until
    the next evaluation, and with it every candidate's path, link lists, and
    segments: about 2.3 KiB a candidate.
*   **Leases outlive their traffic.** A lease drops at a later lease
    request, once nothing read it for ten minutes.
*   **The cost shows under traffic.** With a flow from every node to every
    other, the paths part rose from about 0.1 MiB per node to 0.13 to 0.17
    in stranded and to 2.4 to 3.5 in ring, where a destination composes 140
    to 186 candidates.

This proposal:

*   **Has a lease keep a copy of its candidate,** so that the enumeration
    goes once the evaluation is done with it.

## Motivation

### Goals

*   **A lease holds one candidate,** not its destination's enumeration.
*   **The paths part under the benchmark's mesh flows falls** to near its
    settled value.

### Non-goals

*   **What a lease decides.** It evaluates, keeps, and moves as today: the
    copy carries every fact the evaluation read.
*   **When a lease drops.** An idle lease still lasts until a lease request
    ten minutes after its last read.
*   **The requests.** The path requests keep the paths and the crossed
    links of the candidates they name for measurement, five at most per
    destination, as today.

## Design

[lease.go](/pkg/libs/scion/lease.go)'s `evaluate` copies the candidate it
leaves the lease on, once its move is decided and recorded, and the lease
keeps the copy. A candidate's path, link lists, and segment list are its
own allocations, so the copy holds the leased path alone, and the
enumeration's array and its other candidates become garbage once the
evaluation and the path requests it updates are done with them. The
bootstrap route, which the provider builds apart from any enumeration, is
kept as built.

### Packages touched

| Package          | Change               |
| :--------------- | :------------------- |
| `pkg/libs/scion` | A lease keeps a copy |

## Alternatives

No separate alternatives section was recorded prior to the Change 0163 schema migration.

## Verification

### Test plan

*   **A lease lets its enumeration go:** over many candidates, a lease
    that evaluated holds less than a quarter of what the enumeration itself
    holds, read from the heap two collections leave.
*   **The lease tests** pass unchanged.
*   **The labs:** the race suite and the behavior labs pass.
*   **The benchmark:** `TestBenchMemory` on proposal 0159's tree and twice
    with the change: the paths part under the mesh flows falls toward its
    settled value, in ring by 2 to 3 MiB per node.
*   **Mutations:** the lease keeping the enumeration's candidate.
*   **The pipeline.**

### Implementation history

*   **The code:** the copy in [lease.go](/pkg/libs/scion/lease.go)'s
    `evaluate`, and `TestLeaseLetsItsEnumerationGo` in
    [lease_test.go](/pkg/libs/scion/lease_test.go). Over 64 candidates, an
    evaluated lease held 1.5 to 7.0 KiB, and the enumeration itself 74 to
    85 KiB.
*   **Mutations:** 1 of 1 killed: the lease keeping the enumeration's
    candidate, which then held 73 KiB.
*   **The benchmark,** `TestBenchMemory` on proposal 0159's tree, `2a9a1a0`,
    and twice with the change, in MiB per node under the mesh flows:

    | Network  | Heap, before | Heap, after | Paths, before | Paths, after | Control, before | Control, after |
    | :------- | :----------- | :---------- | :------------ | :----------- | :-------------- | :------------- |
    | stranded | 4.37, 4.39   | 4.28, 4.42  | 0.13, 0.17    | 0.09, 0.09   | 0.42, 0.35      | 0.31, 0.25     |
    | metros   | 6.58, 5.96   | 5.05, 5.17  | 0.97, 0.75    | 0.17, 0.14   | 0.82, 0.82      | 0.48, 0.47     |
    | regions  | 7.70, 8.46   | 6.39, 6.51  | 1.07, 1.71    | 0.14, 0.11   | 0.93, 1.08      | 0.61, 0.62     |
    | ring     | 11.94, 10.78 | 7.58, 7.58  | 3.47, 2.44    | 0.19, 0.15   | 1.97, 1.55      | 0.98, 0.83     |

    *   Under the flows, a node's heap now reads at most 0.41 MiB above its
        settled value in every network.
    *   The control part fell with the paths part: the candidates held the
        segments their lookups decoded, which the heap counts as the control
        plane's.
    *   The live heap between collections fell with them: under the flows in
        ring from 11.9 and 10.9 MiB on average to 7.8 and 7.7, and over the
        lapse, which the leases outlive by ten minutes or more, from 9.4 and
        8.7 to 7.9 and 8.2.
    *   Settled, every part moved within the runs' spread, and a ring
        destination composed 131 to 192 candidates, against 140 and 186.
*   **The pipeline passed.**
