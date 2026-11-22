# Keep only a lease's own candidate

This proposal grounds on
[ADR-0035](/docs/adrs/0035-choose-paths-by-measured-health.md), under which
a flow holds a lease on a path per destination while the path serves. It
narrows what a lease keeps between evaluations to the candidate it leases:
today the lease points into its last evaluation's whole enumeration, which
[proposal 0156](/docs/proposals/0156-benchmark-a-nodes-memory.md)'s
benchmark reads as the paths part under traffic. No wire format, stored
state, or run argument changes.

[TOC]

## Summary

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

## Proposal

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

## Test plan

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
