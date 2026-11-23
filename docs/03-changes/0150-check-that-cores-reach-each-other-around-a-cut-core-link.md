# Check that cores reach each other around a cut core link

*   Status: implemented
*   Date: 2026-11-20
*   ADRs: [ADR-0046](/docs/01-adrs/0046-carry-core-beacons-across-cores.md)

[TOC]

## Summary

This proposal hardens
[ADR-0046](/docs/01-adrs/0046-carry-core-beacons-across-cores.md). One of its
promises has no lab: "a failed core link leaves its two cores connected
while another chain stands". This proposal adds that lab, in CI. No
production code changes.

Today:

*   **The core line checks reach across a chain of cores**
    ([coreline_test.go](/internal/testnetwork/coreline_test.go)): three
    cores in a line, whose ends reach each other only through the middle.
*   **Nothing checks the fallback when a core link fails** while another
    chain of cores connects its two ends.

This proposal adds:

*   **A ring of three cores, each pair linked.** The lab cuts one core link
    and checks that its two cores reach each other across the third.

## Motivation

### Goals

Once the fabric cuts two linked cores apart, while a third core links to
both, each of the two:

*   holds a core segment of the other's that crosses the third, originated
    since the cut;
*   composes its path to the other across the third;
*   reaches the other.

### Non-goals

*   **The cut link's return.** Once the cut heals, the topology chooses the
    links again, as it does for any link.
*   **Nodes under the cut cores.** The core line already checks a node under
    a core reaching across other cores.

## Design

### The lab

`TestCoresReachAroundACutCoreLink`, in CI, on the fabric.

*   **The cores.** The founder A, the core B onboarded through it, and the
    core C onboarded through B.
*   **The links.** Every pair of the three lies 10 ms apart one way, so a
    link between two cores beats the route across the third, and the
    topology links each pair.
*   **The cut.** Once each core holds both its links established and active,
    the fabric cuts A and B apart.
*   **The checks:**
    *   B holds a core segment [A, C, B] originated since the cut, and A
        holds one [B, C, A];
    *   each composes its path to the other across C;
    *   each reaches the other.

### Packages touched

| Package                | Change        |
| :--------------------- | :------------ |
| `internal/testnetwork` | The core ring |

## Alternatives

No separate alternatives section was recorded prior to the Change 0163 schema migration.

## Verification

### Test plan

*   **The lab, repeated.** It passes 20 runs of 20, and two under the race
    detector.
*   **Against a build whose cores propagate nothing to the cores they link
    to** (ADR-0046, decision 1, undone), it fails waiting for B's core
    segment across C.
*   **The pipeline.**

### Implementation history

*   **The code:** the lab, in
    [corering_test.go](/internal/testnetwork/corering_test.go).
*   **The lab, repeated.** It passed 20 runs of 20, and two under the race
    detector.
*   **Against a build whose cores propagate nothing to the cores they link
    to,** it fails waiting for B's core segment across C.
*   **The pipeline passed.**
