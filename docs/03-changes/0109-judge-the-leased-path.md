# Judge the leased path

*   Status: implemented
*   Date: 2026-11-04
*   ADRs: [ADR-0025](/docs/01-adrs/0025-judge-network-behavior-by-the-paths-it-serves.md), [ADR-0035](/docs/01-adrs/0035-choose-paths-by-measured-health.md)

[TOC]

## Summary

This proposal implements
[ADR-0035](/docs/01-adrs/0035-choose-paths-by-measured-health.md)'s decision 9:
the chosen path the labs grade under
[ADR-0025](/docs/01-adrs/0025-judge-network-behavior-by-the-paths-it-serves.md)
is the path the source's lease of the destination holds, the path its
traffic rides. With it every decision of ADR-0035 has landed but near-best
spreading, and the record is accepted.

Today:

*   **The labs grade picks.** The behavior labs read each ordered pair's
    chosen path with `Choose`
    ([assess_test.go](/internal/testnetwork/behavior/assess_test.go)),
    which ranks the candidates at each read and keeps nothing. The NAT
    founder-down benchmark reads its pairs the same way
    ([nat_test.go](/internal/testnetwork/behavior/nat_test.go)).
*   **Traffic rides leases**
    ([proposal 0106](/docs/03-changes/0106-lease-each-peers-path.md)). A
    lease keeps its path while the path serves, and moves when it is
    ejected or once a healthy path costs less beyond the band for five
    seconds. A pick and a lease differ after a change: a pick follows the
    rank at once, and a lease only on that evidence.
*   **A lease measures its standby, not its challenger.** Its requests name
    the leased path, the best path sharing no link with it as the standby,
    a suspect, and a half-open path
    ([health.go](/pkg/libs/scion/health.go)). A cheaper path that shares a
    link with the leased one is never measured, so the lease never moves to
    it.

## Motivation

### Goals

*   The labs grade what traffic rides: each pair's leased path, for reach
    and for cost alike.
*   A lab's read uses the lease as a send does, so the lease is measured as
    one in use.

### Non-goals

*   The grading itself: ADR-0025's reference, penalty, and measures stay.
*   The paths lab, which reads both the pick and the lease
    ([paths_test.go](/internal/testnetwork/paths_test.go)).
*   Near-best spreading, which waits for a caller with several flows to
    one destination and for the decision on load that ADR-0035 defers.

## Design

*   **Every read is a lease's.** For each ordered pair, a lab reads the
    source's lease of the destination as a send does, waiting on the
    destination's lookup while nothing composes, within the lookup budget as
    today
    ([assess_test.go](/internal/testnetwork/behavior/assess_test.go),
    [nat_test.go](/internal/testnetwork/behavior/nat_test.go)).
*   **A lease names the segments its path joins**
    ([lease.go](/pkg/libs/scion/lease.go)), as `Choose`'s candidate does,
    so the labs count the segments the chosen paths join, which ADR-0025
    asks of the path layer.
*   **A lease measures the path it would move to**
    ([health.go](/pkg/libs/scion/health.go)). When the best path besides
    the one in use ranks above it and is not the disjoint standby, the
    requests name it standby too, so it is measured, and taken once it is
    healthy and cheaper beyond the band. A pick ranks first among its
    candidates, so it names no more than before.
*   **ADR-0035 is accepted.**

### Packages touched

| Package | Change |
| :-- | :-- |
| `pkg/libs/scion` | `Leased.Segments`; a lease's challenger is requested |
| `internal/testnetwork/behavior` | Reads each pair's lease |

### Compatibility

Nothing on the wire changes.

## Alternatives

No separate alternatives section was recorded prior to the Change 0163 schema migration.

## Verification

### Test plan

*   **The requests.** A lease whose best challenger shares a link with it
    requests the challenger standby beside the disjoint standby; a pick
    requests no more than before.
*   **The behavior labs** pass, reading leases.
*   **The benchmarks.** The regions settled, regions cut, and stranded cut
    benchmarks run against the commit before; what the leases' evidence
    changes in their numbers is recorded in the implementation history.

### Implementation history

*   Landed as planned. In runs on one machine against the commit before,
    the regions network recovered from its cut in 10 seconds in 6 runs of
    6, against 5 of 6. After the cut its leases cost 1.00 to 1.03 times the
    best paths over the formed links on average, the picks 1.00, and the
    costliest pair up to 1.68 times, the picks' up to 1.03: those leases
    hold paths whose measured round trips lie within the band of the best's,
    a fifth of some 200 milliseconds to the far region, while the grading
    charges the transits the band does not see. Without the challenger's
    requests the costliest pair reached 1.36 times, within the same spread.
    The stranded network recovered from its cut in 10 seconds in three runs
    of three, and the NAT network's survivors reached each other over their
    leases in every read after the founder failed.
*   ADR-0035 is accepted with near-best spreading unbuilt: no caller holds
    several flows to one destination, and spreading them blindly, without
    the load evidence the record defers, would split them onto paths that
    may share a bottleneck.
