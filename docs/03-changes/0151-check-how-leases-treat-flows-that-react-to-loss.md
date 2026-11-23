# Check how leases treat flows that react to loss

*   Status: implemented
*   Date: 2026-11-20
*   ADRs: [ADR-0035](/docs/01-adrs/0035-choose-paths-by-measured-health.md), [ADR-0047](/docs/01-adrs/0047-move-leases-on-the-traffic-their-sources-hold-back.md)

[TOC]

## Summary

This proposal hardens
[ADR-0047](/docs/01-adrs/0047-move-leases-on-the-traffic-their-sources-hold-back.md).
Two of its promises have no lab:

*   A source holds back little of the traffic of one elastic flow that fills
    its path, so the held signal leaves that path's lease alone.
*   The held line sits above the loss a transport that ignores loss keeps
    by itself.

This proposal adds lab senders that react to loss as Reno and BBR's first
version do, two CI labs, and a benchmark. No production code changes.

Today:

*   **The labs' flows ignore loss** ([flow.go](/internal/testnetwork/flow.go)).
    A flow offers datagrams at a fixed mean rate, whatever arrives.
*   **Only the hub benchmarks exercise a lease leaving a path its traffic
    overflows,** and only with such flows.

This proposal adds:

*   **Elastic flows.** The receiver acknowledges every datagram, and the
    sender keeps within the window or the pace its congestion control sets:
    Reno, or a model of BBR's first version.
*   **Two CI labs** on two branches from the core A to D, one through B and
    one through C, slower:
    *   Flows that ignore loss, grown to twice B's uplink, leave B's path for
        C's, which has no line.
    *   A's rate never holds back a Reno flow that fills the uplink of
        whichever branch it takes, B's or C's.
*   **A benchmark** of five loads on the same lined branches: one Reno flow,
    sixteen, one BBR flow, four, and one BBR flow over a long round trip.
    For each, it reports what the flows carry and lose, and what A's lease
    and A's held traffic do.

## Motivation

### Goals

*   **The overflowing flows (CI).** Flows that ignore loss, grown to twice
    B's uplink, move A's lease to D off B's path for running hot within two
    minutes of the last one joining. The load grows past the path rather
    than starts past it: before ADR-0047, a load's start read hot by its
    marks while the source's rate made its first cuts, so a load that starts
    past its path moves the lease on either build.
*   **The Reno flow (CI).** For a minute once it settles, A's rate holds back
    none of a Reno flow's traffic, A's lease leaves no path for running hot,
    and the flow carries more than half an uplink.
*   **The benchmark.** Per load: the share of the flows' datagrams lost,
    the seconds A held its traffic back, and A's lease's moves. These are
    the data to set against the held line.

### Non-goals

*   **Whole transports.** The senders retransmit nothing, and the BBR model
    leaves out the probe of the round trip's floor. They model what the held
    test reads: how much of what a transport offers it loses, and how it
    reacts.
*   **Hosts' traffic through the WireGuard gateway.** The flows ride the
    nodes' own sockets, as the labs' flows do.
*   **The price of a path a flow fills.** A Reno flow fills the line beyond
    the brake, where the probes wait: a link's brake releases after a second
    in which its rate held no data back, which a Reno flow gives it after
    each halving. Where the line's wait outprices the other branch, the
    lease moves on price
    ([ADR-0035](/docs/01-adrs/0035-choose-paths-by-measured-health.md)). The
    labs check the held signal; the benchmark counts the moves.

## Design

### The elastic flow

`StartElasticFlow`, in [elastic.go](/internal/testnetwork/elastic.go), starts
a flow of fixed-size datagrams between two nodes' sockets.

*   **The wire.** Each datagram leads with its sequence and its send time.
    The receiver answers each with those 16 bytes, over the path it came
    by.
*   **Loss.** The sender takes a datagram as lost once one sent more than a
    quarter of the least round trip after it is acknowledged, as RACK does.
    The fabric delivers datagrams sent at one instant in any order, which a
    count of later acknowledgments would read as loss. It takes every
    datagram in flight as lost once the oldest of them was sent, and the
    latest acknowledgment came, more than twice the smoothed round trip
    ago, and at least 200 ms.
*   **The receiver's window.** At most 128 datagrams are in flight, which
    bounds a flow on a path with no line.
*   **Reno.**
    *   The window starts at ten datagrams.
    *   It grows by one each acknowledgment below the threshold, and by one
        each round trip above it.
    *   The first loss among datagrams sent since the last recovery halves
        it, to at least two, and starts a recovery.
    *   A timeout shuts it to one.
*   **BBR's first version, modeled.**
    *   **Pace.** It paces at the highest delivery rate of the last ten
        round trips.
    *   **Startup.** It starts at a gain of 2/ln 2 until three round trips
        fail to grow the rate by a quarter, then drains to a
        bandwidth-delay product.
    *   **Probing.** It cycles gains of 1.25, 0.75, and six of one, a phase
        each least round trip, starting in a phase of one drawn at random.
    *   **Window.** It keeps within twice the bandwidth-delay product.
    *   **Policer.** Two intervals of at least four round trips, each
        losing more than 50/256 of its datagrams, at rates within an eighth
        of each other, have it pace at their mean for 48 round trips. This
        is the first version's `bbr_lt_loss_thresh` in Linux.
*   **What it counts.** Over a window: the datagrams sent, those
    acknowledged, those taken as lost, and the bytes acknowledged.

### The two branches

The traffic-moves lab's network becomes `bootTwoBranches`, which takes the
legs' one-way delays. It boots A, B, C, and D, linked A–B–D and A–C–D, and
waits for A to reach D through B. The traffic-moves lab calls it with its
5 ms and 20 ms legs, as before.

### The labs

Both run on the two branches, with legs of 5 ms through B and 20 ms through
C, and B behind an uplink at the flow labs' 2 Mbit/s.

*   **`TestOverflowingFlowsLeaveTheirPath`:** flows of `StartFlow`, each a
    quarter of B's uplink, with no line on C. Three start at once, under
    the uplink, and one more joins every 30 seconds until the lease leaves
    B, eight at most, twice B's uplink. By two minutes after the last joins,
    A's lease to D has left B's path for running hot.
*   **`TestElasticFlowIsNotHeldBack`:** a Reno flow, with C behind an uplink
    like B's, watched for a minute once it has settled for 30 seconds. A's
    rate never holds its traffic back, A's lease leaves no path for running
    hot, and the flow carries more than half an uplink.

The two labs together take about 90 seconds under the race detector, for
the package's race run of two passes to keep within its 20 minutes.

### The benchmark

`TestBenchElasticFlows` runs each load on fresh branches, B and C each
behind an uplink:

*   one Reno flow, and sixteen;
*   one BBR flow, and four;
*   one BBR flow with legs of 50 ms through B and 100 ms through C.

Once the load has settled for 30 seconds, the benchmark watches it for two
minutes. It reports:

*   the bits a second the flows carried;
*   the share of their datagrams lost;
*   the seconds A held its traffic to D back;
*   the seconds A's lease crossed C's link;
*   the lease's moves, and those for running hot.

### Packages touched

| Package                | Change                                                       |
| :--------------------- | :----------------------------------------------------------- |
| `internal/testnetwork` | The elastic flows, the two branches, the labs, the benchmark |

## Alternatives

No separate alternatives section was recorded prior to the Change 0163 schema migration.

## Verification

### Test plan

*   **The labs, repeated.** Each passes 20 runs of 20, and two under the
    race detector.
*   **Against a build whose lease ignores its source's held traffic,** the
    overflowing flows' lab fails: the lease stays on B.
*   **Against `0e3d41d`,** before ADR-0047, it fails in most runs.
*   **The traffic-moves lab** passes as before on the factored branches.
*   **The benchmark,** five runs of each load.
*   **The pipeline.**

### Implementation history

*   **The code:** the elastic flows, in
    [elastic.go](/internal/testnetwork/elastic.go); the labs and the
    benchmark, in [elastic_test.go](/internal/testnetwork/elastic_test.go);
    `bootTwoBranches`, in [brake_test.go](/internal/testnetwork/brake_test.go).
*   **The labs, repeated.** Each passed 20 runs of 20, and two under the race
    detector, where the overflowing flows' lab took 31 seconds and the Reno
    lab 55. The traffic-moves lab and its benchmark passed three runs each.
*   **Mutations.** Against a build whose lease ignores its source's held
    traffic, the overflowing flows' lab failed 8 runs of 8. Against
    `0e3d41d`, it failed 6 of 8; in the other two, the load's first step past
    B's uplink read hot by its marks.
*   **The benchmark,** five runs of each load:
    *   One Reno flow lost 0.7% of its datagrams, and A held none of its
        traffic back. The lease left B once in every run, on price: the flow
        keeps a standing queue in the uplink beyond the brake, which releases
        within seconds of each cut, and the probes wait in that queue.
        Watched for ten minutes, the lease moved three times, before ADR-0047
        as after.
    *   Sixteen Reno flows lost 21.7%, from 18.7 to 25.5: at windows of one or
        two datagrams, they back off no further. A held their traffic back
        for up to 12 seconds, and the lease left B for running hot in three
        runs of five.
    *   One BBR flow lost 2.8%, four lost 9.5%, and one over the long legs
        5.8%. A held none of their traffic back, and the lease never moved.
*   **The pipeline passed.**
