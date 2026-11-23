# Move leases on the traffic their sources hold back

*   Status: implemented
*   Date: 2026-11-19
*   ADRs: [ADR-0047](/docs/01-adrs/0047-move-leases-on-the-traffic-their-sources-hold-back.md)

[TOC]

## Summary

This proposal implements
[ADR-0047](/docs/01-adrs/0047-move-leases-on-the-traffic-their-sources-hold-back.md):

*   A lease reads its own path hot while its destination's rate drops more
    than a quarter of the writes there within ten seconds.
*   It takes back a path it left for running hot only after five minutes.
*   It restarts the destination's rate as it moves.

No wire message, stored field, or run argument changes.

Today:

*   **A lease reads its own path hot by marks**
    ([lease.go](/pkg/libs/scion/lease.go)): when its probes' answers of the
    last thirty seconds came back marked more than half the time, at 80%
    confidence, or when the datagrams its destination sends back did.
*   **The sockets count the marked datagrams each destination sends**
    ([conn.go](/pkg/libs/scion/conn.go); [ecn.go](/pkg/libs/scion/ecn.go)).
*   **A lease that left a path for running hot takes it back by price** as
    soon as the path reads cool.
*   **A destination's rate outlives a lease's move:** a rate learned on one
    path paces the traffic on the next.

This proposal changes:

*   **The ECN state counts each destination's writes and the writes its rate
    drops,** per tick over the last ten seconds, and reports whether the
    rate holds the traffic back.
*   **A lease reads its own path hot while the rate holds its traffic
    back,** and nothing else heats that path.
*   **A path a lease left for running hot reads hot to that lease for
    `LeaseHotBar`,** five minutes.
*   **A lease's move restarts the destination's rate.**
*   **The sockets stop counting the datagrams that arrive.**

## Motivation

### Goals

*   **Unit behavior:**
    *   A lease whose path's probes come back marked keeps that path while
        its source holds nothing back.
    *   A lease leaves a path its source's traffic overflows within
        `LeaseHotHold`, wherever a path that is not hot serves.
    *   A lease takes back a path it left only once `LeaseHotBar` has
        passed.
    *   A move restarts the destination's rate. After a restart, the writes
        run unpaced, and an answer to a probe sent before the restart cuts
        nothing.
*   **In `TestBenchHubLoaded`:**
    *   Every run delivers more than 0.9 of its transit and of its own
        traffic. Today, transit delivery ranges from 0.53 to 0.93.
    *   The leases move at most twice as often as today's 8.4 times per
        load.

### Non-goals

*   **The first minute's herd.** The leases crossing one overloaded node
    still leave it together. A lease that confirmed its path hot on what
    happened during its hold alone could leave on its own.
*   **Other paths' heat.** A path a lease does not hold reads hot by its
    probes' marks, as today. In a prototype, a quarter for those paths
    changed nothing measured.
*   **Per-path rates.** The rate stays per destination, and a move restarts
    it.
*   **The data plane's marks.** Routers still mark what comes back over a
    link, and the probes' replies carry the marks to the rates.
*   **The fast stage's constants:** the gain, the climb, the hold, and the
    floor.

## Design

### The held traffic

`destRate` counts, in the current tick, the writes `admit` is offered and the
writes it drops, beside the bytes it counts for the base. Each closed tick's
counts join a ring of the last `heldTicks` (100).

`ECN.Holds(dst, now)` closes the ticks that ended. It then reports whether
the writes dropped within the current tick and the ring stand above
`heldLine`, a quarter, at `hotConfidence`. It uses the exact binomial
`evidence.Proportion`, as `hotShare` does.

The constants:

*   **`heldSpan`**, ten seconds: two of the prober's heartbeats, so the span
    holds an answer and the drops its cut brings.
*   **`heldLine`**, a quarter: above the loss a transport keeps by itself
    when it ignores loss until the loss looks like a policer's. The first
    version of Linux's BBR reads an interval losing more than 50/256 of its
    packets as policed.

### Restarting the rate

`ECN.Restart(dst, now)`:

*   unsets the destination's rate;
*   forgets its counts;
*   moves its last cut to now, so that an answer to a request sent before
    the restart, a probe of the old path, cuts nothing;
*   keeps α, so a loaded new path cuts at once.

A rate that was set logs its stop, as one that unsets does.

### The lease

`PathProvider` trades `Arrivals` for two hooks, which the node wires from its
ECN state:

*   `Holds(dst, now) bool`;
*   `Restart(dst, now)`.

`evaluate` sets the heat of every candidate composing the leased path to
whether `Holds` reports the destination's traffic held back. Its probes'
marks no longer count. Every candidate in the lease's bars reads hot.

A lease that leaves for running hot bars the path it left until
`LeaseHotBar`, which is `ReadingSpan`. A bar that has lapsed is dropped at
the next evaluation.

`record`, the step every change of a lease's path passes through, restarts
the destination's rate on a move from a path. It does not restart on the
first read.

### What goes

*   `ECN.arrived`, `ECN.Arrivals`, their buckets, and `arrivalBucket`.
*   The read path's count of arrivals: `parseDatagramPacket` no longer
    reports the mark.

### Packages touched

| Package             | Change                                                                       |
| :------------------ | :--------------------------------------------------------------------------- |
| `pkg/libs/scion`    | The held traffic and the restart; a lease's heat, bar, and restart; arrivals go |
| `internal/services` | The provider's hooks wired from the node's ECN state                         |

## Alternatives

No separate alternatives section was recorded prior to the Change 0163 schema migration.

## Verification

### Test plan

*   **The held traffic.** At a set rate of 1 Mbit/s:
    *   a destination offered twice the rate for `heldSpan` holds its
        traffic back;
    *   one offered a fifth over the rate does not, nor one offered the
        rate;
    *   a burst dropped within the current tick counts at once.

    Other spans and states:

    *   the drops past `heldSpan` count no more;
    *   a destination without a rate drops nothing;
    *   a destination never written to holds nothing back.
*   **The restart.**
    *   After a restart, the writes run unpaced and the drops before it
        count no more.
    *   An answer to a request sent before the restart sets no rate.
    *   The first marked answer after the restart sets the rate at
        1 − α/2 of the base, α kept.
*   **The lease.** A lease whose source's traffic is held back, its probes
    answered clean:
    *   stays while every other path is hot;
    *   leaves within `LeaseHotHold` once a path that is not hot serves, and
        restarts the rate once;
    *   takes the path back for no price within `LeaseHotBar`;
    *   returns to it by the band once the bar lapses.

    A lease whose path's probes come back marked keeps that path while its
    source holds nothing back, and restarts nothing.
*   **Mutations.** The bar, the heat of the leased path, the restart, the
    counts, the line, the ring, and the restart's resets, each mutated in
    turn, fail a test.
*   **The hub benchmarks**, against today's network:
    *   `TestBenchHubLoaded`: delivery, delay, moves, and links;
    *   `TestBenchHubRateFalls`: the same across its three phases.
*   **The pipeline.**

### Implementation history

*   **The code:**
    *   [ecn.go](/pkg/libs/scion/ecn.go): the held traffic and the restart.
    *   [lease.go](/pkg/libs/scion/lease.go): the leased path's heat, the
        bar, and the restart in `record`.
    *   [provider.go](/pkg/libs/scion/provider.go): the hooks, wired in
        [controlplane.go](/internal/services/controlplane.go).
    *   [conn.go](/pkg/libs/scion/conn.go): the read path.
    *   The tests, in [ecn_test.go](/pkg/libs/scion/ecn_test.go) and
        [lease_test.go](/pkg/libs/scion/lease_test.go).
    *   The architecture overview's load section follows.
*   **Mutations:** 17 of 17 killed. `Holds` reading the current tick took a
    test of its own: a burst the rate drops counts before its tick closes.
*   **The hub benchmarks,** against `0e3d41d`, the two builds' runs
    interleaved:
    *   **Steady load,** 20 runs each.
        *   Transit delivered 0.926 to 0.970, a mean of 0.945, against 0.524
            to 0.911, a mean of 0.772, with seven of today's runs under 0.7.
        *   The hub's own flow delivered 0.958, against 0.883.
        *   Transit's median one-way delay was 21.5 ms against 46.5, and the
            own flow's 13.6 against 57.3.
        *   The uplink's mean wait was 30.0 ms against 57.9, and it dropped
            0.63% of its packets against 0.65%.
        *   Leases moved 11.9 times a run against 9.3, and the link policy
            promoted 6.7 links against 9.6.
    *   **After the load,** leases moved 0.35 times a run against 2.5. The
        network kept 14.2 links against 17.4: 3.4 passive links the load
        had proposed closed unconfirmed, against 0.2.
    *   **The falling rate,** 8 runs each.
        *   Once the uplink's rate fell, transit delivered 0.964 against
            0.934, and the own flow 0.961 against 0.933.
        *   The uplink waited 27.7 ms against 42.5, and dropped 0.94% of its
            packets against 1.16%.
        *   Leases moved 4.4 times a run against 5.9.
        *   Before the fall and after the rate was restored, both builds
            delivered everything.
*   **The pipeline passed,** except for `TestStrandedRevivalConfirms` and
    `TestJoinDialRetiresRedundantEntry`
    ([provider_test.go](/pkg/modules/topology/impl/measured/provider_test.go)).
    They fail on `0e3d41d` too: both dial from 127.0.0.1:40021, which
    another process on the host held. With the two skipped, their package
    passed twice under the race detector.
