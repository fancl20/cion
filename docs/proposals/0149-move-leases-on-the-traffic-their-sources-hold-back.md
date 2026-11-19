# Move leases on the traffic their sources hold back

This proposal implements
[ADR-0047](/docs/adrs/0047-move-leases-on-the-traffic-their-sources-hold-back.md):

*   A lease reads its own path hot while its destination's rate drops more
    than a quarter of the writes there within ten seconds.
*   It takes back a path it left for running hot only after five minutes.
*   It restarts the destination's rate as it moves.

No wire message, stored field, or run argument changes.

[TOC]

## Summary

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

## Proposal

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

## Test plan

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
