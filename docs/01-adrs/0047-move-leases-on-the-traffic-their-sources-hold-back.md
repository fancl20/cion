# Move Leases on the Traffic Their Sources Hold Back

*   Status: retired
*   Date: 2026-11-19
*   Intents: [product](/docs/00-intent/product.md)

[TOC]

## Context and problem statement

[ADR-0043](/docs/01-adrs/0043-grow-capacity-between-nodes-under-load.md) reacts
to load in three stages, each slower than the one before, each acting on what
the faster ones could not settle (decision 4).

*   **The fast stage.** Each source paces its traffic to a destination by
    the marks its probes' replies bring back. A marked answer cuts the rate
    to 1 − α/2 of itself, where α is the average share of marked answers. A
    clean answer lets the rate climb 1/256 every 100 ms until the next answer
    ([ecn.go](/pkg/libs/scion/ecn.go)).
*   **The medium stage.** A lease on a hot path moves to the best healthy
    path that is not hot.
    [Proposal 0137](/docs/03-changes/0137-brake-each-link-mark-what-returns-and-move-off-hot-paths.md)
    reads a path hot when its probes' answers of the last thirty seconds came
    back marked more than half the time, at 80% confidence. It also reads a
    lease's own path hot when the traffic its destination sends back came
    marked that often.

The medium stage reads the very signal the fast stage regulates:

*   **The marks settle at the fast stage's own level.** A source's rate
    holds steady where its cuts balance its climbs. With one answer per
    five-second heartbeat, that is about 0.44 of its answers marked, however
    far the load overflows the path; the sources drop the excess instead.
    *   Against one braked queue, the sources' answers read 0.39 marked at
        1.4 times the queue's rate, and 0.41 at both 2 and 4 times.
    *   Meanwhile they delivered 70%, 49%, and 24% of their demand.
*   **The medium stage reacts to the fast stage's start, then never again.**
    A path reads hot only before the sources' rates have cut, because α
    starts at zero and the first cuts are a few percent each. The hub lab
    under steady load shows the result (`TestBenchHubLoaded`, 40 runs):
    *   In every run, the hub's paths read hot within the first 18 to 46
        seconds of the load. The transit leases mostly left together, often
        for another path through the hub.
    *   From then on, the hub's paths read about 40% marked, and hot in 0.2
        to 0.3% of evaluations.
    *   A run delivered 0.53 to 0.65 of its transit when no transit lease
        ended off the hub, and 0.78 to 0.93 when one did. Which happened
        depended on where the first minute left the leases.
*   **The probes do not see the wait.** Probes are control traffic, which
    skips the brake's queue. Under load the hub path was priced at 38 to 40
    ms, against 40 ms for its alternatives, while transit data took 68 to 96
    ms one way. So price could not move a lease either
    ([ADR-0035](/docs/01-adrs/0035-choose-paths-by-measured-health.md)).

Where the fast stage holds a load the path cannot carry, the overload shows
in the fast stage's output: the share of its traffic each source drops.

How should the medium stage tell a path its load overflows from one the fast
stage settles?

## Decision drivers

*   **Each stage reads what the faster ones leave.** The medium stage acts
    on the load the fast stage holds back. It does not act while the fast
    stage starts, nor on a load the fast stage settles (ADR-0043).
*   **Every transport.** The hosts' traffic crosses the mesh in three forms:
    *   UDP that ignores loss;
    *   TCP that backs off on loss, such as CUBIC, Reno, and BBR's later
        versions past 2%;
    *   TCP that does not back off until the loss looks like a policer's,
        such as BBR's first version, past about a fifth.

    A path that one elastic flow fills reads as full as one that an
    overload floods. Moving the lease helps only the second.
*   **Measured, not declared.** Nothing new goes on the wire; a node reads
    its own traffic.
*   **Stable.** A lease does not return to a path the moment it cools, when
    it cooled only because the lease left it.
*   **Few moving parts.**

## Considered options

*   **Marks over a lower line:** a path is hot when its probes' answers come
    back marked more than a quarter of the time, under the fast stage's
    level.
*   **Probes that wait with data:** the probes queue in the brake's data
    queue, so a path's price rises with the wait its data meets, and leases
    move by price (ADR-0035).
*   **The traffic its source holds back:** a lease reads its own path hot
    while its source's rate drops more than a quarter of the writes to the
    destination.

## Decision outcome

Chosen option: **the traffic its source holds back**, realized as follows:

1.  **A lease's own path is hot while its source holds the traffic back.**
    That is, while the destination's rate dropped more than a quarter of the
    writes to the destination within ten seconds, at 80% confidence.
    *   The share sits above the loss that loss-tolerant transports keep by
        themselves: BBR's first version keeps it under a fifth before it
        reads it as a policer's. So a path that one flow fills keeps its
        lease.
    *   The share is also the overload the medium stage tolerates: a load a
        third beyond what the path carries.
    *   The lease's probes' marks no longer heat its own path, and neither
        does the traffic coming back.
2.  **Other paths read hot as before:** by their probes' marks, more than
    half the time.
3.  **A lease takes back a path it left for running hot only after a bar of
    five minutes.** That is the horizon in which a link change plays out in
    every node's segments, so a link the load buys serves before the lease
    retakes the path. The path cools as its leases leave it, and a lease
    that came back at once would heat it again.
4.  **A lease's move restarts its destination's rate.** The rate, and the
    drops that heat the path, were the old path's. The average share of
    marked answers stays, so a loaded new path cuts at once.
5.  **The benchmarks judge it:** the hub lab under steady load and after
    its uplink's rate falls, against today's network.

This narrows ADR-0043 in two places:

*   **Decision 4:** a lease leaves the path it holds while its source's rate
    holds the traffic back, and returns to a path it left for running hot
    only after the bar.
*   **Decision 3:** the sockets no longer count the marks on the traffic
    that comes back; the probes' replies carry the marks to the rates.

### Positive consequences

*   **The medium stage acts on what the fast stage holds back, and only once
    it does.** In a prototype of the hub lab, every run delivered 0.93 to
    0.97 of its transit, against 0.53 to 0.93 today. The leases moved 10.2
    times per ten minutes of load, against 8.4 today.
*   **A path that one elastic flow fills keeps its lease:** its source drops
    little.
*   **Leases whose sources drop little stay put.** The hub's own lease is one
    of them, and no path off its uplink could serve it.
*   **No new signal:** the rate the marks set decides, and a node counts its
    own writes.

### Negative consequences

*   **An overload under a third stays where it is,** its sources dropping up
    to a quarter of their traffic.
*   **A transport that holds more loss by itself than the line moves its
    lease to paths that serve it no better.** The bar bounds how often.
*   **A lease takes back a path it left only after the bar,** however cool
    that path is: up to five minutes on a dearer path.
*   **The leases crossing one overloaded node still leave it together,** and
    the bar holds them off together. In the prototype, all three transit
    leases left the hub within two minutes in half the runs, and they spent
    45% of the load on it, though it could carry two of the three.
*   **A restarted rate sends the whole load onto the new path.** Where that
    path is loaded too, its brake takes the strain until the marks set the
    rate again.

## Pros and cons of the options

### Marks over a lower line

*   Good, because it changes a constant, and in the hub lab no run fell low.
*   Bad, because the line depends on the fast stage's constants: the
    heartbeat, the climb, and the gain set the level it must stay under.
*   Bad, because a path that one elastic flow fills reads as hot as one that
    an overload floods, so that flow's lease moves from path to path.
*   Bad, because measured without a bar, the leases that left a path came
    back once it cooled, a median of 30 seconds later. That made 51 moves
    per ten minutes of load.

### Probes that wait with data

*   Good, because leases move by the round trips their data meets, as
    ADR-0035 has them.
*   Bad, because control traffic stops going first through the brake, which
    ADR-0043 chose, and a probe trimmed with data counts as lost.
*   Bad, because prices driven by the load swing as the leases move, unless
    damped.

### The traffic its source holds back

*   Good, because it reads the fast stage's output, which grows with the
    overload where the marks do not.
*   Good, because it tells a flooded path from a filled one by how much of
    its traffic the source drops.
*   Bad, because the line is the overload the medium stage tolerates: a
    smaller one stays.
*   Bad, because it reads the lease's own path alone; other paths still
    read their marks.
