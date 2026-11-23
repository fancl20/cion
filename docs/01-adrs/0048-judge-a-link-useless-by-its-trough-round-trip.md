# Judge a Link Useless by Its Trough Round Trip

*   Status: retired
*   Date: 2026-11-21
*   Intents: [product](/docs/00-intent/product.md)

[TOC]

## Context and problem statement

[ADR-0043](/docs/01-adrs/0043-grow-capacity-between-nodes-under-load.md)
promises that load alone never removes a link (decision 1). The link policy
keeps that promise through the marks and the throttles. A sample is loaded
when its answer came back marked, or when it left by a link whose rate held
data back. A link whose echoes took a loaded sample within the reading's span
stays (decision 4), and the readings a link retires by take cool samples
alone.

The brake marks only while it holds a link's data back, and it holds data
back only for a queue it reads as standing. It reads the tenth percentile of
its echoes' round trips over four seconds against the least of the last
minute, so a queue that some of those echoes pass empty reads as no load.
An elastic transport, such as Reno or CUBIC, fills a drop-tail queue until it
drops a packet, then halves its window. Where the queue holds less than the
path's bandwidth-delay product, it drains after each loss, and the brake
does not read it as standing. Yet most echoes wait in it.

The useless test weighs the routes that survive without a link against the
link's own round trip, read as
[ADR-0038](/docs/01-adrs/0038-read-round-trips-at-their-80th-percentile-over-five-minutes.md)
reads it (decision 3) and bounded as
[ADR-0040](/docs/01-adrs/0040-decide-from-measured-evidence-in-one-library-and-record-every-change.md)
bounds it (decision 2): the 80th percentile of the link's last thirty cool
samples within fifteen minutes, with its bounds at 95% confidence. The link
is useless once the survivors' upper bound lies at or below the link's lower
bound. A queue that drains as it fills lifts that percentile, so the link
reads as slow as its queue makes it, while the survivors, which carry none of
its traffic, read their own round trips.

A lab measured the result. Two nodes hold a direct link of 80 ms round trip,
beside a route through a third node priced at 108 ms. One Reno flow crosses
the link through a 2 Mbit/s line on the link's own path, with a queue of
50 ms, for fifteen minutes:

*   **Nothing marked the queue** once the flow settled, and its mean wait was
    about 22 ms.
*   **The link's bounds rose from 80 ms to 121 to 125 ms,** past the route
    around it. Over 192 loaded windows of four logged runs, the bounds' lower
    bound stood at or past the route in 117, up to 22 in a row.
*   **The useless test found the link useless in both runs** on today's
    network, and drained it in one. The link was bought back minutes after
    the load.
*   **With a queue of 100 ms,** Reno keeps a queue standing through each
    loss, the brake brakes and marks, and the link stays.

The other decisions that read such a queue read it by design. A lease moves
on its path's price
([ADR-0035](/docs/01-adrs/0035-choose-paths-by-measured-health.md)), and a
promotion reads every probe, so that lasting load proposes a link
(ADR-0043). The cap's eviction weighs a link as the useless test does, but
only while a promotion needs the place.

How should the useless test read a link's round trip, so that a queue the
link's own traffic fills and drains does not retire it?

## Decision drivers

*   **Load alone never removes a link** (ADR-0043), whether or not the brake
    marks it.
*   **A lasting rise still retires a link,** about as soon as today.
*   **The drain reads a queue as the brake does:** a queue that some echoes
    pass empty is not the link's round trip, as it is not load.
*   **No single sample decides** (ADR-0038).
*   **No new signal:** the decision reads the echoes the selection keeps.

## Considered options

*   **The bounds, as today.**
*   **A load signal read from the echoes:** a link reads loaded while its
    echoes' median over a span stands a line over their least, and its
    readings hold meanwhile.
*   **A line on the drain:** the survivors must beat the link's bounds by
    the line a promotion needs, 4 ms.
*   **The minimum of the link's last ten cool samples,** as BBR estimates a
    path's propagation delay.
*   **The trough:** the 20th percentile of the link's last ten cool samples.

## Decision outcome

Chosen option: **the trough**, realized as follows:

1.  **The useless test weighs a link at its trough.** The trough is the 20th
    percentile, by nearest rank, of the round trips answered among the
    link's last ten cool samples within fifteen minutes, divided by their
    delivery rate: the second shortest of six to ten answered, the shortest
    of five or fewer.
    *   Ten is a third of the thirty the bounds read: a lasting rise moves
        the trough at the ninth slow sample, about when it moves the bounds'
        lower bound, at the eleventh.
    *   Two round trips in ten through the drained queue hold the trough.
    *   One short round trip among six or more does not lower it.
2.  **The trough is taken at its value.** The link is useless once the
    survivors' upper bound lies at or below its trough, and useful once
    their lower bound lies above it. The survivors' bounds carry the
    comparison's confidence; the trough errs low, toward keeping the link.
3.  **The retirement hold waits on the trough** and the survivors, with
    fresh samples of both, and the record weighs the trough as the link's
    side.
4.  **Everything else reads as before.** A link whose echoes took a loaded
    sample within the reading's span stays. The tiers, promotions, the cap's
    eviction, the declared delays, and the directory reports read the
    reading and its bounds, and the useless test's other comparisons weigh
    routes alone.

This narrows ADR-0038's decision 3, so that the useless test takes the
link's trough rather than its reading. It narrows ADR-0040's decision 2 for
that comparison, which weighs the survivors' bounds against the trough's
value. It realizes ADR-0043's decision 1 for a queue the marks miss.

### Positive consequences

*   **A queue that drains as it fills no longer retires its link.** In the
    lab's logged runs, the trough stood at or past the route in 7 of 192
    loaded windows, never more than 3 in a row, where the bounds' lower bound
    stood there in 117, up to 22 in a row. The link drained in 1 run of 8.
*   **A lasting rise still retires a link.** It announces the retirement at
    the ninth slow sample, against the eleventh today.
*   **The drain and the brake agree** on a queue that some echoes pass empty:
    neither counts it.
*   **No single low round trip keeps a link** once six of its last ten
    answer.
*   **Nothing new** is signaled, stored, or configured.

### Negative consequences

*   **A queue every echo meets for minutes still retires a link.** In the
    lab's one drain, every echo found the queue 27 ms deep or more for about
    three minutes. The trough read 113 to 117 ms for three windows in a row,
    against the route's 108 ms, and the link drained; it was bought back 3
    minutes after the load. The minimum read 108.03 to 108.10 ms over the
    same windows and would have drained it too. Only a load signal tells such
    a queue from a slower link.
*   **Instability costs less in the useless test.** A link whose round trips
    vary keeps its place until the routes around it beat its low round
    trips, and the comparison is uneven: the link reads its trough, the
    survivors their 80th percentile. In the behavior benchmarks, run with the
    minimum, which the trough equals on their steady links, the networks kept
    as many links as today.
*   **A lasting rise retires a link about a window sooner,** as the trough
    reads fewer samples than the bounds.
*   **Readings and declared delays still rise** under such a queue: the
    beacons declare it, and the tiers and promotions read it.
*   **At the cap, eviction still weighs a link's bounds,** so a link such a
    queue lifts can yield its place to a candidate.
*   **A link with five answered samples or fewer in its last ten reads its
    shortest,** so one low round trip decides there.

## Pros and cons of the options

### The bounds, as today

*   Good, because both sides read one statistic over one span, as ADR-0040
    has it.
*   Bad, because a queue that drains as it fills lifts the 80th percentile,
    so a link reads as slow as its own traffic's queue makes it, and the
    survivors, which carry none of that traffic, beat it.

### A load signal read from the echoes

*   Good, because the readings and the declared delays would hold too, while
    the signal stands.
*   Bad, because its line decides what it guards. Over thirty seconds at
    30 ms, it missed the lab's queue, and the link still drained in both
    runs. Over four seconds at 15 ms, it caught the queue, but read 10 ms of
    jitter as load in every run of the jitter lab: from round trips alone, a
    queue that drains as it fills and heavy jitter read alike.

### A line on the drain

*   Good, because a drain would need a margin, as a promotion does.
*   Bad, because the queue lifts the bounds by more than the line: in the
    lab's logged runs, the bounds' lower bound stood 4 ms or more past the
    route in 99 of 192 loaded windows, up to 22 in a row.
*   Bad, because a link up to the line slower than its routes would stay.

### The minimum of the link's last ten cool samples

*   Good, because it reads propagation delay, blind to a queue that drains:
    in the lab, it announced no retirement in 4 runs, and it stood at or past
    the route in 3 of 138 logged windows.
*   Bad, because a single low round trip sets it, against ADR-0038's first
    driver.
*   Bad, because a queue every echo meets lifts it too: in the run the trough
    drained, the minimum would have drained the link as well.

### The trough

*   Good, because a queue that some echoes pass empty leaves it, as the
    brake leaves it, while a lasting rise moves it within the samples the
    bounds' lower bound needs.
*   Good, because no single round trip sets it once six of the ten answer.
*   Bad, because a queue every echo meets for minutes still lifts it, and in
    the lab it announced a retirement in 3 runs of 8, against none in 4 for
    the minimum.
*   Bad, because the comparison is uneven: the survivors read their 80th
    percentile.
