# Declare the Lower of a Link's Reading and Its Trough

*   Status: retired
*   Date: 2026-11-22
*   Intents: [product](/docs/00-intent/product.md)

[TOC]

## Context and problem statement

A node declares each of its links' one-way delay in the beacons it sends:
half the link's reading
([ADR-0038](/docs/01-adrs/0038-read-round-trips-at-their-80th-percentile-over-five-minutes.md),
decision 3), the 80th percentile of its echoes over five minutes. Other
nodes read the declarations where they have not measured: the path library
ranks fresh paths by them
([ADR-0035](/docs/01-adrs/0035-choose-paths-by-measured-health.md)), the
beacon policy ranks beacons by them
([ADR-0036](/docs/01-adrs/0036-select-beacons-per-origin-and-link.md)), and the
topology selection prices a route it has not probed by them. A reading keeps
its last value while load lies within its span, a marked echo or a throttle
of the link its echoes leave by
([ADR-0043](/docs/01-adrs/0043-grow-capacity-between-nodes-under-load.md)), so
a link its own traffic loads declares the delay it had before.

A queue that drains as it fills escapes that hold. The brake marks only a
queue it reads as standing, and an elastic flow drains a queue shorter than
its path's bandwidth-delay product after each loss.
[ADR-0048](/docs/01-adrs/0048-judge-a-link-useless-by-its-trough-round-trip.md)
moved the useless test, and
[ADR-0049](/docs/01-adrs/0049-judge-a-links-place-at-the-cap-by-its-trough-round-trip.md)
the cap's eviction, to the link's trough, the 20th percentile of its last
ten cool samples, which two echoes through the drained queue hold. Both left
the declarations on the reading, and ADR-0048 named the cost: the beacons
declare such a queue.
[Proposal 0154](/docs/03-changes/0154-benchmark-a-link-its-own-traffic-queues.md)'s
benchmark measured it. One Reno flow crosses the joiner's link of 80 ms
round trip to X through a 50 ms queue on the link's path; the brake
throttled the link for 4 seconds in one run of four, and the joiner declared
60 to 63 ms for the 40 ms link.

The trough alone has the opposite gap. Under a brake that cycles, echoes
sent between its throttles wait in the line the node's own traffic fills,
yet count as cool. On the thin uplink's lab, at twice the line, a
declaration of the trough alone rose past the band in 8 runs of 13, to 12 to
58 ms against 10.2 ms unloaded, where the reading's hold keeps it within the
band; under the benchmark's 100 ms queue, which the brake marks, it peaked
at 56 to 63 ms for the 40 ms link in three runs.

How should a link's declaration read its round trip, so that neither queue
declares the link slower than it is?

## Decision drivers

*   **Load alone never moves a declaration** (ADR-0043): a queue the link's
    own traffic fills declares nothing, marked or not.
*   **One worth for a link:** the declarations read the statistics the link
    policy weighs the link by.
*   **A slower link still declares its slowness:** a lasting rise still
    shows, about as soon as today.
*   **No single sample decides** (ADR-0038).
*   **No new signal:** the declaration reads the echoes the selection keeps.

## Considered options

*   **The reading, as today.**
*   **The trough.**
*   **The lower of the reading and the trough.**
*   **The minimum** of the link's last ten cool samples.

## Decision outcome

Chosen option: **the lower of the reading and the trough**, realized as
follows:

1.  **A link declares half the lower of its reading and its trough.** The
    reading is ADR-0038's, kept at its last value while load lies within
    its span; the trough is ADR-0048's, read over the link's cool samples
    whatever load lies within the span.
2.  **A link the window did not read declares nothing,** as today, whatever
    its trough.
3.  **A proposal declares its link at once,** from the candidate's direct
    side, read alike.
4.  **Everything else reads as before.** The tiers, the promotions, and the
    directory reports read the reading and its bounds.

This narrows ADR-0038's decision 3 and ADR-0048's decision 4, so that the
declarations take the lower of the reading and the trough.

### Positive consequences

*   **A queue that drains as it fills lifts a declaration less:** under the
    benchmark's 50 ms queue, the joiner's declarations averaged 44 to 45 ms
    over four runs and peaked at 49 to 56, against 53 to 57 and 59 to 61
    with the reading alone.
*   **The brake's line still declares nothing:** the declaration of the
    braked link stayed within the band in 13 runs of 13 of the thin uplink's
    lab, and at 40.2 ms in every run under the 100 ms queue.
*   **The declarations and the link policy agree** on a queue that some
    echoes pass empty.

### Negative consequences

*   **Steady declarations read lower by a link's spread.** The trough, a
    20th percentile of ten samples, lies below the reading, an 80th
    percentile of five minutes, by the spread of the link's round trips, so
    a link whose round trips vary declares nearer its fastest.
*   **Declarations move sooner,** on the trough's ten samples rather than
    the reading's five minutes.
*   **A queue that holds most echoes still lifts it:** under the 50 ms
    queue, the declarations still peaked at 49 to 56 ms.
*   **A queue every echo meets for minutes lifts both,** as ADR-0048 found
    for the trough: only a load signal tells such a queue from a slower
    link.

## Pros and cons of the options

### The reading, as today

*   Good, because it is steady, and it holds through the brake's throttles.
*   Bad, because a queue the brake does not mark lifts it: 60 to 63 ms
    declared for a 40 ms link.

### The trough

*   Good, because two echoes in ten through a drained queue hold it, and
    the useless test and the eviction weigh it.
*   Bad, because echoes queued between the brake's throttles count as cool
    and lift it: up to 12 to 58 ms declared for a 10.2 ms link in 8 runs of
    13, and 56 to 63 ms for the 40 ms link under a queue the brake marks.

### The lower of the reading and the trough

*   Good, because each passes over the queue that lifts the other, and a
    lasting rise lifts both.
*   Bad, because steady declarations read near the trough, below the
    reading by a link's spread.

### The minimum

*   Good, because one echo through an empty queue holds it.
*   Bad, because one echo decides, against ADR-0038.
