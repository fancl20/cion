# Judge a Link's Place at the Cap by Its Trough Round Trip

*   Status: retired
*   Date: 2026-11-22
*   Intents: [product](/docs/00-intent/product.md)

[TOC]

## Context and problem statement

[ADR-0048](/docs/01-adrs/0048-judge-a-link-useless-by-its-trough-round-trip.md)
has the useless test weigh a link at its trough round trip, the 20th
percentile of its last ten cool samples, so that a queue the link's own
traffic fills and drains does not retire it. It left the cap's eviction on
the reading and its bounds (decision 4), and named the cost: at the cap, a
link such a queue lifts can yield its place to a candidate.

The cap's eviction drains an up link when a candidate's promotion needs its
slot and the link yields. A link yields when it would not earn its place
today, its direct side not beating the routes around it by the band, or
when the candidate's gain beats every saving the link offers by the band.
Both tests read the link's direct side at its bounds. A link whose echoes
took a loaded sample within the reading's span is skipped
([ADR-0043](/docs/01-adrs/0043-grow-capacity-between-nodes-under-load.md),
decision 4), but a queue the marks miss lifts the bounds as it did for the
useless test.

Load makes that case likely. A promotion reads every probe by design, so the
delay a lasting load adds to the routes between two nodes proposes a link
around it (ADR-0043). At the cap, that promotion needs a victim, and the link
the load queues is the likeliest one: its lifted bounds no longer beat its
routes, and what it saves shrinks. In a unit test at the cap, a link lifted
past its route on all but two of every ten probes yields its slot to a
candidate that outgains no other link. No lab checks an eviction.

How should the cap's eviction read a link's round trip, so that a queue the
link's own traffic fills and drains does not displace it?

## Decision drivers

*   **Load alone never removes a link** (ADR-0043), by eviction as by
    retirement.
*   **One worth for a link:** the useless test and the eviction both ask
    whether a link earns its place, and weigh it alike.
*   **The cap still turns over:** a link that does not earn its place, or
    that a candidate outgains, still yields its slot.

## Considered options

*   **The bounds, as ADR-0048 left them.**
*   **The trough,** as the useless test weighs it.

## Decision outcome

Chosen option: **the trough**, realized as follows:

1.  **The cap's eviction weighs an up link at its trough.** The link would
    not earn its place today when its trough does not beat the survivors to
    its neighbor by the band. A candidate outgains it when the gain beats
    the survivors' price less the trough, by the band. The trough is taken
    at its value, as in the useless test.
2.  **Everything else in the eviction stands:** the harm that picks the
    victim and its ties to the slower direct sample, the floor of up links,
    a loaded link skipped, the clustering's test for a link it does not
    allow, and the candidate's gain, read from the candidate's own bounds.

This narrows ADR-0048's decision 4, so that the cap's eviction takes a
link's trough rather than its reading and bounds.

### Positive consequences

*   **A queue that drains as it fills no longer costs its link its place**
    at the cap, so the link the load queues does not yield to a link the
    load proposed around it.
*   **The useless test and the eviction agree** on what a link is worth.

### Negative consequences

*   **Instability costs less at the cap,** as in the useless test: a link
    whose round trips vary keeps its place against candidates until the
    routes around it beat its low round trips.
*   **A queue every echo meets for minutes still lifts the trough,** and the
    link can still yield.
*   **The evidence is a unit test:** no lab checks an eviction.

## Pros and cons of the options

### The bounds, as ADR-0048 left them

*   Good, because the cap's eviction reads the statistic the tiers read.
*   Bad, because a queue that drains as it fills lifts the bounds, so at the
    cap the link its own traffic queues yields its slot, and the load that
    queues it proposes the candidate.

### The trough

*   Good, because the eviction and the useless test weigh a link alike, and
    a queue that some echoes pass empty leaves the trough.
*   Bad, because at the cap a link whose round trips vary holds its place
    more easily.
