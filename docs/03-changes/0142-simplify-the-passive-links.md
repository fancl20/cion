# Simplify the passive links

*   Status: implemented
*   Date: 2026-11-17
*   ADRs: [ADR-0037](/docs/01-adrs/0037-coordinate-link-changes-through-the-node-directory.md), [ADR-0043](/docs/01-adrs/0043-grow-capacity-between-nodes-under-load.md), [ADR-0044](/docs/01-adrs/0044-keep-a-dialable-neighbor-in-each-directory-on-a-passive-link.md)

[TOC]

## Summary

This proposal trims
[proposal 0141](/docs/03-changes/0141-start-every-link-passive.md)'s passive
links to the mechanism that did the work. A passive link carries no beacons at
all: a proposed link sends no initial beaconing. A promotion proposes its link,
sends its first pairs at once, and turns the link active in the same window
where they confirm it, so the promotion is again its window's change, announced
until it lands. The pairs are the one proof: the traffic proof, the marks over
passive links, and the data plane's record of each link's data go. A link holds
one of two modes, active or passive, and the node that dialed a passive link
alone promotes and closes it.

Today:

*   **Four modes.** A link is active, or passive in one of three modes:
    proposed, draining, or dormant
    ([links.go](/pkg/modules/links/links.go)). The link request carries the
    mode, and both ends hold it alike.
*   **Initial beaconing.** Each end of a proposed link sends its initial
    beaconing over it once, so the link's paths serve before it takes a slot
    ([beacon.go](/pkg/core/controlplane/beacon.go)). The registration pass
    takes the routes that arrived within a registration interval, for that
    beaconing arrives once.
*   **Two proofs.** Either end promotes a proposed link once its pairs,
    seven echoes a window over the link, each back to back with an echo over
    the route it would beat, hold their verdict for `PromoteWindows` windows,
    or once data crosses it in each of `PromoteWindows` windows in a row
    ([modes.go](/pkg/modules/topology/impl/measured/modes.go)). The pairs
    start in the window after the proposal, so a link turns active three
    windows after its proposal at the earliest.
*   **Marks over passive links.** While a link of the node was throttled
    within `ReadingSpan`, the data plane marks every packet that comes back
    over a passive link and can carry a mark, so that traffic proves a link
    behind the node's own full line only where every other path runs hot
    too. The data plane records when data last crossed each link
    ([marks.go](/pkg/core/dataplane/marks.go)).
*   **A free promotion.** A proposal is its window's change, and its
    announcement ends with it. The promotion that follows moves no path but
    those the initial beaconing brought, so it takes none.

This proposal:

*   **Two modes:** active and passive. A proposed, drained, or dormant link
    is a passive link like any other.
*   **No initial beaconing:** a passive link carries no beacons but those a
    joiner bootstraps over.
*   **One proof, in the proposal's window:** the window that proposes a link
    sends it twice `PairsPerWindow` pairs, and their verdict better turns
    the link active at once. A link they do not confirm stays passive, and
    is promoted as any passive link is.
*   **The promotion takes its window:** the promotion is its window's
    change, and its announcement stands until it lands; a proposal its pairs
    do not confirm stays announced until its link turns active or its span
    ends.
*   **The dialer owns its passive links:** the node that dialed a passive
    link alone pairs, promotes, and closes it. A passive link that closes
    backs its peer off, and so does an activation the peer refuses.
*   **No marks over passive links, no data record:** and the brake no longer
    reports a hot node.

## Motivation

Proposal 0141 made a link prove itself before it takes a slot, so that a node
behind its own full line buys no link across it. In its benchmarks the pairs
decided every promotion, 96 of 96; in earlier runs traffic decided none of 105
with the marks and 2 of 99 without them. Variants run for this proposal, five
runs of each benchmark, found the rest doing no measurable work either:

*   **The traffic proof cannot beat the pairs.** Traffic needs the initial
    beaconing's paths to serve, about a minute after the proposal, and data
    in two windows more; the pairs decide sooner.
*   **The marks guard the traffic proof alone.** A variant that kept them
    read within the spread of one without them.
*   **Initial beaconing gains nothing measurable.** A variant without it
    delivered and settled within the spread of one with it: once the pairs
    decide in the window after the proposal, the initial beaconing's paths
    serve hardly sooner than those of the active link.
*   **The pairs' extra window costs the settling.** Under lasting load the
    hub benchmarks spread too widely to tell the variants apart: ten runs of
    one read a standard deviation of 3.7 points in the transits' delivery.
    The settled benchmarks did tell them apart: confirming a proposal a
    window after it, with the promotion taking its window, settled the
    regions in 10.3 minutes; confirming it in its own window, in 8.8.

With initial beaconing gone, a proposed link carries no path until it turns
active, so its promotion moves paths and is its window's change again. The
proposed mode existed for the initial beaconing. What the draining mode told
the far end, that the link is not its to promote back, the dialer's ownership
of its passive links tells by itself, as the dialer's ownership of an active
link already keeps the two ends' verdicts on it from disagreeing.

### Goals

*   In the full-line lab, through the load and two reading spans after it,
    the node behind the full line turns no link to the far node active.
*   A proposed link its pairs confirm turns active in its proposal's window.
*   Under lasting load the hub benchmarks' delivery and the uplink's wait
    stay within the runs' spread of proposal 0140's.
*   The settled benchmarks settle sooner than proposal 0141's.

### Non-goals

*   **Nodes without this proposal.** As with proposal 0141, every node of a
    network runs this proposal or none does.
*   **A second route's hold beyond a passive link's span.** A second route's
    hold, drawn up to `PromoteWindows` plus `PromoteJitter` windows, can
    outlast a passive link's span, and the link then closes before its pairs
    promote it; the binding requests propose it afresh once the backoff
    allows.
*   **Proposal 0140's settle time.** The window that proposes a link waits on
    its pairs, a few seconds a proposal.

## Design

### Two modes

`links.Mode` holds `ModePassive`, the mode every entry starts in, and
`ModeActive`; `LinkMode` in [link.proto](/proto/node/v1/link.proto) holds
`LINK_MODE_PASSIVE` and `LINK_MODE_ACTIVE`. The link request and its reply
carry the mode as they do today: an activation is granted under the
acceptor's cap and refused past it, the link keeping its mode, and the passive
mode is always granted. `bus.LinkState` reports whether each link is active.

### No initial beaconing

The beaconer originates and propagates over active links, and stores the
beacons that arrive over them, but the beacons toward a neighbor that has yet
to enroll, which bootstraps over them, and the founder's route a pinned core
yet to enroll takes from a beacon over a passive link. No route arrives once
any longer, so registration takes the routes that qualify for propagation, as
before proposal 0141.

### The proposal's window

A priced case decided on the candidate's binding requests, announced and held
as today, proposes its link where the cap holds a slot or a link to evict: the
node dials the link passive, declares its delay from the candidate's direct
side, and sends it twice `PairsPerWindow` pairs, the fourteen an 80th
percentile's upper bound rests on at `scion.BoundConfidence`. Their verdict
better in either priced case turns the link active in the same window, at the
cap once the eviction's pick leaves, for the binding requests that proposed it
held their verdict already. A queue in the node's own line reaches both echoes
of a pair alike, so pairs across that line beat no route through it. Pairs no
route pairs, where no clean route reaches the candidate, confirm nothing: the
link's own echoes weigh it from the next window against its tier's price, as
they weigh any passive link no route reaches.

The promotion is its window's change: the window lands no other promotion, and
the announcement stands until the promotion lands. A link its first pairs do
not confirm stays passive, and its promotion stays announced, whatever its
pairs read, until the link turns active or its span ends. From the next window
its pairs, `PairsPerWindow` a window, weigh it as they weigh any passive link
the node dialed: held for `PromoteWindows` windows from their first verdict
better, and coordinated, its promotion announced already. The link closes once
its span ends, `passiveSpan` from the proposal, unless it turned active, and its
announcement is withdrawn with it; a link that goes before, its verdict down,
withdraws it once it goes, and one the directory keeps as its last reflector
past its span ends its announcement all the same.

### The dialer owns its passive links

A passive link is its dialer's, as an active one is its dialer's to judge: only
the node that dialed a passive link pairs it, weighs it for promotion, and
closes it at its span's end. The far end keeps the link for its liveness, the
directory, and reflection, and its verdict takes the link once the dialer's
close silences it. Below the floor of active links and for a stranded tier,
either end still turns a passive link active at once.

So the far end of a drain does not promote the link back while its paths go
stale, and the far end of a proposal announces nothing for it. Where both ends
propose one link in a window, the end whose request opened it owns it: the
other's proposal lands on the peer's link, which it leaves to the peer, with no
proposal recorded, and its announcement ends unrecorded, as a promotion that
landed does. A drained link is a passive link its dialer holds: its pairs weigh
it, and promote it again only where it beats its route by the promotion's band.
A link that closes at its span's end backs its peer off, a drained link's as a
proposal's, and so does an activation the peer refuses: the priced cases take
the peer again only once the backoff allows, so a link the peer evicted at its
cap is not asked active every window.

### One proof

Data crossing a proposed link proves nothing, so the node no longer counts it,
and the data plane no longer records when data last crossed each link. The data
plane no longer marks what comes back over a passive link while its node runs
hot, and the brake no longer reports whether a link's rate held data back
within `ReadingSpan`.

### Packages touched

| Package                              | Change                                                         |
| :----------------------------------- | :------------------------------------------------------------- |
| `pkg/modules/links`                  | Two modes                                                      |
| `pkg/libs/bus`                       | Whether a link is active                                       |
| `proto/node/v1`                      | `LinkMode`'s two values                                        |
| `pkg/core/controlplane`              | No initial beaconing; one qualifying window                    |
| `pkg/core/dataplane`                 | The marks over passive links and each link's data record go    |
| `pkg/modules/congestion`             | The brake's report of a hot node goes                          |
| `pkg/modules/topology/impl/measured` | The proposal's window, the dialer's passive links, the backoff |
| `internal/services`                  | The data plane's passive flag and the data record's wiring go  |
| `internal/testnetwork`               | The labs' expectations                                         |

`docs/design/architecture.md` describes the two modes, the proposal's pairs,
and the dialer's ownership, and drops the marks over passive links.
[ADR-0043](/docs/01-adrs/0043-grow-capacity-between-nodes-under-load.md)'s slow
stage and
[ADR-0044](/docs/01-adrs/0044-keep-a-dialable-neighbor-in-each-directory-on-a-passive-link.md)'s
decisions 1, 4, and 9 to 11 change as the summary has it.

### Compatibility

None is kept: the link mode's values change, and a node with proposal 0141
sends initial beaconing over links its peers no longer read it from.

## Alternatives

No separate alternatives section was recorded prior to the Change 0163 schema migration.

## Verification

### Test plan

*   **The modes:** the store keeps an entry's mode; the link service admits
    a new peer active under the cap, else passive, grants the passive mode
    always and an activation under the cap, and refuses an unknown mode; the
    link state reports only an active link active.
*   **The beaconer:** no beacon crosses a passive link but those toward an
    unenrolled neighbor; a pinned node stores none that arrives over one; a
    route over a link since turned passive qualifies for neither
    propagation nor registration, and a route whose beacons stopped leaves
    both after `qualifyingIntervals` propagation intervals.
*   **The proposal's window:** the window that proposes a link sends twice
    `PairsPerWindow` pairs and turns the link active on their verdict better,
    recorded proposed and promoted; a link they do not confirm stays passive
    and announced, neither withdrawn nor announced again, is promoted once
    its later pairs' verdict has held, at once where a faster candidate went
    first, at its span's end at the latest, and otherwise closes unproven,
    its announcement withdrawn, and backs its candidate off; a proposal whose
    link fails is withdrawn once the link retires, and one kept as the last
    reflector at its span's end; a second route is never announced; a link
    no route pairs waits on its own echoes' held verdict; a promotion is its
    window's change.
*   **The dialer's passive links:** a passive link the peer dialed is neither
    paired, promoted, nor closed, though its direct side beats its price; a
    proposal that lands on the link the peer opened first leaves it to the
    peer, unrecorded; a drained link closes at its span's end and backs its
    peer off, unless its pairs promote it again; a new link to the peer
    starts its records over; a refused activation backs its peer off,
    withdraws its announcement, and asks nothing more while the backoff
    holds, and an activation clears the backoff.
*   **The labs:** the full line buys no link, in repeated runs; the pairs and
    drain labs.
*   **The benchmarks:** the hub and the settled benchmarks, five runs of
    each, against proposal 0140's and proposal 0141's.

### Implementation history

*   **Five variants.** The hub and settled benchmarks ran five variants,
    five runs of each. A kept initial beaconing and promoted a proposed link
    on its pairs' first verdict, a window after the proposal, unannounced; C
    was A with the marks; D was A without initial beaconing; B was D with the
    promotion taking its window and its announcement standing until it
    landed; E was B with the proposal's pairs sent at once, in its own
    window. A, C, and D settled the regions in 8.4, 8.5, and 8.6 minutes and
    read within one another's spread under load. B settled the regions in
    10.3 minutes, E in 8.8. B's first five hub runs delivered 93.1% at a
    38.4 ms wait under the steady load, and its next five 88.0% at 53.2 ms;
    E's ten delivered 88.4% at 51.8 ms. This proposal is E with two modes.
*   **Both ends proposed one link.** Where both ends proposed a link in one
    window, the end whose request landed second held the peer's entry,
    which records no rendezvous address, yet still kept the link's span and
    pairs: it paired the link each window, would have closed it at its
    span's end, and saw its announcement withdrawn as no longer beating its
    price. In the hub benchmarks 61% of the proposals turned active in their
    own window, and of the 95 and 90 promotions announced under the steady
    load and after the rate fell, 30 and 20 were withdrawn so. A proposal
    that lands on the peer's link now leaves it to the peer, and the
    announcement ends unrecorded: 71% then, and 18 and 9 of 85 and 87.
*   **Why proposals miss their window.** Under the hub benchmark's load, a
    quarter to two fifths of the proposals were not confirmed in their own
    window. Instrumented, 24 of 61 missed, none unrouted and none refused:
    their fourteen pairs, a second of echoes, read the route through the hub
    at 20 to 30 ms against the link's 40, while the price that proposed them,
    from probes over minutes, read it at hundreds. The echoes through the hub
    run quiet between bursts of its queue, 100 to 550 ms with losses. A later
    window confirmed 23 of the 24, two to ten windows on, once its pairs
    caught a burst or paired a route that avoids the throttled link; one
    closed at its span's end.
*   **Unconfirmed proposals stay announced.** A proposal its first pairs did
    not confirm was first promoted as any passive link: withdrawn while its
    pairs read worse, and announced again once they read better, each change
    signing the node's entry again and holding the other nodes' promotions
    for two windows more. Its announcement now stands until its link turns
    active or its span ends. Under the steady load the nodes announced 70
    promotions and withdrew 13, against 85 and 29, and after the rate fell 77
    and 11, against 87 and 21; a link turned active a median 3.9 minutes into
    the load, against 4.5.
*   **Promotions unannounced.** A variant announced no promotion, the
    coordination reading the predictions and the new links alone. The metros
    made 15 to 17 priced promotions a run, twice as many, and the extra links
    drained one at a time, settling in 21 to 31 minutes against 6 to 7: the
    announcements keep the nodes from buying one gap together.
*   **A second route's long hold.** The unit tests' second-route cases held
    a passive link the peer dialed, which the node never closed, through the
    pair's drawn hold of twelve windows. A passive link the node dials closes
    after eleven; the tests now draw shorter holds, and the non-goals name the
    case.
*   **A refused activation backs off.** The cap's retry test had the far end
    refuse an activation and grant the next window's retry. A refused
    activation now backs its peer off, and the test checks that nothing more
    is evicted or asked meanwhile.
*   **A revived link kept its mode.** A stranded node revived a retired entry
    as a candidate in the mode it retired in, so a link retired active came
    back active before its confirm: beacons crossed it, the directory
    reported it, and it took a slot of the cap. A revival now holds the
    entry passive.
*   **A tail of retirements.** Three of fifteen metros runs settled in 9.2,
    10.2, and 20.5 minutes, before the announcements stood, and none of the
    five after: the clusters, formed three to four minutes in,
    retired two to four links promoted before them, each retirement waiting
    out the five minutes after the one before it left
    ([ADR-0037](/docs/01-adrs/0037-coordinate-link-changes-through-the-node-directory.md)).
    Variant E showed one such run, at 11.0 minutes.
*   **The benchmarks,** five runs of each, against proposal 0140's and
    proposal 0141's. In the hub benchmarks a link turned active at a median
    3.9 minutes into the steady load and 2.7 minutes after the rate fell,
    against 3.1 and 1.9, and 5.0 and 4.1; 72% of the proposals turned active
    in their own window. The transits delivered 90.4% under the steady load
    and 95.7% after the rate fell, against 91.5% and 97.4%, and 90.3% and
    95.4%, and the uplink waited 48.6 and 36.0 ms on average, against 39.6
    and 30.1, and 47.2 and 38.9. The regions settled in 8.8 minutes, against
    7.6 and 9.9, and the metros in a median 5.8, against 5.7 and 7.3, with
    20.4 and 9.0 link changes on average, against 18.8 and 9.4, and 19.8 and
    9.2. No proposal stood in the settled runs, all confirmed in their own
    window, so they ran as the five before the announcements stood, whose
    regions settled in 8.2 minutes: the spread from one batch to the next.
*   **The labs:** the full line, pairs, and drain labs passed five runs
    each.
*   Mutations: 130 of 130 killed across the link service's modes, the
    confirm, the beaconer's passive links, the proposal's window, the
    standing proposals, the dialer's passive links, the backoff, the revival,
    and the link state.
