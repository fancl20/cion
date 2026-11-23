# Add links where load lasts, and cut none for it

*   Status: implemented
*   Date: 2026-11-15
*   ADRs: [ADR-0043](/docs/01-adrs/0043-grow-capacity-between-nodes-under-load.md), [ADR-0044](/docs/01-adrs/0044-keep-a-dialable-neighbor-in-each-directory-on-a-passive-link.md)

[TOC]

## Summary

This proposal implements the slow stage of
[ADR-0043](/docs/01-adrs/0043-grow-capacity-between-nodes-under-load.md),
decision 4, and narrows its decision 5 to the readings that retire a link or
rank a route. A promotion prices a candidate's routes at what they deliver,
every sample read, so the delay a lasting load adds to them buys the link
around it. A retirement keeps reading cool samples, and two rules keep the
links load reaches: a route that took a loaded sample within the reading's
span is no alternative to a link, and a link whose own echoes took one is
neither retired as useless nor evicted. A link still leaves at once; a later
proposal, implementing
[ADR-0044](/docs/01-adrs/0044-keep-a-dialable-neighbor-in-each-directory-on-a-passive-link.md)'s
passive links, drains it first. No wire message, stored field, or run
argument is added.

Today:

*   **Promotions price routes by cool samples.** The promotion test weighs a
    candidate's direct round trip against its own price, the least of its
    routes' bounds
    ([tiers.go](/pkg/modules/topology/impl/measured/tiers.go)). Since
    [proposal 0139](/docs/03-changes/0139-keep-the-link-and-beacon-prices-unloaded.md),
    those bounds read only the samples taken while cool, and keep their last
    value while the reading's span holds a loaded one
    ([health.go](/pkg/libs/scion/health.go)). A route that a lasting load
    slows prices as it did before the load.
*   **So the hub lab buys links late.** At `d05f2c5`, in five runs of each
    hub benchmark, 22 of the 47 links bought under steady load came after the
    load's first five minutes, against 5 of 49 at `55a530f`: only the wait in
    the hub's uplink, which comes back unmarked, still raised the prices that
    bought them. Under steady load 90.5% of the hub's own traffic and 87.9%
    of the transit arrived, against 94.8% and 92.4%, and the uplink waited
    54.9ms on average, against 40.5ms.
*   **Retirements weigh a link against what the readings leave out.** The
    useless test weighs a link's direct side and the routes crossing it
    against the routes that avoid it, all by cool samples. In one run of five
    after the uplink's rate fell, a node retired its link to the hub: the
    uplink's unmarked wait raised the link's direct reading to 123ms, while
    the routes avoiding it read 59ms, their marked samples left out.

This proposal adds:

*   **Promotions read every sample,** as before proposal 0139: a route's
    price for promotion is the bounds of its probes, loaded or cool.
*   **Load keeps links.** A route with a loaded probe within the reading's
    span counts as no alternative in the useless test or the cap's eviction,
    and a link whose echoes took a loaded sample within the span is neither
    retired as useless nor evicted.
*   **A lab** in which a node behind a full line buys no link on its load, and
    **hub benchmarks** against `55a530f` and `d05f2c5`.

## Motivation

ADR-0043 grows the capacity between two nodes in stages. The brakes and the
sources' rates hold each line, the leases spread the load over the paths
there are, and the slow stage adds links where load lasts and cuts none for
it. Proposal 0139 kept load out of every price the link policy reads, so that
no reading retires a link for its load. It also kept load out of the prices a
promotion weighs, and with it the signal that buys the links a lasting load
needs.

### Goals

*   Under lasting load, the link policy buys the links that carry it around a
    slow hop as early as at `55a530f`: in the hub lab, the links bought after
    the load's first five minutes, the delivery, and the uplink's wait within
    the runs' spread of `55a530f`'s.
*   Load retires no link it reaches: a link whose echoes, or whose every
    alternative, took a loaded sample within the reading's span stays.
*   A stray mark buys nothing: in the hub lab, the settled phase and the
    phase whose load fits the uplink promote nothing, as at `55a530f`.
*   A node whose own line is full buys no link on that load.
*   The beacons declare unloaded delays, as proposal 0139 has them, and the
    links bought for a load leave once it has gone, as at `55a530f`.
*   Nodes without this proposal keep working beside those with it.

### Non-goals

*   **The drain.** A link the load moved onto can read useless once the
    routes it relieved have stayed cool for the reading's span, while its
    traffic still rides it. In one run of five of the prototype under steady
    load, a link bought for the load retired near the load's end: its direct
    side read 40ms against 31ms for the routes avoiding it. The later
    proposal turns a leaving link passive first, as ADR-0044 has it, and
    closes it once its paths have aged out and no traffic crosses it.
*   **The queues the marks miss.** A queue beyond the brakes marks nothing,
    so a link whose direct reading it raises can still read useless against
    routes that avoid it, as at `d05f2c5`.
*   The destination rates' reading of all returning traffic; a breaker for a
    node that does not slow.

## Design

### The lines and their reasons

| Line | Value | Reason |
| :-- | :-- | :-- |
| A route's price, to promote | the bounds of its last `BoundSamples` probes within `BoundSpan`, every probe read | what the route delivers: a load that lasts until more than a fifth of those probes meet it raises the price, while a stray mark, or a load the leases settle within the path policy's horizon, leaves it; `55a530f` priced promotions so |
| A loaded route, to retire | one whose probes within `ReadingSpan` include a loaded one: marked, or sent while its first link was throttled | any load within the readings' own span: keeping a link a while longer costs little, and the span is the one over which a route's reading keeps its last value |
| A loaded link | one whose echoes within `ReadingSpan` include a loaded one | the same test on the link's own side: its echoes come back marked, or leave while it is throttled, while load reaches it |

### Promotions read every sample

`scion.Candidate` gains `Offer` and `Offered`: the estimate its bounds come
from over every probe, and whether its reading over every probe rests on
`ReadingSamples` answered or more. They are the `BoundsEvidence` and `Read` of
`55a530f`. The tiers price each member for promotion at the least of its
clean offered routes' offers, each charged as a price is today, and the tier
at the least over all its routes. The beaten price, the second route's
ceiling, and the gain the cap's eviction weighs read them; the useless test
and the declared delays read cool samples, as today.

### Load keeps links

*   **A loaded route is no alternative.** `scion.Candidate` gains `Loaded`: a
    probe within `ReadingSpan` was taken while loaded, the test by which its
    reading keeps its last value. The excluded measurement leaves loaded
    survivors out: a member that only loaded survivors reach is cut off, and
    the tier's route count without the link falls, so the useless test reads
    the link useful and the cap's eviction passes it over.
*   **A loaded link stays.** The selection notes, for each neighbor, whether
    the echoes within `ReadingSpan` across its link include a loaded one. Such
    a link's useless test reads not better, and the cap's eviction passes it
    over.

### The own line

The two sides a promotion weighs meet the same queue at the node's line. The
probes that price a route are SCMP, which the data plane's control class
carries past the brake's wait
([class.go](/pkg/core/dataplane/class.go)), so they wait only at the line, as
a candidate's binding requests do. A node whose own line is full reads its
routes and its candidates alike, and its direct sides beat none of its
prices. No rule of its own is needed; the lab checks it.

### Buying on delay, not on marks

ADR-0043's slow stage read heat: a node bought a link where its traffic
stayed hot on every path. A prototype on `d05f2c5` priced routes by their
marks, in two forms:

*   **A heat per window,** a route hot while two of its last three probes came
    back marked, flipped from window to window as the marks came and went,
    and the promotion holds started over. In two runs of each hub benchmark,
    one of each bought most of its links after five minutes.
*   **A heat over the reading's span,** more than a fifth of its probes within
    it marked, held, and a route that ran hot priced nothing. A candidate
    whose every route ran hot then had no price, and needed a case of its
    own: promoted whatever it measured, and held on the hot routes' fresh
    probes, since their readings keep their last values. The node's own line
    needed a rule too, every up link throttled, which one flow over one link
    evades. In five runs of each, 9 of the 50 links bought under steady load
    came after five minutes, and 92.8% of the hub's own traffic and 90.1% of
    the transit arrived.

Pricing a route at what it delivers needs no heat at all: a hot route prices
at its delay, a stray mark moves no percentile, and the own line slows both
sides alike. In five runs of each, the prototype of this proposal bought 8
of 50 links after five minutes under steady load, and delivered 95.6% of the
hub's own traffic and 92.8% of the transit, at a mean wait of 38.5ms. After
the uplink's rate fell, it bought all 50 within five minutes, against 41 of
49 at `d05f2c5`, and delivered 97.2% and 97.2%, against 97.2% and 96.6% at
`55a530f` and 93.6% and 93.5% at `d05f2c5`, at a mean wait of 32.3ms. It
retired one link under load, the one in the drain's non-goal, and 3 to 7
links a run once the load had gone, against 1 to 9 at `55a530f`; the settled
phase and the phase whose load fits promoted nothing.

### The labs

*   **A full line buys no link** (`TestFullLineBuysNoLink`), in CI: on the
    flow lab with a third node, which the joiner reaches directly at the
    delay of the route through the core, a flow twice the joiner's line
    crosses the core to the third node, and through two reading spans the
    joiner promotes no link to it.
*   **The hub benchmarks,** five runs of each against `55a530f` and
    `d05f2c5`.
*   **The settled benchmarks** of the regions and the metros, five runs of
    each against `d05f2c5`.

### Packages touched

| Package                              | Change                                                    |
| :----------------------------------- | :-------------------------------------------------------- |
| `pkg/libs/scion`                     | `Candidate.Offer`, `Offered`, and `Loaded`                |
| `pkg/modules/topology/impl/measured` | Promotions priced by offers; loaded routes and links kept |
| `internal/testnetwork`               | The full line's lab                                       |

`docs/design/architecture.md` adds that a promotion reads every sample and
that load keeps the links it reaches. ADR-0043's decisions 4 and 5 change as
the summary has it.

### Compatibility

No wire message or stored field changes. A node without this proposal
promotes on cool samples and retires as proposal 0139 has it: it buys fewer
links under load, and may retire one whose alternatives load reaches.

## Alternatives

No separate alternatives section was recorded prior to the Change 0163 schema migration.

## Verification

### Test plan

*   **The candidate:** `Offer` and `Offered` read every probe, loaded or cool;
    `Loaded` holds while a loaded probe lies within `ReadingSpan`, and goes
    after.
*   **The tiers:** a member's promotion price is the least of its offered
    routes' offers, the tier's over all its routes; a route whose reading
    keeps its last value under load prices at its offer; the beaten price,
    the second route, and the cap's gain read offers, and the useless test
    cool bounds.
*   **The useless test and the eviction:** a loaded survivor counts as none,
    so a member that only loaded survivors reach is cut off and the route
    count falls; a link whose echoes took a loaded sample within the span
    reads not better and is no victim, and is judged again once none lies
    within it.
*   **The labs:** the full line's lab in CI; the hub benchmarks against
    `55a530f` and `d05f2c5`: the links bought under load and when, delivery,
    the uplink's wait, the leases' moves, and the links retired under load
    and after; the settled benchmarks against `d05f2c5`.

### Implementation history

*   **The offer is one estimate.** The proposal gave the candidate `Offer`
    and `Offered`. The candidate carries `OfferEvidence` beside its other
    estimates instead, zero until `ReadingSamples` of its probes within
    `ReadingSpan` answered: a route without one takes no part in a least
    offer, for the least of several estimates passes over one with no
    answer.
*   **The full line's lab is skipped.** Two changes made the lab weigh only
    the priced cases. The joiner reaches C by none of its own sockets until
    it has read its routes, for C alone in a tier is otherwise promoted as
    its stranded tier before any route composes; and the full line takes
    the joiner's idle link down, so the floor admits C for reachability,
    which the lab leaves out. The joiner still announced C on its beaten
    price in 3 of 13 runs, and promoted it in one. Under the brake the line
    swings between empty and full about every 20 seconds, its 5-second
    windows waiting 0.4ms to 90ms on average, and C's direct side read it
    otherwise than the routes' probes did:
    *   its three binding requests a window go back to back, one look at
        the line, while the probes spread over its swings: in two runs the
        binding requests met a mean wait of 8ms and 29ms, against the line's
        32ms and 33ms;
    *   a binding request retries up to three times and keeps the first
        reply, so 29 to 30 of 30 answered while the routes' probes lost a
        quarter, and each estimate is divided by its delivery;
    *   at the load's onset the routes in use read their last 30 probes, a
        minute's worth, and C's direct side its last 30 binding requests,
        five minutes': at 30 seconds into the load C's direct side read
        100.5ms against a price of 166.6ms.

    A variant that stopped the flow after two reading spans bought C on its
    price 11 minutes after the load ended: C's direct side read 100.5ms
    against a price whose lower bound stood at 107.6ms, the routes' offers
    still holding their loaded probes. The lab stays in the tree, skipped.
    Proposal 0141's passive links take it up: a candidate linked passive
    first, its link's echoes weighed beside echoes over its route at the
    same moments.
*   **The tests weigh what load changes:** a route unread for want of cool
    probes that still offers; a loaded survivor, and a loaded route crossing
    the questioned link; a link whose echoes took a loaded sample at the
    reading span's edge and past it; a second route held on the tier's offer
    while no route reads; and the record of a second route at the tier's
    offer.
*   Mutations: 26 of 26 killed across the offer and the load the candidate
    reports, the tiers' offers, the useless test's survivors and crossings,
    the window's mark of a loaded link, the eviction, the useless count, and
    the records.
*   **The hub benchmarks,** five runs of each. Under steady load, 7 of the
    50 links bought came after the load's first five minutes, against 5 of
    49 at `55a530f` and 22 of 47 at `d05f2c5`; 94.0% of the hub's own
    traffic and 91.5% of the transit arrived, against 94.8% and 92.4% at
    `55a530f`, and the uplink waited 39.6ms on average, against 40.5ms.
    After the uplink's rate fell, all 51 links came within five minutes, as
    all 51 did at `55a530f`, against 41 of 49 at `d05f2c5`; 97.3% and 97.4%
    arrived, against 97.2% and 96.6%, at a mean wait of 30.1ms, against
    31.0ms. No link retired under load. Once the load had gone, 2 to 8 links
    a run retired as useless, and 1 to 6 once the rate came back. The
    settled phase and the phase whose load fits promoted nothing.
*   **The settled benchmarks,** five runs of each against `d05f2c5`: the
    regions settled on 30 links in 7.6 minutes with 18.8 link changes,
    against 30.8 links in 7.9 minutes with 18.6; the metros on 25.6 links in
    5.8 minutes with 9.4 changes, against 24.6 links in 5.7 minutes with
    8.8. The paths' mean stretch stood within 0.001 of `d05f2c5`'s in both.
*   The pipeline passed: two counts of the race suite and of the behavior
    labs, golangci-lint, goimports, `go fix`, and `go vet`.
