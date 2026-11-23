# Send each route once and refresh it every minute

*   Status: implemented
*   Date: 2026-11-18
*   ADRs: [ADR-0045](/docs/01-adrs/0045-send-each-route-once-and-refresh-it-every-minute.md)

[TOC]

## Summary

This proposal implements
[ADR-0045](/docs/01-adrs/0045-send-each-route-once-and-refresh-it-every-minute.md):
a node sends a neighbor only the routes the neighbor does not hold yet, or
holds an older origination of, and the cores originate on each link once a
minute instead of every pass. A route qualifies for two originations after
its newest copy arrived, and a sender counts a beacon delivered only once a
neighbor that has enrolled accepted it. Nothing on the wire changes.

Today:

*   **Every pass resends every route.** Each propagation pass, every five
    seconds, sends each neighbor its whole set, each route a PCB signed and
    sent in its own RPC, and each core originates on every link every pass
    ([beacon.go](/pkg/core/controlplane/beacon.go)). A node's control
    traffic is 62 kB/s at 16 active links and 267 kB/s at 32.
*   **The resend keeps routes alive.** A route qualifies while its newest
    copy arrived within three passes, so a route whose beacons stop leaves
    every set fifteen seconds later
    ([beaconstore.go](/pkg/core/controlplane/beaconstore.go)).
*   **The resend repairs what a receiver did not store.** A node that has
    not pinned the TRC accepts beacons and keeps the freshest as its
    bootstrap route alone; the next pass after its enrollment sends it
    everything again.
*   **A beacon over a passive link is dropped in silence.** A pinned node
    stores none and answers success.

This proposal:

*   **Each link records what its neighbor holds,** and a pass sends only
    what the record lacks: a route the link has not delivered, or a fresher
    origination of one.
*   **Only an enrolled neighbor's deliveries count.** A neighbor that has not
    enrolled is offered the founder's routes every pass, as today.
*   **The cores originate on each link once a minute,** and at once on a
    link without a record.
*   **A route qualifies for two minutes,** and a down link's routes for
    fifteen seconds of the down verdict, as today.
*   **A pinned node refuses a beacon over a passive link,** so its sender
    sends it again rather than record it.

## Motivation

### Goals

*   Cut beaconing's traffic and signing about tenfold, with the draft's
    `Beacon` RPC as it is.
*   Settle as today in the regions, metros, NAT, and site labs, and answer
    cuts, delay changes, and restarts as today.

### Non-goals

*   Bounding the per-neighbor set, which would make the cost linear in the
    links, and raising `MaxNeighbors`: a later proposal, with a dense lab.
*   Batching a neighbor's PCBs into one RPC, which needs a new RPC.
*   Withdrawing routes: a route its sender stops offering leaves two
    minutes later, and a dead link's paths fail over through the data
    plane, as today.
*   Declaring a changed latency sooner: a declaration rides the origination
    it extends, up to a minute late.

## Design

### The records

*   **A link records the routes it delivered.** For each route of its
    neighbor's set, the link records the origination it sent. A pass sends
    the routes it holds no record of, and those whose candidate holds a
    fresher origination. It records each route it sends and keeps the
    records of the set's routes alone, so a route that leaves the set and
    returns goes out again.
*   **Only an enrolled neighbor's deliveries count.** A link records nothing
    toward a neighbor that has not enrolled, which stores nothing it is
    sent: it is offered the founder's routes every pass, and its records
    drop at any pass that finds it not enrolled.
*   **A failed delivery is no record.** A beacon the call did not deliver —
    a failed dial, a timeout, a refusal — loses its record, and the next
    pass sends it again; after a failed dial, so do the routes the round
    left unsent.
*   **A link that sits out a pass loses its records.** A link that is down,
    passive toward its enrolled neighbor, or gone at a pass loses them all,
    so its return sends its neighbor everything anew. The records name the
    neighbor beside the interface, so an interface that comes to lead to
    another neighbor sends it everything too.

### Origination

*   **A core originates on each link once a minute.** `OriginationInterval`
    is the draft's floor for core beaconing (Section 2.3.4). The origination
    pass still runs every propagation interval, and originates on each link
    whose last origination is a minute old, that holds no record of one, or
    whose neighbor has not enrolled. A link records its origination only
    toward an enrolled neighbor; a failed origination loses its record, and
    so does a link that sits out a pass.
*   **Discovery stays at the pass.** A route a set holds anew, or a fresher
    origination, goes out at the next pass, so a route still crosses a hop
    within five seconds.

### Qualifying

*   **A route qualifies for two origination intervals** after its newest
    copy arrived (`qualifyingOriginations`): a route whose beacons stop
    leaves every set two minutes later.
*   **A down link's routes stop qualifying after three propagation
    intervals** of its down verdict (`downIntervals`), riding out a flap as
    today's window does, and qualify again once the link is up. The
    beaconer keeps since when each link has been down.

### Reception

*   **A pinned node refuses a beacon that arrived over a passive link.** It
    records the bootstrap route the beacon brings, as today, and answers
    with an error instead of a success.

### Packages touched

| Package | Change |
| :-- | :-- |
| `pkg/core/controlplane` | The delivery and origination records, the origination interval, the two-origination window and the down hold, the refusal over a passive link |
| `internal/services` | The origination interval's test pacing |
| `internal/testnetwork` | The labs' origination interval, at the daemon's ratio to the propagation interval |

### Compatibility

Nothing on the wire changes. A node of an earlier release drops a route
fifteen seconds after its newest copy arrived, and a node of this release
refreshes a route once a minute, so the two do not share a network. Networks
start afresh, as none is in production.

## Alternatives

No separate alternatives section was recorded prior to the Change 0163 schema migration.

## Verification

### Test plan

*   **The records.** A route goes to a neighbor once, and again with a
    fresher origination; a route that joins the set goes alone. A neighbor
    that has not enrolled is offered the founder's routes every pass, and
    its enrollment, or its return to enrolled, brings the whole set. A
    pass after a link was down or passive, after a route left the set and
    returned, after a failed dial, and after a refused beacon sends again
    what was missed, and only that; an interface that comes to lead to
    another neighbor sends it the whole set.
*   **Origination.** A core originates on every link at its first pass, on
    none at the next, and on every link an interval later. A new link, a
    link back up, an interface that comes to lead to another neighbor, and a
    link after a failed origination get one at the next pass, and a neighbor
    that has not enrolled gets one every pass.
*   **Qualifying.** A route qualifies for two origination intervals after
    its newest copy arrived; a down link's routes for three propagation
    intervals of the down verdict, and again once it is up.
*   **Reception.** A pinned node refuses a beacon over a passive link,
    stores nothing, and records the bootstrap route.
*   **The labs and benchmarks.** The labs pass. Against today's build: the
    regions and metros settled benchmarks, the metros nine times; the NAT
    and site labs; the cuts; the delay raise; the NAT peer restart; and the
    scaling lab's traffic per node.

### Implementation history

*   **The code:** the delivery and origination records, keyed by interface
    and neighbor, the origination interval, the window, and the down hold
    in [beacon.go](/pkg/core/controlplane/beacon.go), beside the refusal
    over a passive link in `HandleBeacon`; the origination interval's pacing
    in [config.go](/internal/services/config.go), and the labs' in
    [network.go](/internal/testnetwork/network.go).
*   **The benchmarks,** against today's build. The metros settled in a mean
    6.0 minutes over nine runs, against 5.8, and the regions in 8.7 over
    nine, against 8.5, with 9.6 and 20.9 link changes against 9.2 and 20.2.
    The NAT lab settled in 11.7 minutes over six runs, against 12.0, one run
    keeping a sixteenth link, and the site lab's three ways of joining in
    5.5, 9.5, and 5.4 over two, against 4.8, 9.3, and 4.8, every run
    reaching every pair. Cuts were detected in 3 seconds. After the delay
    raise the regions changed 6.6 links on average over nine runs, against
    10 over three: two of the nine never settled, as one of the three, a
    drained link turning active again for its peer's floor. A restarted
    peer recovered in 12.9 seconds, against 12.8. Control traffic per node
    fell from 11.9 to 4.0 kB/s in the regions and from 6.8 to 3.4 in the
    metros; in the meshes, from 62 to 7.5 at 16 links and from 267 to 27 at
    32.
*   **A late loss of reach.** In one metros cut run of eighteen, two nodes'
    leases still crossed a drained link when its passive span closed it,
    two minutes after its paths went stale, and a pair went unreached until
    the leases moved: the reach recovered at 830 seconds. The other
    seventeen recovered at 10 seconds, as today's nine did.
*   **Mutations:** 17 of 19 killed. The two survivors record a send toward a
    neighbor that has not enrolled, which the pass's end drops anyway.
