# Send Each Route Once and Refresh It Every Minute

*   Status: retired
*   Date: 2026-11-18
*   Intents: [product](/docs/00-intent/product.md)

[TOC]

## Context and problem statement

Every five seconds a node sends each active neighbor its whole beacon set,
each route a PCB signed and sent in its own RPC, and each core originates on
every link ([beacon.go](/pkg/core/controlplane/beacon.go)). An origination
carries a new timestamp, so every route downstream changes every pass and is
signed and verified anew. A node sends d × (O + d − 1) PCBs a pass, for d
active links and O cores:

*   **Static full meshes:** a node's control traffic is 13.5 kB/s at 8
    links, 62 at 16, and 267 at 32, 2.1 Mbit/s, 92–98% of its inter-node
    bytes. A beacon costs about 1.4 kB on the wire for a 0.5 kB PCB.
*   **The behavior labs:** beacons are 84% of the control traffic in the
    regions lab and 80% in the metros lab.
*   **The cap:** eight active links bound this fan-out
    ([ADR-0017](/docs/01-adrs/0017-form-topology-with-measured-neighbor-utility.md),
    decision 1).

The resend does three jobs. It carries a change within a pass. It keeps a
route qualifying: a route qualifies while its newest copy arrived within
three passes
([ADR-0036](/docs/01-adrs/0036-select-beacons-per-origin-and-link.md),
decision 2), so a route whose beacons stop leaves every set fifteen seconds
later. And it repairs whatever a receiver did not store, for any reason: a
node that has not pinned the TRC accepts beacons but keeps the freshest as its
bootstrap route alone, and stores the ones the next pass after its
enrollment brings.

How should a node send its beacons so that their cost falls by an order of
magnitude, and the network settles as it does today?

## Decision drivers

*   **Cost:** traffic and signing fall by an order of magnitude at the
    links the cap allows.
*   **Settling as today:** the regions, metros, NAT, and site labs settle as
    today, and cuts, delay changes, and restarts are answered as today.
*   **The draft's wire:** no RPC beyond the draft's own.
*   **Repair without help:** a receiver that lacks a route gets it back.

## Considered options

*   **A longer uniform interval:** every pass at 15 or 30 seconds.
*   **Delta:** a core originates on each link once per refresh; each pass
    sends a neighbor only the routes the link has not delivered or holds an
    older origination of, recording every send that succeeded.
*   **Delta with the directory's link state:** a route also leaves once the
    node directory stops naming a link it crosses.
*   **Delta with expiry withdrawals:** a sender that drops a route sends it
    re-signed to expire early.
*   **A digest each pass:** delta, and each pass names every route of the
    set; the receiver drops that link's routes the digest does not name and
    reports those it lacks, which the sender sends again.
*   **Change-only with a route list:** the digest sent only when the set
    changes, and with each refresh.
*   **Delta recording only what an enrolled neighbor accepted.**

## Decision outcome

Chosen option: **delta recording only what an enrolled neighbor accepted**,
with a refresh every minute, realized as follows:

1.  **A link records what its neighbor holds.** For each route of a
    neighbor's set, the link records the origination it delivered. A pass
    sends the routes it holds no record of, and those whose candidate holds
    a fresher origination; a route that leaves the set loses its record.
2.  **Only an enrolled neighbor's deliveries count.** A neighbor that has
    not enrolled stores no beacon: its link records nothing, and it is
    offered the founder's routes every pass, as it is today. A delivery
    counts once the neighbor accepted it; a failed or refused one goes
    again at the next pass. A link that is down, passive toward its enrolled
    neighbor, or gone at a pass, or whose neighbor shows as not enrolled,
    loses its records, so its return brings everything anew.
3.  **A receiver refuses what it does not store.** A pinned node refuses a
    beacon over a passive link, so its sender records no delivery.
4.  **The cores refresh every route once a minute,** the draft's floor for
    core beaconing (Section 2.3.4): a core originates on a link once its
    last origination there is a minute old, and at once on a link that holds
    no record of one or whose neighbor has not enrolled. A new route still
    crosses a hop within a pass.
5.  **A route qualifies for two refreshes.** A route qualifies while its
    newest copy arrived within two origination intervals, so a route whose
    beacons stop leaves every set two minutes later. A down link's routes
    stop qualifying after three propagation intervals, fifteen seconds, as
    they do today, and qualify again once it is up.
6.  **The labs judge it:** the regions and metros settled benchmarks, the
    NAT and site labs, the cuts, the delay raise, and a restarted peer,
    against today's build, beside the scaling lab's traffic.

This narrows ADR-0036's decision 2: a route qualifies for two origination
intervals after its newest copy arrived, and a down link's routes for three
propagation intervals.

### Positive consequences

*   Control traffic per node falls from 11.9 to 4.0 kB/s in the regions lab
    and from 6.8 to 3.4 in the metros lab; in the meshes from 62 to 7.5 at
    16 links and from 267 to 27 at 32. Signing and verification fall with
    the PCBs.
*   The network settles as today. Over nine runs each, the metros settled
    in 6.0 minutes against 5.8, and the regions in 8.7 against 8.5. The NAT
    and site labs settle in today's time, reaching every pair, cuts recover
    within ten seconds, and the delay raise and a restarted peer fare as
    today, the peer recovering in 12.9 seconds.
*   Nothing on the wire changes.

### Negative consequences

*   A route its sender stops offering leaves two minutes later, against
    fifteen seconds. A dead link's paths fail over through the data plane,
    as they do today.
*   A declaration of latency rides the origination it extends, up to a
    minute late.
*   A neighbor that restarts with its chain faster than a pass sees its link
    down gets each route at its next origination, up to a minute later,
    serving its persisted segments meanwhile.
*   A node holds a record per route and link.
*   The cost stays quadratic in the links: a node sends d × (O + d − 1) PCBs
    per refresh. Bounding the per-neighbor set is a decision of its own.
*   In one metros cut of nine, two leases still crossed a drained link when
    it closed, and a pair went unreached until they moved, 830 seconds after
    the cut; today's nine runs recovered within ten seconds.

## Pros and cons of the options

Scratch builds ran each option's settled benchmarks three times, beside
today's build.

### A longer uniform interval

*   Good, because it changes one constant.
*   Bad, because discovery and repair wait an interval per hop: the metros
    settled in 24.1 minutes at 15 seconds and 24.8 at 30, against 5.4.

### Delta

*   Good, because it sends only changes, with no new RPC.
*   Bad, because it records as delivered what a neighbor that had not
    enrolled could not store, and sends it again only with a fresher
    origination: the metros settled in 19.5 to 26.1 minutes, and the NAT and
    site labs timed out waiting for the nodes to pin the TRC naming both
    cores.

### Delta with the directory's link state

*   Bad, because the routes that must leave are those a sender stopped
    offering, which still work and which the directory keeps naming: the
    metros settled in 25.7 minutes.

### Delta with expiry withdrawals

*   Bad, because withdrawals repair nothing: the metros settled in 15.1
    minutes, and the NAT and site labs timed out. With the repair gap
    closed, they settled the metros in 8.5 minutes over three runs, against
    7.2 over nine without them.

### A digest each pass

*   Good, because a fault heals within a pass: the metros settled in 6.5
    minutes.
*   Bad, because it needs a new RPC and sends one per neighbor each pass,
    12 to 17 kB/s per node at 16 links.

### Change-only with a route list

*   Good, because it settles as today, the metros in 5.7 minutes, at the
    least traffic: 6.0 kB/s at 16 links and 19 at 32.
*   Bad, because it needs a new RPC and the list's encoding. Of the list's
    two jobs, repair was the one that mattered: with removal but no repair
    the metros settled in 14.8 minutes, with repair but no removal in 6.2.

### Delta recording only what an enrolled neighbor accepted

*   Good, because it closes the repair gap where the record is written, on
    the draft's RPC: the metros settled in 6.5 minutes against 5.8 over nine
    runs each, and the NAT and site labs passed all their runs. Resetting a
    neighbor's records when it enrolled instead missed the founder's first
    origination toward the second core, sent before that core could store
    it: a joiner whose only parent was that core got no route through its
    first minute and stayed stranded, and the NAT and site labs passed three
    subtests of eight.
*   Bad, because its traffic exceeds change-only's at many links, 27 kB/s
    against 19 at 32, the overhead of an RPC per PCB.
