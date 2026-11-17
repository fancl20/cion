# Keep a Dialable Neighbor in Each Directory on a Passive Link

*   Status: proposed
*   Date: 2026-11-11

[TOC]

## Context and problem statement

Two needs tie a node to the dialable nodes of each directory a punch runs
in:

*   **A punch needs a reflector at both ends:** an established neighbor that
    reports itself dialable there
    ([ADR-0030](/docs/adrs/0030-punch-through-both-nats.md), decision 3). A
    node behind a NAT with no dialable neighbor can neither punch nor be
    punched.
*   **A node learns its directory over its links:** entries flood along
    links, and each link catches its two ends up
    ([ADR-0032](/docs/adrs/0032-replicate-the-node-directory-on-every-node.md),
    decision 4). A node with no link left in a directory stops signing
    there, and its view drops each entry a lifetime after its signing, 15
    minutes today. It then knows no dialable node to dial, and dials only
    what its table holds
    ([ADR-0017](/docs/adrs/0017-form-topology-with-measured-neighbor-utility.md),
    decision 8).

[Proposal 0133](/docs/proposals/0133-keep-the-last-link-to-a-reflector-in-each-directory.md)
keeps the last up link to a reflector in each directory a punch runs in,
and only a down verdict retires it. The kept link holds one of the cap's
eight slots (ADR-0017, decision 7) and carries beacons and paths, though the
link policy found the paths do not need it. A broken one is not replaced.
Each punch reflects off the first reflector in the directory's order, by
ISD-AS, which may lie across a continent while a nearby one is linked; a
binding request waits half a second for each of its three attempts.

The cap bounds beaconing fan-out (ADR-0017, decision 1;
[ADR-0036](/docs/adrs/0036-select-beacons-per-origin-and-link.md), decision
6). A link that carries no beacons costs its liveness and the directory's
traffic, which every link carries: about one entry per node of the
directory every five minutes.

How should a node keep its reach to each directory's dialable nodes without
spending the slots that paths compete for?

## Decision drivers

*   **Reach outlives the link policy:** what reflection and the directory
    need holds whether or not paths need the link.
*   **The slots go to paths:** the cap's slots go to links that carry
    beacons.
*   **Recovery from what the node holds:** a node that loses its dialable
    neighbor regains one without help.
*   **Dialable nodes bear a known load:** they are few, and every link to
    them costs them.
*   **One way into the paths:** a link starts carrying paths only through
    the promotion's tests and coordination
    ([ADR-0037](/docs/adrs/0037-coordinate-link-changes-through-the-node-directory.md)).

## Considered options

*   **Keep the last reflector active,** as today.
*   **Reflect off any dialable node, unlinked:** the acceptor answers any
    binding request.
*   **One passive link per directory:** a link that carries no beacons.
*   **Two passive links per directory.**

## Decision outcome

Chosen option: **one passive link per directory**, realized as follows:

1.  **A link is active or passive.** An active link is a link as today. A
    passive link carries no beacons: neither end sends one over it, but a
    proposed link's initial beaconing (decision 9) and those to a neighbor
    that has yet to enroll, which bootstraps over them, and any other beacon
    arriving over it is stored nowhere, so no lasting path crosses it. A
    passive link is proposed, draining, or dormant. Both ends hold the link
    in one mode, and a change of mode is asked over the link, the mode named
    in full, and answered.
2.  **A passive link serves all but beaconing.** Its liveness runs as any
    link's, keeping the NAT's mapping open; the directory floods and catches
    up over it (ADR-0032, decision 4); and its neighbor serves the node as a
    reflector (ADR-0030, decision 3).
3.  **Each node keeps a link to a dialable node in each directory a punch
    runs in,** a directory that holds an entry of an undialable node. One
    suffices: the link keeps the directory current, a punch needs one
    reflector, and a node that loses the link dials another dialable node,
    which needs no reflector. An active link meets the floor, and a passive
    one where no active link does.
4.  **The floor's last link is demoted, not retired.** Where the link
    policy would retire the node's last link to a dialable node of such a
    directory, as useless or displaced at the cap, it turns the link
    passive, announced and coordinated as a retirement is (ADR-0037). Kept
    past its drain, it is dormant, and turns active only as a dormant link
    does: by the promotion's tests on its pairs, announced and coordinated
    (decision 10). It retires once another link to a dialable node of its
    directory serves, or once its verdict stays down.
5.  **A broken floor is restored within a window.** When a directory's last
    link to a dialable node goes down, or its peer retires it, the node
    dials, at its next window, the dialable node there with the least round
    trip it measured, the next one on a failure, while its view shows any;
    the new link is passive. The node keeps it until it breaks, whatever
    faster node appears. Past its view, the node dials what its table holds
    (ADR-0017, decision 8).
6.  **A punch reflects off the fastest.** Of the node's up links, active or
    passive, to nodes dialable in the directory, the punch's binding request
    goes to the one with the least round trip the node measured.
7.  **Passive links count apart.** The cap counts active links, and so does
    ADR-0017's floor of two up links: a passive link carries no lasting
    path, so it is neither a path's slot nor its redundancy. A dialable node
    admits passive links up to a bound of their own, above the cap, and
    refuses past it; the asker turns to the next dialable node.
8.  **The labs judge it:** the NAT labs, settled and with the founder down;
    a lab in which the dialable node that a node behind a NAT keeps leaves;
    a lab of many nodes behind NATs per dialable node, for the bound; and
    the labs of decisions 9 to 11: a node behind its own full line buys no
    link, a proposed link's pairs promote what they prove, and a drain keeps
    the flows that crossed the link.
9.  **Every link starts passive, and a promotion proposes one.** A
    handshake leaves a link passive at both ends, but where its node holds
    fewer active links than the floor: the link request that confirms it
    then asks for it active. The link policy turns a link active at once
    where the floor of active links or a stranded tier needs it. A priced
    case is decided as a promotion is today, on the candidate's binding
    requests, announced, held, coordinated, and where the cap holds a slot
    or a link to evict; but it proposes its link: it dials it asking for the
    proposed mode, and each end sends its initial beaconing over it once,
    the beacons it would send an active neighbor. Their paths serve as a
    promoted link's would, and go stale within five minutes unless the link
    is promoted.
10. **A proposed link proves itself before it takes a slot.** Either end
    promotes a proposed link to active, at the cap once the eviction's pick
    leaves, as soon as either proves it: its pairs, the echoes the node
    sends each window over the link, each back to back with one over the
    route the link would beat, pass the promotion's tests and hold; or data
    crosses it in each window of the hold. A queue in the node's own line
    reaches both echoes of a pair alike, so pairs across that line beat no
    route through it. Traffic that moves onto the link's paths quiets the
    route its pairs read, and proves the link itself. So that a link behind
    the node's own full line draws no traffic as a path that reads cool only
    because it is empty, the node marks what comes back over its passive
    links while any of its links was throttled within the reading's span,
    and a lease takes their paths only where every path reads hot. A
    dormant link, neither proposed nor draining, is promoted on its pairs
    as a promotion is: announced, held, and coordinated.
11. **Every link leaves passive.** A retirement turns the link draining. No
    beacon crosses it from then, so the segments across it go stale within
    five minutes everywhere, and a lease leaves a stale path once a fresh
    healthy one serves. The link closes once its paths have gone stale, and
    only the floor or a stranded tier turns it active meanwhile. A proposed
    link closes so if it has not been promoted, and its candidate waits on
    the node's retry schedule before a promotion proposes it again. A link
    whose verdict stays down closes at once.

This narrows ADR-0017's decisions 6 and 7, ADR-0036's decision 6, and
[ADR-0039](/docs/adrs/0039-let-paths-react-links-settle-and-clusters-hold-still.md)'s
principle 6 to active links, and ADR-0030's decision 3 to the fastest reflector.
It changes the beaconing loops that
[ADR-0009](/docs/adrs/0009-keep-a-minimal-node-core-and-move-everything-else-to-apps.md),
decision 1, keeps in the core: they send over, and accept from, active links,
and send each end's initial beaconing once over a proposed link. It replaces
proposal 0133's rule. ADR-0032's decision 4 stands: entries travel along every
link. Decisions 9 to 11 keep ADR-0017's decision 5 as the proposal of a priced
link, add its promotion on its pairs or its traffic, and give
[ADR-0043](/docs/adrs/0043-grow-capacity-between-nodes-under-load.md)'s drain
its form.

### Positive consequences

*   A proposed link serves paths as soon as today's promoted one would, but
    takes a slot only once its pairs, its echoes read beside the route's at
    the same moments, or its traffic prove it; a link behind the node's own
    full line proves neither.
*   A node behind a NAT keeps a reflector and a current directory whatever
    the link policy decides, and regains both within a window of losing
    them, with no punch.
*   The kept link takes none of the cap's slots and carries no beacons.
*   A punch's binding request waits on the shortest round trip among the
    node's reflectors.
*   A dialable node holds one passive link per node behind a NAT that has
    no active link to a dialable node, not two.
*   A link leaves without dropping traffic: turned passive, it carries the
    paths that cross it until they go stale, five minutes after its last
    beacon, and then closes. ADR-0043's drains take this step, which moves
    every node's paths off the link, not the node's own leases alone.

### Negative consequences

*   The beaconing loops in the core read each link's mode and send a
    proposed link's initial beaconing: a core change that no draft asks for.
*   The link service carries the mode, and both ends must agree on it.
*   A passive link still carries its liveness and the directory's traffic,
    and a dialable node pays both for each one, up to its bound.
*   Between a floor link's break and its replacement, no punch runs in that
    directory, for up to a window.
*   Nodes that keep their passive links on one dialable node redial
    together when it leaves; their windows, apart at every node, spread
    them.
*   A passive link that paths come to need waits for the promotion's tests,
    where the active link it replaced served at once.
*   A proposed link carries paths for up to five minutes before it holds a slot:
    its initial beaconing beyond what the cap bounds, and, where the link proves
    nothing, a handshake and paths every node takes and then leaves.
*   A priced link turns active about a minute and a half after today's
    promotion would turn it active, once its pairs' verdict has held: the
    capacity a lasting load buys carries less of it at first, and a network
    settles minutes later.
*   While a node's links run hot, the flows that take its passive links'
    paths are paced as hot until the link turns active.
*   A lease leaves a stale path once a fresh one serves, which beaconing's
    own choices also trigger.

## Pros and cons of the options

### Keep the last reflector active, as today

*   Good, because it exists, and needs no mode.
*   Bad, because the kept link holds one of the cap's eight slots, and
    carries beacons and paths the link policy found the paths do not need.
*   Bad, because a broken one is not replaced: the node holds no reflector
    until its link policy buys a link to a dialable node for its paths.

### Reflect off any dialable node, unlinked

*   Good, because no link is needed: the acceptor answers any binding
    request.
*   Bad, because the directory travels over links: a node whose links all
    leave a directory drops its entries a lifetime after their signing, and
    with them every dialable node it could reflect off or dial. The labs,
    whose nodes never change, do not show it.

### One passive link per directory

*   Good, because reflection and the directory outlive the link policy
    without taking a slot.
*   Good, because one link keeps the directory current, and a dial that
    needs no reflector replaces a lost one.
*   Bad, because the core's loops read the mode, and the wire carries it.

### Two passive links per directory

*   Good, because punches go on through one link's break, and one link
    survives a replacement that keeps failing for a whole lifetime.
*   Bad, because dialable nodes hold twice the passive links.
*   Bad, because a failure of the node's own uplink takes both.
