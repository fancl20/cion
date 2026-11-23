# Start every link passive

*   Status: implemented
*   Date: 2026-11-17
*   ADRs: [ADR-0037](/docs/01-adrs/0037-coordinate-link-changes-through-the-node-directory.md), [ADR-0043](/docs/01-adrs/0043-grow-capacity-between-nodes-under-load.md), [ADR-0044](/docs/01-adrs/0044-keep-a-dialable-neighbor-in-each-directory-on-a-passive-link.md)

[TOC]

## Summary

This proposal implements the passive links of
[ADR-0044](/docs/01-adrs/0044-keep-a-dialable-neighbor-in-each-directory-on-a-passive-link.md),
takes them where its closing paragraph points, and gives the slow stage of
[ADR-0043](/docs/01-adrs/0043-grow-capacity-between-nodes-under-load.md) its drain.
Every link starts passive, carrying no beacons, and turns active at once below
the floor of active links. A promotion, decided as today, proposes its
candidate's link: passive, with each end's initial beaconing sent over it once,
so its paths serve as a promoted link's do today. A proposed link is promoted to
active once its own echoes, each taken beside an echo over the route it would
beat, or the traffic it carries prove it. A link the link policy retires turns
passive first, and closes once the paths that crossed it have gone stale. Each
node keeps a link to a dialable node in each directory a punch runs in, passive
where no active one serves. Nodes without this proposal are not kept working
beside those with it.

Today:

*   **A link carries beacons from its handshake.** The beaconer originates
    and propagates over every live, named link whose verdict is up, and
    accepts a beacon over any live entry that names its sender
    ([beacon.go](/pkg/core/controlplane/beacon.go)). The entry's state says
    only whether the authenticated link request landed; a candidate that the
    rendezvous exchange seeded carries beacons as an established link does.
*   **A promotion links on the candidate's binding requests.** The
    promotion's tests weigh the candidate's direct side, read from binding
    requests to its rendezvous socket, against what its routes deliver, and
    the link it buys carries beacons at once. In the full-line lab of
    [proposal 0140](/docs/03-changes/0140-add-links-where-load-lasts-and-cut-none-for-it.md),
    a node whose own line is full announced a link across that line in 3 of
    13 runs, and bought it in one: three binding requests back to back a
    window read the line's swings less often than the routes' probes did,
    retried their losses away, and kept their samples from before the load.
    In a variant that stopped the load, the node bought the link 11 minutes
    after it ended, on routes whose offers still held their loaded probes.
*   **A retirement closes the link at once.** The retiring end's write takes
    the link out of the data plane; the far end hears its liveness fall
    silent and retires the link three windows later. The flows over it fail
    over on loss, and every node's paths across it break before beaconing
    replaces them.
*   **The last reflector stays active.** [Proposal 0133](/docs/03-changes/0133-keep-the-last-link-to-a-reflector-in-each-directory.md)
    keeps the last up link to a reflector in each directory a punch runs in:
    it holds one of the cap's eight slots and carries beacons the link
    policy found no path needs, and a broken one is not replaced.

This proposal adds:

*   **Four modes.** A link is active, or passive in one of three modes:
    proposed, draining, or dormant. A passive link carries no beacons but a
    proposed link's initial beaconing, sent once each way, and takes no slot
    of the cap; it keeps its liveness, carries the directory, serves as a
    reflector, and forwards every packet as any link does. Every link starts
    dormant, and both ends change its mode by the link request, which
    carries the mode, asked and answered.
*   **A promotion proposes a link.** A promotion is decided as today, but
    its link opens proposed, and each end sends its initial beaconing over
    it once, so the proposed link's paths serve as a promoted link's would,
    and go stale within five minutes. Either end promotes the link to active
    once the promotion's tests pass on its pairs, its echoes each back to
    back with an echo over the route it would beat, or once data keeps
    crossing it. Below the floor and for a stranded tier, a link turns active
    at once, a joiner's from its handshake.
*   **A drain before closing.** A link the link policy retires turns
    draining. Its paths go stale within five minutes, the leases on them move
    to fresh ones, and the link closes.
*   **ADR-0044's floor:** a passive link to a dialable node in each directory
    a punch runs in, restored at the next window when it breaks, and punches
    reflected off the fastest reflector.
*   **Labs:** the full-line lab back in CI, a pairs lab, a drain lab, the
    NAT labs of ADR-0044's decision 8, and the hub and settled benchmarks.

## Motivation

A link does two jobs today that need not go together: it is the channel two
nodes reach each other on, and the hop that every node's paths may cross.
The first is cheap, and serves the directory, the reflectors, and the
link's own measurement; the second bounds beaconing's fan-out, and is what
the cap rations. Holding the first without the second lets a node try a
link's paths before it spends a slot on them, and lets paths leave a link
before the link goes.

### Goals

*   A link carries beacons only once both ends turned it active, but a
    proposed link's initial beaconing, and a slot of the cap goes only to an
    active link.
*   A link takes a slot only once its own echoes, each beside an echo over
    the route it would beat, or its traffic prove it: in the full-line lab,
    through the load and two reading spans after it, the node behind the full
    line turns no link to the far node active.
*   Under lasting load the link policy buys the links that carry it around a
    slow hop: in the hub lab, the links bought, the delivery, and the
    uplink's wait within the runs' spread of proposal 0140's.
*   A retirement drops no traffic: a flow over a link the link policy
    retires keeps arriving while its lease moves off the link.
*   A node behind a NAT keeps a reflector and a current directory whatever
    the link policy decides, and regains both within a window of losing
    them.
*   A settled network changes no link it did not change before: in the
    settled benchmarks, the link changes within the runs' spread of proposal
    0140's.

### Non-goals

*   **Nodes without this proposal.** The link request's mode, the store's
    field, and the beaconer's rules change together; every node of a
    network runs this proposal or none does.
*   **Telling a peer of a close.** A passive link still closes silently: its
    far end retires it on its verdict.
*   **Measured proof for the floor and stranded cases.** They buy
    reachability, not delay, and turn a link active at once.

## Design

### The modes

`links.Link` gains `Mode`, which both ends hold alike: `ModeActive`, or one
of the three passive modes, `ModeProposed`, `ModeDraining`, and
`ModeDormant`. Every entry starts dormant where a handshake writes it: the
rendezvous acceptor's, the punch's, a promotion's own entry, and the joiner's
seeds; the link request that confirms it writes the mode it asks for at both
ends. The file provider's entries, which an operator vouches for, start
active. The store keeps the mode, and `bus.LinkState` reports it beside each
link's verdict.

A passive link:

*   carries no beacons but a proposed link's initial beaconing and the
    bootstrap's (below); any other beacon arriving over it is dropped;
*   keeps its liveness and its brake's echoes, and carries the directory's
    floods and catch-ups (ADR-0044, decision 2);
*   serves as a reflector, and carries the link service and every one-hop
    exchange;
*   forwards every packet the data plane hands it, as any link does: a
    path that crossed it while it was active keeps working until it is
    gone;
*   has the data that comes back over it marked while its node runs hot
    (below).

The passive modes:

*   **Proposed:** a link a promotion proposed; the paths its initial
    beaconing brings serve while it waits for proof.
*   **Draining:** an active link the link policy retired; its paths go stale.
*   **Dormant:** any other: a floor's, a seed's, a last reflector's once
    its drain ends, or one a handshake left passive. It carries no paths.

### The exchange

The link request and its reply carry the mode, one of the four: the request
names the mode its sender asks the link to hold, and the reply the mode the link
holds once the acceptor handled it. The acceptor infers no mode; it writes the
one asked for, as it grants it. The request is each end's whole side of the
link, so a node changes a link's mode by requesting the link again, from either
end: the same request, the mode the only field that changes. It rides the link's
own one-hop path and the authenticated channel, as the link request does today,
under its admission rate.

*   **Activation** is granted while the acceptor's active links are fewer
    than the cap, and refused past it; the link then keeps the mode it held.
*   **A passive mode** is always granted: a node may always stop beaconing.
*   **Admission** of a new peer holds its link in the mode asked for, or
    dormant where its activation is refused. A link it holds passive counts
    against the passive bound, and is refused past it.
*   The acceptor writes the mode before it answers; the asker writes the
    mode the reply names. A request unanswered within the establishment's
    bound leaves the asker's mode as it was, but a drain, which the asker
    holds all the same.

A link the floor or a stranded tier turns active is linked active in one
request. The link request that confirms a candidate, a joiner's seed or a
stranded node's revived entry, asks for the link active while its node holds
fewer active up links than the floor: the floor's activation, at once. The
confirm pass that re-requests each established entry at a restart asks for
the mode the entry holds, so a restart finds both ends in one mode.

Two ends can disagree only where an answer was lost. Beacons then cross the
link one way at most, beyond a proposed link's initial beaconing, so the
link carries no lasting path, and the end that holds it active spends a
slot. Each node's directory entry names only its active links
([ADR-0037](/docs/01-adrs/0037-coordinate-link-changes-through-the-node-directory.md),
decision 7), so a node that holds a link active while its peer's entry,
signed after the activation, names none requests the link again: a refusal
turns its side to the mode the peer holds, and no answer turns it draining.

### Beacons ride active links

*   **Sending.** The beaconer originates and propagates over active links.
    Over a passive link it sends two kinds:
    *   **Initial beaconing.** Each end of a proposed link sends over it,
        once, the beacons it would send an active neighbor: an origination
        on a core, and a propagation. Each end sends it once it declares
        the link's delay, which the beacons' entries carry, so the paths
        they bring rank beside the others and are probed: the proposer
        declares it at the proposal, from the candidate's direct side, and
        the other end at its next window. Neither sends again while the
        link stays passive, so the paths the initial beaconing brings go
        stale within `StaleAfter` unless the link turns active.
    *   **The bootstrap's.** The beacons to a neighbor that has not
        enrolled go over that neighbor's link whatever its mode, for a
        joiner, or a core the TRC names that has yet to enroll, enrolls
        over the route they bring. They put no path across the link for any
        other node: the neighbor stores none of them, and once it enrolls
        its link is passive until turned active.
*   **Receiving.** A beacon over a passive link is stored only where the
    link is proposed: its initial beaconing. A node that has not pinned the
    TRC records it to bootstrap over, as today, and a pinned core records
    the route to the founder it brings, which its enrollment aims at.
*   **The beacons a node propagates and registers** are those whose ingress
    is an active link or a proposed one. A registration pass, a minute
    apart, takes every route that arrived since the pass before, so the
    routes of the initial beaconing, which arrive once, are registered.

### What counts where

*   **The cap** of eight counts active links. Passive links count against a
    bound of their own, `PassiveBound`, sixteen: proposed, draining, and
    dormant ones alike.
*   **The floor** of two up links counts active links: a passive link
    carries no lasting path, so it is neither a path's slot nor its
    redundancy.
*   **The acceptors**, the rendezvous exchange, the punch, and the link
    request, admit a new peer while their passive links are fewer than the
    bound, and refuse past it; the asker turns to the next candidate.
*   **The stranded node's revival** dials what its table holds while its
    passive links are fewer than their bound: a revived entry is a
    candidate, passive until its confirm.

### Activation

Below the floor, and for a stranded tier, the link policy turns its pick
active at once: the link to it if one serves, passive, else a new one, linked
and turned active in the same window. Reachability needs no proof, and a
passive link whose liveness stands up reaches its peer whatever its echoes
read. Where the pick's peer refuses, at its cap, the next reachable
candidate's link turns active in the same window.

Below the floor, a node's confirm of a candidate asks for the link active
too, so the floor needs no window where a handshake lands. A joiner's first
links carry beacons from its handshake, as today, and a node that boots
beside the nodes joining through it, as a network's first cores do, serves
them the founder's routes before their candidate windows end.

The priced cases, a second route for a single-route tier and a beaten price,
are decided as a promotion is today. The promotion's tests run on the
candidate's binding requests against its offer; a beaten price is announced
from its first window better and held for `PromoteWindows` windows, a second
route held for the pair's drawn windows, with the coordination's waits, and
only where the cap holds a free slot or a link the eviction would pick. Where
today's promotion would turn a link active, the link policy proposes the link
instead: it dials the candidate asking for the proposed mode, so the link's
paths serve within a registration pass of its handshake, as a promoted link's
do today. A candidate the node already holds a dormant link to is weighed on
that link's pairs alone, below.

Either end promotes a proposed link where the clusters allow it, at the cap
once the link the eviction picks leaves, as soon as either proves it:

1.  **Its pairs.** Each window, the node echoes the peer `PairsPerWindow`
    times, seven, over the link and over the route the candidate is priced
    by, the member's cheapest offering route that avoids the link, the two
    echoes of a pair back to back. The link's echoes read and bound as a
    direct side does, and the route's as a price, each over the pairs alone,
    the route's charged its transit penalty. The promotion's two priced cases
    then weigh the link's estimate against the route's, and a verdict better
    holds for `PromoteWindows` windows: a second route's drawn windows passed
    before its proposal.
2.  **Its traffic.** Data crossed the link, either way, in each of
    `PromoteWindows` windows in a row: the leases its paths drew stayed on
    them. Control messages, the link's echoes, and probes are not data.

The promotion moves no path the link's initial beaconing did not bring, so it
takes none of the window's one change, but where its eviction takes an up
link. Both ends weigh the link, and the first activation serves both: a node
reads the link's entry again before it promotes it, and leaves a link its
peer turned active since the window read the table.

The pairs share their moments. A queue in the node's own line, and its
losses, reach both echoes of a pair alike, so neither side reads a quiet
moment the other missed, and neither keeps samples from a span the other
does not cover. Seven pairs a window give the 80th percentile its upper
bound from the second window, the fourteenth answered pair, so their
verdict's hold stands about a minute and a half after the link was proposed,
within the five minutes its paths serve.

Under load the two proofs cover each other: traffic that moves onto the
link's paths quiets the route its pairs read, and stays to prove the link
itself. Where the node's own line carries the load, a passive link must not
draw the traffic as a path that reads cool only because nothing crosses it
yet. While a link the node holds has been throttled within the last
`ReadingSpan`, the node marks every packet that comes back over its passive
links and can carry a mark, the probes' replies among them, so a lease reads
their paths hot and takes one only where every path reads hot, and then by
price. A lease leaves a hot path for a cool one where one serves, so the
traffic of a node that runs hot proves a link only where every other path
runs hot too; elsewhere the link's pairs decide. The marks pace the flows on
the link too, until it turns active.

A passive link the node dialed closes once its span ends, `StaleAfter` and one
window after it was established or turned passive, unless it turned active or
serves as its directory's last reflector, which the node then holds dormant,
its paths gone stale. A proposed link that closes so backs its candidate off:
the promotion proposes no link to it again until the node's retry schedule
allows, from one span doubling up to an hour, and the node's promotion of a link
to it clears the wait. A passive link a peer dialed is the peer's to close, as a
link a peer dialed is the peer's to judge today: its verdict retires it once the
peer's close silences it, so the floor link a node behind a NAT keeps to a
dialable node stands at both ends.

The node sends pairs over every passive link it holds but a draining one:
proposed and dormant alike, whichever end dialed it. A dormant link's pairs
promote it as a promotion does: their verdict better is announced, held, and
coordinated, for its promotion brings paths that last. Traffic proves a
proposed link alone, for a dormant one carries no paths.

### Retirement

A useless retirement and an eviction drain the link instead of closing it.
The node asks the peer to turn the link draining, announced as a retirement
is today. From then:

1.  No beacon crosses the link, so the segments across it go stale within
    `StaleAfter`, five minutes, everywhere.
2.  Every lease on a stale path moves to the best fresh healthy path, below.
3.  The link closes once its span ends, `StaleAfter` and one window after
    it turned draining. Meanwhile only the floor or a stranded tier turns it
    active, at either end: no pairs cross it, and its traffic, the leases
    still leaving it, proves nothing.

A link whose verdict stays down retires at once, as today: it carries
nothing to drain. Closing retires the entry at the end that dialed the link,
once its span ends, whatever the link's verdict then; the far end's verdict
retires it there, as today.

The dialing end counts a passive link's span from the window it finds the
link passive, and a node that restarts counts it from the window it finds
the link. The far end keeps the link, and the paths across it, until that
close.

### Leases leave stale paths

A lease leaves its path at once when the path reads stale and a fresh healthy
path serves: the beacons stopped refreshing it, because a link it crosses
turned passive, went down, or beaconing selects others. Today a stale path
keeps its lease while it answers its probes, and its traffic stays on it
until its hop fields near their expiry.

### The directory's floor

ADR-0044's decisions 3 to 6:

*   In each directory a punch runs in, one that holds an entry no rendezvous
    exchange reaches, a node keeps a link to a dialable node there. An
    active link meets the floor, and a passive one where none does.
*   The floor's last link drains where a retirement would, but does not
    close: once its span ends, it is dormant.
*   When none serves, because it went down or its peer closed it, the node
    dials at its next window the dialable node there with the least round
    trip the window measured, and the next one on a failure. The new link
    is dormant, and stays until it breaks. The nodes' windows, apart at
    every node, spread the nodes that lost one dialable node.
*   A punch reflects off the fastest up link to a node dialable in its
    directory, active or passive.

This replaces proposal 0133's rule.

### Announcements

ADR-0037's announcements cover what moves paths. A promotion is announced from
its first window better, as today, until its link is proposed; a node whose
peer proposed the link announces none, and ends an announcement it made
unrecorded, as one whose link landed. A dormant link's promotion, which makes
its paths last, is announced as a promotion, and a drain as a retirement. A
proposed link's promotion, at either end, the pairs, and a close move none,
and are not announced. An entry names only active up links, so a pair counts
as linked for the coordination only while its link is active; the paths its
initial beaconing brings reach every node's prices before then.

### The link request, not a call of its own or a beacon

The mode could travel in a call of its own beside the link request, asked
and answered over the link. It would duplicate what the link request
already does — authenticate the caller, find its entry, write it, and
answer — and leave a restart's confirm pass blind to the mode, so two ends
could disagree from a restart on.

The activation could ride the beacons instead: a beacon arriving over a
passive link would turn it active. It needs no new message, but:

*   an acceptor at its cap can refuse only by beaconing nothing back, which
    the asker cannot tell from a neighbor with nothing to propagate;
*   the first beacon waits for the next propagation pass, and the link's
    modes differ until the acceptor's answering beacon arrives;
*   a proposed link's initial beaconing would turn it active at once,
    before its pairs or its traffic prove it.

The link request answers each of these: it is asked and answered, lands in
one round trip, and carries each end's whole side, the mode with it.

### The labs

*   **The full line buys no link** (`TestFullLineBuysNoLink`), back in CI
    without the race detector, as the pairs and drain labs run: through the
    load and two reading spans after it, the joiner turns no link to C
    active; one may open with paths.
*   **Pairs** (`TestPairsPromoteWhatTheyProve`): a candidate whose link
    beats its routes is proposed, and is promoted at both ends once its pairs
    prove it.
*   **A drain** (`TestDrainKeepsTheFlow`): a flow over a link the link policy
    retires keeps arriving while its lease moves to a fresh path, and the
    link closes after.
*   **The NAT labs:** the NAT network settled (`TestNATNetworkReaches`) and
    with its founder down (`TestBenchNATFounderDown`); the dialable node that
    nodes behind NATs keep leaving (`TestNATNetworkRecovers`, its last
    phase); and nodes behind NATs sharing one dialable node, one more than
    its cap of active links (`TestBenchNATCrowd`), with the benchmarks, for
    its minutes of wall time would push the behavior labs past their budget.
*   **The hub benchmarks** and **the settled benchmarks** of the regions and
    the metros, five runs of each against proposal 0140.

### Packages touched

| Package                              | Change                                                            |
| :----------------------------------- | :---------------------------------------------------------------- |
| `pkg/modules/links`                  | `Link.Mode`, stored                                               |
| `pkg/libs/bus`                       | The link state's modes                                            |
| `pkg/core/controlplane`              | Beacons over active links, initial beaconing, the bootstrap's     |
| `pkg/core/dataplane`                 | Each link's data counted; marks over passive links when hot       |
| `pkg/modules/congestion`             | Whether the node throttled a link within the reading's span       |
| `pkg/libs/scion`                     | Leases leave stale paths                                          |
| `pkg/modules/topology/impl/measured` | The modes, counts, proposals, proofs, backoff, drains, and floor  |
| `pkg/modules/topology/impl/file`     | The vouched entries start active                                  |
| `proto/node/v1`                      | `LinkRequest` and `LinkReply` carry the mode                      |
| `internal/services`                  | Each link's mode to the data plane, its data to the selection     |
| `internal/testnetwork`               | The labs; the behavior labs count active links                    |

`docs/design/architecture.md` describes the modes, initial beaconing, the
proofs, and the drain. ADR-0044's closing paragraph, ADR-0043's decision 4,
and ADR-0017's decisions 5 to 7 change as the summary has it.

### Compatibility

None is kept. A node without this proposal beacons over links its peer holds
passive, which drops them, and names no mode in its link requests and
replies, which read as dormant, so its links stay passive at its peers.

## Alternatives

No separate alternatives section was recorded prior to the Change 0163 schema migration.

## Verification

### Test plan

*   **The store:** an entry keeps its mode, a drain's among them; the
    handshakes write dormant entries, the file provider active ones.
*   **The beaconer:** it originates, propagates, and accepts over active
    links, but the founder's beacons to an unenrolled neighbor, a bootstrap
    beacon before the TRC is pinned, and the founder's route a pinned core
    yet to enroll takes from a passive link; over a proposed link, each
    end's initial beaconing, sent once its end declares the link's delay,
    stored, propagated, and registered by the registration pass after it;
    nothing over a dormant or draining link.
*   **The link request's mode:** each mode written as asked, activation
    granted under the cap and refused at it, the link keeping its mode, a
    new peer admitted active under the cap, else dormant under the bound,
    an unknown mode refused, a candidate's confirm asking for it active
    below the floor, the mode a restart's confirm asks for, and a lost
    answer reconciled through the directory: to the peer's mode on a
    refusal, draining on no answer.
*   **The counts:** the cap and the floor count active links, the acceptors
    the passive bound.
*   **Proposing:** a priced case proposes its candidate's link where
    today's promotion would activate it, announced and held as today, and
    not where the cap has neither a slot nor a link to evict;
    the floor and stranded cases at once; the proposed link's delay declared
    at the proposal, and every passive link's each window.
*   **The proofs:** pairs back to back, read over the pairs alone, and
    promotion once their verdict's hold stands; promotion on data in each of
    `PromoteWindows` windows in a row, and not on control messages, echoes,
    or probes; the eviction at promotion; the window's change left to the
    priced cases; a dormant link's promotion announced; at the far end of a
    proposal, promotion on its pairs, no announcement, and an earlier one
    ended unrecorded; and no second promotion of a link the peer turned
    active.
*   **The marks:** every packet that can carry a mark and comes back over a
    passive link marked while a link of the node was throttled within
    `ReadingSpan`, and none once that span passes or the link turns active.
*   **The close and the backoff:** a passive link the node dialed closes at its
    span's end unless active or its directory's last reflector, which turns
    dormant; a proposed link that closes so holds its candidate off on the retry
    schedule, and a promotion clears the wait.
*   **The drain:** a retirement turns the link draining at both ends; the
    end that dialed it closes it after `StaleAfter` and a window, down or up,
    and the far end on its verdict; neither end pairs it, and only the floor
    or a stranded tier turns it active meanwhile.
*   **The leases:** a lease leaves a stale path once a fresh healthy one
    serves.
*   **The directory's floor:** kept, restored, and the fastest reflector
    picked.
*   **The labs:** as above.

### Implementation history

*   **A link starts active where its node lacks the floor.** With every
    seed passive until its node's first window, a node joining through the
    authoritative core in the site lab never bootstrapped: the core's own
    link to the founder stayed passive until its second window, so it had no
    founder's route to offer, the joiner's candidate expired at the core
    after its minute, and the joiner, whose probes of the core still
    answered, never dialed again. A candidate's confirm now asks for the
    link active below the floor, and a joiner's links carry beacons from its
    handshake, as before this proposal.
*   **The dialing end closes a passive link.** With both ends counting a
    span, the crowd lab's dialable node closed the floor links of the nodes
    behind NATs at the end of its own span, and each of them dialed it again
    a window later, every six minutes. A passive link a peer dialed is now
    the peer's to close, and its verdict retires it once the peer has.
*   **The trial delayed every priced link.** A first design linked a
    candidate passive at the first window its screen read better, announced
    the promotion only once the trial's verdict read better, and ran one
    undecided trial at a time. Against proposal 0140, the hub benchmarks'
    links turned active at a median 4.4 minutes into the steady load, against
    3.1, and 3.3 minutes after the rate fell, against 1.9, and the settled
    benchmarks of the regions and the metros took 10.1 and 9.6 minutes to
    settle, against 7.6 and 5.8. A promotion now proposes its link where
    proposal 0140 bought one, with paths, and its pairs and traffic decide
    only whether the link keeps them.
*   **Initial beaconing registers.** The registration pass, a minute apart,
    took only the routes whose latest beacon arrived within the last fifteen
    seconds, as the propagation does, so the initial beaconing, sent once,
    was registered one pass in four. A registration pass now takes every
    route that arrived since the pass before.
*   **Initial beaconing declares the link's delay.** The node declared the
    delays of its active links alone, so the entries of its initial
    beaconing declared none for the passive link they crossed. A path with
    an undeclared edge ranks below the declared ones until probed, and the
    leases requested no probe of it while a declared path served beside it:
    in the pairs lab's topology, the joiner's flow never took the proposed
    link's path before the promotion. Each end now declares the delay of its
    passive links too, the proposer from the proposal on, and sends its
    initial beaconing once it does; the flow then took the link's path about
    a minute after the proposal, in half the runs before the pairs promoted
    the link.
*   **No traffic lab.** Traffic proves a proposed link once its paths
    serve, about a minute after the proposal, and two windows more: about
    when its pairs' hold stands. A lab in which traffic proves what the pairs
    cannot needs a route slow on its offers until the proposal and quick on
    the pairs after, beside a flow that leaves the route for the link and
    stays. A delay lifted once the promotion is announced lets the offers
    drop, and the hold break, before the proposal; one lifted at the
    proposal reaches the far end's first pairs, whose window falls where it
    will. The unit tests judge the traffic's proof, and the hub benchmarks
    count the promotions each proof made.
*   **A proposal's promotion took the window's change.** Promoting a
    proposed link made the window's one change, so a window promoted one
    proven link at most, and the priced cases waited behind each promotion.
    In the hub benchmarks, 18 of 55 links turned active more than five
    minutes after the rate fell, against none of proposal 0140's 51. A
    promotion that moves no path its initial beaconing did not bring now
    takes none of the window's change: 11 of 47 then.
*   **The far end knew no proposal.** The link request named only whether
    the link was active, so the far end of a proposal held the link as
    dormant, and that of a drain as any passive link: it announced the peer
    as a dormant link's promotion, withdrew the announcement whenever its
    pairs' verdict lapsed, and paired the drain. In the hub benchmarks the
    nodes announced 103 and 117 promotions under the steady load and after
    the rate fell, 47 of them withdrawn as no longer beating their price,
    against 63 and 80 in proposal 0140's. The request now names the mode in
    full, and the far end holds the mode asked for: it announces nothing for
    a proposed link, promotes it unannounced on its own pairs or traffic,
    and pairs no drain. The announcements fell to 62 and 92, 8 withdrawn so.
*   **Both ends promoted one link.** Weighing a proposed link at both ends,
    the two often reached their verdict in one window, and both asked the
    link active: 14 of the 99 links the hub benchmarks promoted. A node now
    reads the link's entry again before it promotes it, and leaves a link
    its peer turned active since the window read the table: no link was
    asked active from both ends in the reruns.
*   **The labs' budget.** The crowd lab, nine nodes behind NATs sharing one
    dialable node, runs with the benchmarks (`TestBenchNATCrowd`): its three
    minutes would push two counts of the behavior labs past their twenty.
    The dialable node leaving is the last phase of `TestNATNetworkRecovers`.
    The pairs, drain, and full-line labs run without the race detector,
    under which they take eight minutes a count.
*   **The crowd benchmark,** two runs: the founder held 3 and 2 active links
    and 6 and 7 passive ones, one to each node behind a NAT.
*   **The benchmarks,** five runs of each against proposal 0140's. In the hub
    benchmarks a promotion proposed its link at a median 2.7 minutes into the
    steady load and 2.0 minutes after the rate fell, where proposal 0140 bought
    its link at 3.1 and 1.9, and the link turned active 1.7 minutes after the
    proposal, every one on its pairs; in runs of an earlier build without the
    marks, traffic proved 2 links of 99, and the delivery and the wait read
    within the marked runs' spread. The transits delivered 90.3% under the
    steady load and 95.4% after the rate fell, against 91.5% and 97.4%, and the
    uplink waited 47.2 and 38.9 ms on average, against 39.6 and 30.1; one run
    after the rate fell delivered 88.9% at a 66.4 ms wait, the other four within
    proposal 0140's spread. The regions and the metros settled in 9.9 and 7.1
    minutes, against 7.6 and 5.8, with 19.8 and 9.2 link changes, against 18.8
    and 9.4.
*   Mutations: 158 of 158 killed across the link service's modes, the
    client's and the confirm's, the counts, the proposals and the far end's,
    the pairs, the traffic, the closes and the backoff, the drains, the
    reconciliation, the floor, the initial beaconing and the beaconer's
    windows, the declared delays, the store, the file provider, the marks,
    the data plane's record, the brake, and the leases.
*   The pipeline passed: two counts of the race suite, of the behavior labs,
    and of the labs that run without the race detector, golangci-lint,
    goimports, `go fix`, and `go vet`.
