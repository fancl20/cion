# Retire no link its peer holds at its floor

*   Status: implemented
*   Date: 2026-11-18
*   ADRs: [ADR-0017](/docs/01-adrs/0017-form-topology-with-measured-neighbor-utility.md)

[TOC]

## Summary

This proposal grounds on the promise
[ADR-0017](/docs/01-adrs/0017-form-topology-with-measured-neighbor-utility.md)
makes that links change only on sustained evidence, and narrows its decision
6 again after
[proposal 0068](/docs/03-changes/0068-retire-a-useless-link-from-its-dialing-end-alone.md)
and
[proposal 0070](/docs/03-changes/0070-count-the-dialed-links-against-the-useless-retirements-floor.md):
a node retires no link as useless while the directory counts its peer at the
floor, so the drain cannot be undone by the peer's floor at once. No wire
message, stored field, run argument, or constant changes.

`prune` ([selection.go](/pkg/modules/topology/impl/measured/selection.go))
drains at most one useless link per window, a link the node dialed, while the
links the node dialed exceed the floor. Nothing weighs the link's other end. A
link the dialer finds useless can be one of the two its peer holds, and the
peer, below its floor once the link drains, turns it active again at once:
the floor's promotion takes the fastest reachable candidate, and a turn keeps
the link the dialer's. The dialer then finds it useless again.

The regions delay-raise benchmark showed the cycle in two runs of nine before
this change, and in one of three before
[proposal 0143](/docs/03-changes/0143-send-each-route-once-and-refresh-it-every-minute.md):

1.  The benchmark triples the delay of the link between nodes 3 and 6, both
    in the region of the founder, node 0: a round trip of 16.6 ms becomes
    49.7.
2.  Node 6 dialed the link, and reaches node 3 through node 0 in 21.9 ms: it
    announces the link useless, and drains it.
3.  Node 3 holds two links, to nodes 0 and 6. Below its floor, it turns the
    link to node 6 active again, its fastest candidate: the other regions lie
    180 ms or more away.
4.  Node 6 finds the link useless again. The cycle repeated about every 110
    seconds, 17 drains and as many floor promotions in one run, and the
    network had not settled when the benchmark's half hour ended.

## Motivation

### Goals

*   A link its peer needs for the floor stands, at the end that dialed it,
    until the peer holds another link.
*   The guard reads what the directory already carries, and changes nothing
    the peer decides.

### Non-goals

*   The cap's eviction, which drains a link for a candidate the node admits:
    the peer's activation then meets the node's full cap and backs off, so no
    cycle forms.
*   The link request: a node may still stop beaconing on any link, and a
    drain asked for is still granted.

## Design

*   **The directory counts a peer's links.** Each entry's reports name the
    signer's active up links to the peers it measured
    ([directory.go](/pkg/libs/bus/directory.go)), and the coordination view
    already joins them into linked pairs: a pair is linked when an end
    reports a link and no end reports none
    ([coordination.go](/pkg/modules/topology/impl/measured/coordination.go)).
    The peer holds its link to the node at its floor when the pair is linked
    and the view counts the peer no more linked pairs than `NeighborFloor`.
*   **The useless retirement passes over such a link.** `prune` neither
    announces nor drains a link its peer holds at its floor, whether the
    useless test or the clustering's judges it, and withdraws a standing
    announcement of it, recorded as "its peer holds it at its floor". Once the
    peer reports another link, the link is announced and drains as today.
*   **A stale view costs one cycle at most.** A peer whose entry still
    counts a link it lost may see its link drained; it turns the link active
    again for its floor, its entry then counts the two it holds, and the
    dialer passes over the link from there.

## Alternatives

No separate alternatives section was recorded prior to the Change 0163 schema migration.

## Verification

### Test plan

*   **The guard.** A useless link the node dialed stands, unannounced, while
    its peer's entry names two links, the node's among them. A third link in
    the peer's entry gets it announced; the peer back at its floor gets the
    announcement withdrawn, recorded with the new reason; above the floor
    again, the link drains a window after its announcement.
*   **The rest of the retirement.** The useless, clustering, own-floor, and
    coordination tests pass unchanged.
*   **The benchmarks.** The regions delay raise, 30 runs against today's
    nine, for the cycle starts in about one run of four; the regions and
    metros settled benchmarks, the cuts, and the site and NAT labs, against
    today's build.

### Implementation history

*   **The code:** the floor count, `atFloor`, in
    [coordination.go](/pkg/modules/topology/impl/measured/coordination.go),
    and its guard in `prune`, beside the withdrawal's reason, in
    [selection.go](/pkg/modules/topology/impl/measured/selection.go).
*   **The delay raise,** against today's build. The regions settled in all
    30 runs, within 320 seconds and with 0.2 link changes on average,
    against seven of nine and 6.6. Instrumented, the guard held the link in
    three runs of twelve, and each of the three settled with no link change.
*   **A drain taken for a lost answer.** In one run of the 30, the peer
    turned a drained link active again a second after the drain, and the
    dialer drained it again 105 seconds later, for good: the peer's
    reconcile ([modes.go](/pkg/modules/topology/impl/measured/modes.go))
    had read the link active before the drain landed, and the dialer's
    entry, signed after the drain, named no link. The peer stood above its
    floor, so the guard played no part.
*   **The other benchmarks,** against today's build. The regions settled in
    9.0 minutes over nine runs, against 8.7, and the metros in 6.3 over
    nine, against 6.0, with 19.2 and 9.2 link changes against 20.9 and 9.6.
    One metros run settled in 11.2 minutes, its clusters retiring three
    links one after another; instrumented, the guard held no link in nine
    more metros runs, which settled in 6.5. The cuts recovered in 10
    seconds, as today. The NAT lab settled in 10.5 minutes over six runs,
    against 11.7, and the site lab's three ways of joining in 5.4, 8.2, and
    5.8 over two, against 5.4, 9.5, and 5.5, every run reaching every pair.
*   **Mutations:** 4 of 4 killed.
