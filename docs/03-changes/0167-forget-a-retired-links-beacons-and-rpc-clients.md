# Forget a retired link's beacons and RPC clients

*   Status: implemented
*   Date: 2026-11-24
*   Specs: [architecture](/docs/02-specs/architecture.md)

[TOC]

## Summary

This change grounds on the path discovery and the SCION-native RPC channel
the [architecture specification](/docs/02-specs/architecture.md) declares,
whose retention and caching it leaves to Layer 3. Two kinds of the control
plane's state outlive the link they belong to. The beacon store evicts an
interface's candidates only as another beacon arrives over it, so a retired
interface's stay for good. And the ConnectRPC clients the control plane and
the topology module keep by authority stay too, an authority naming the
interface of the link a peer is addressed over. The beaconer now has its
store forget each candidate
the link table no longer binds to its sender, the peer client lets a client
lapse unused, and the topology module builds its directory and link clients
per request. No wire format, stored state, or run argument changes.

Today:

*   **The store evicts at insert, per interface.** A beacon's arrival evicts
    the expired candidates over its interface, and the stalest past 64. No
    beacon over an interface the table leaves out passes the reception
    checks, so a retired interface's candidates, their parsed segments and
    the messages they were decoded from, stay past their hops' expiry,
    though no pass propagates or terminates them.
*   **The clients are kept by authority for good:** the peer client's three
    channels', the directory's, and the link requests'. An authority names
    the interface where the peer is addressed over a chosen link — the
    issuers' one-hop routes, the directory's trust fetches, the directory's
    and the link requests' clients — so each replaced link leaves those
    clients behind: 10.6 KB for each of the peer client's.
*   **The caches' reason is the connection,** which the transport reuses by
    authority whatever client asks.

This change:

*   **Forgets each candidate whose arrival interface the link table no
    longer binds to its sender,** at each pass that selects among the
    candidates, by the latest link state. A down or passive link the table
    binds keeps its candidates, which qualify again once it serves.
*   **Lets each of the peer client's clients lapse** once unused for five
    minutes; a peer asked again gets a client built anew.
*   **Builds the directory's and the link requests' clients per request:**
    1.2 KB and 17 allocations each.

## Motivation

### Goals

*   **The beacon store and the client caches stop growing with link churn.**
*   **A live link's candidates and clients serve as today:** a down or
    passive link's candidates stay, and a peer asked within the lapse rides
    the client it rode.

### Non-goals

*   **The lookup service's answers,** which hold segments over retired links
    until their hops expire: the expiry bounds them.
*   **The selection's journal of changes,** which keeps its latest 256
    records.

## Design

The `BeaconStore` gains `Forget`, which drops the candidates a predicate
refuses under the store's lock. The beaconer's selection of the qualifying
candidates, which every propagation pass runs, has the store forget each
candidate whose arrival interface the latest link state does not bind to the
beacon's last entry, then filters the rest by the pass's state as before.
The predicate reads the latest state under the store's lock, which every
insert takes after the reception checks read the state, so a beacon that
arrived over a link newer than the pass's state stays. A fresh beacon over a
rebound interface takes a forgotten candidate's place.

The `PeerClient` keeps each channel's clients in an expiring map, each use
setting the client's expiry `clientLapse` ahead: five minutes, so the
beacons of every propagation pass and the registrations of every minute keep
their clients, and a retired link's clients lapse, the map sweeping them as
it grows. The topology module's `NodeDirectory` and `linkClient` build a
client for each request over the one-hop channel, its transport reusing the
authority's connection; the link client takes the tests' clients by a
function in place of a prefilled cache.

| Package                              | Change                                            |
| :----------------------------------- | :------------------------------------------------ |
| `pkg/core/controlplane`              | `BeaconStore.Forget`, the beaconer's call, lapses |
| `pkg/modules/topology/impl/measured` | Directory and link clients per request            |

## Alternatives

*   **Sweep the expired candidates of every interface at each insert.** The
    hops of a retired interface's candidates expire hours after the table
    leaves it out.
*   **Forget every candidate the qualifying filter refuses.** A down link's
    and a passive link's candidates qualify again once the link serves, and
    a store that forgot them would wait for the next origination of each
    route.
*   **Build the peer client's clients per request.** A client costs 10.6 KB
    and 152 allocations, and a propagation pass sends a neighbor up to 64
    beacons.
*   **Evict the peer client's clients by the link table.** The peer client
    sees no link state; the lapse bounds its caches without it.

## Verification

### Test plan

*   **The departed interfaces:** once the table rebinds the interfaces B's
    candidates arrived over, a pass propagates and terminates none of them
    and the store holds none.
*   **A pass over an older state:** a pass whose table binds the interface a
    candidate arrived over to another neighbor selects nothing, and the
    store keeps the candidate, which the newer state binds, until the latest
    state binds the interface to the other neighbor again.
*   **A down link's flap,** its verdicts published: the store keeps its
    candidate, which stops qualifying past the hold and qualifies again once
    the link is back up.
*   **The peer client's lapse:** each channel holds clients of its own, a
    peer asked within the lapse of its last use rides its client, past the
    lapse a client built anew, and another link of the same neighbor a
    client of its own.
*   **The link client's exchanges** over the tests' clients, as before.
*   **The churn lab:** a local, uncommitted variant of
    `TestBenchMemoryLoads`'s churn load with `runtime.MemProfileRate = 1`
    and a five-minute sleep before the final `ReadMemory`, before and
    after.
*   **Mutations** of each clause the tests name.
*   **The pipeline.**

### Implementation history

*   **The code:** `Forget` in
    [beaconstore.go](/pkg/core/controlplane/beaconstore.go), called from
    `qualifying` in [beacon.go](/pkg/core/controlplane/beacon.go); the lapse
    in [peerclient.go](/pkg/core/controlplane/peerclient.go); the clients
    per request in
    [directory.go](/pkg/modules/topology/impl/measured/directory.go) and
    [provider.go](/pkg/modules/topology/impl/measured/provider.go);
    `TestBeaconerForgetsByTheLatestLinkState` and
    `TestBeaconerSkipsCandidatesOfDepartedInterfaces` in
    [beacon_test.go](/pkg/core/controlplane/beacon_test.go), and
    `TestPeerClientLetsUnusedClientsLapse` in
    [peerclient_test.go](/pkg/core/controlplane/peerclient_test.go).
*   **The churn lab** under that local, uncommitted variant, once before the
    change and once with it, in KiB per replacement:

    | Reading   | Before | After |
    | :-------- | :----- | :---- |
    | Heap      | 58.2   | 43.7  |
    | RPC       | 14.3   | 8.5   |
    | Control   | 14.8   | 8.1   |
    | Other     | 17.9   | 16.3  |

    *   The sites the candidates allocate at — their decoded messages,
        their parsed segments, which the lookup answers' share, and the
        store's entries — fell from 15.2 to 7.2 KiB per replacement. What
        stays is the lookup answers' segments and the candidates over live
        links, routes through links retired beyond them, which the bound per
        interface and their hops' expiry keep.
    *   The directory's and the link requests' clients, with their calls'
        state, 4.5 KiB per replacement, left nothing.
    *   The peer client's clients held at 1.5 KiB per replacement, about
        two: the lab's last replacements fall within the lapse, and the map
        sweeps at twice the clients its last sweep kept.
    *   The lookup service's answers held at 4.7 KiB per replacement.
*   **Mutations:** 12 of 12 killed: the forgetting not called, forgetting all
    the filter refuses or a down link's candidates, forgetting by the pass's
    state, the predicate inverted, the filter's binding by the pass's state
    dropped, a client's expiry not renewed by its use, no lapse, no client
    kept on any of the three channels, and two channels sharing a map.
*   **The pipeline passed.**
