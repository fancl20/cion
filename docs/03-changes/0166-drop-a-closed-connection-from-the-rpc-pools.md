# Drop a closed connection from the RPC pools

*   Status: implemented
*   Date: 2026-11-24
*   Specs: [architecture](/docs/02-specs/architecture.md)

[TOC]

## Summary

This change grounds on the `scionrpc` library the
[architecture specification](/docs/02-specs/architecture.md) declares, the
TRC-authenticated HTTP/3-over-QUIC RPC transport. Each SCION-native client
pools its connections in one HTTP/3 transport, which holds a client per
authority — the connection with its TLS, stream, and congestion state —
until a request to that authority fails over it. An authority names a
one-hop dial's link and a route's path, so a link replacement leaves its
link's closed connections behind for good, and a route's connection stays
after the route moves on. The client now pools each authority in a
transport of its own, and drops it once its connection closed and no
request rides it. No wire format, handshake, stored state, or run argument
changes.

Today:

*   **The transport keeps an authority until a request to it fails.** A
    dial that fails, a request that fails over the connection, or an idle
    close drops the authority's client; a connection its idle timeout closed
    stays pooled.
*   **An authority names the link or the route.** A one-hop dial names the
    link's interface beside the peer, a dial over a path names the path, and
    a replaced link takes a fresh interface ID, so nothing asks the old
    authority again.
*   **The closed connections are most of the churn lab's RPC growth:**
    about 45 of its 60 KiB per replacement, each dial's QUIC connection with
    its TLS handshake's state, its streams', and its HTTP/3 client.

This change:

*   **Pools each authority in an HTTP/3 transport of its own,** with the
    dial and QUIC configuration the one transport had.
*   **Drops an authority's transport once its connection closed and no
    request rides it.** A request riding it as the connection closes keeps
    it, and the transport stays with the connection the request redials.
*   **Closes a connection whose dial outlived the request that gave up on
    it** once the pools dropped its transport: no request rides it.

## Motivation

### Goals

*   **A closed connection leaves the pools** with the last request riding
    it, and the pools stop growing with link and route churn.
*   **An open connection serves as it does today:** requests to one
    authority share its connection, and a request redials one that closed
    under it.

### Non-goals

*   **The RPC clients cached per authority** above the transport, in the
    control plane and the topology module, which a change of their own
    takes.
*   **The beacon store's candidates** whose decoded messages the RPC part
    counts, which that change takes too.

## Design

`authorityPools` replaces the client's single HTTP/3 transport as the pool
`chainTransport` rides. It holds, by authority, a transport the client's
factory makes — an HTTP/3 transport whose dial is the client's — the
connection its latest dial returned, and the count of the requests riding
it. A request counts on the authority's transport, made where the pools
hold none, rides it, and counts off; a transport no request rides whose
connection closed, or never came, leaves the pools then, or as its
connection's context ends, if the pools still hold it then. A dial hands its
connection to the pools before anything records it — the unchained
connections, the receivers, the lease's — and a dial that returns once the
pools dropped its transport closes its connection and fails. An idle close
reaches every transport, and each connection it closes drops its
transport.

| Package             | Change                                         |
| :------------------ | :--------------------------------------------- |
| `pkg/libs/scionrpc` | `authorityPools`, which `NewSCIONClient` rides |

## Alternatives

*   **Sweep the one transport.** HTTP/3's transport removes no single
    authority on request, and its idle close closes every connection no
    request rides, the healthy ones with the dark, so each sweep would cost
    the open connections a fresh handshake.
*   **Pool the connections over HTTP/3's client connections directly.** The
    client would take on the transport's single dial per authority and its
    retry of a request a closed connection never sent, whose error the
    library does not export.
*   **Key one-hop authorities without the interface.** A connection rides
    the link its dial took for life; the interface in the authority has a
    replaced link's requests dial over the new link rather than ride the
    old link's connection into its silence.

## Verification

### Test plan

*   **The pools' bookkeeping,** with doubles of the transport and the
    connection: an authority's transport stays while its connection is open
    or a request rides it, and goes once its connection closed with no
    request riding; a superseded connection's close leaves the transport
    its redial holds, and once that transport went, the authority's next
    one; a dial that outlived its request is refused and closed, the pools
    holding the authority as they did; requests to one authority ride one
    transport; and an idle close reaches every transport.
*   **Over QUIC:** once the endpoint's socket closes, the idle timeout that
    closes the connection takes its transport out of the pools.
*   **The client's tests:** connection reuse, lease and route dials, chain
    redials, and idle timeouts, as before.
*   **The churn lab:** a local, uncommitted variant of
    `TestBenchMemoryLoads`'s churn load with `runtime.MemProfileRate = 1`
    and a five-minute sleep before the final `ReadMemory`, before and
    after.
*   **Mutations** of each clause the tests name.
*   **The pipeline.**

### Implementation history

*   **The code:** `authorityPools` in
    [client.go](/pkg/libs/scionrpc/client.go);
    `TestAuthorityPoolsDropClosedConnections` and
    `TestSCIONClientForgetsAConnectionGoneDark` in
    [client_pool_test.go](/pkg/libs/scionrpc/client_pool_test.go).
*   **The churn lab** under that local, uncommitted variant, once before the
    change and once with it, in KiB per replacement:

    | Reading   | Before | After |
    | :-------- | :----- | :---- |
    | Heap      | 121.1  | 58.2  |
    | RPC       | 61.5   | 14.3  |
    | Control   | 20.4   | 14.8  |
    | Other     | 17.4   | 17.9  |

    *   The closed connections' dials, handshakes, QUIC state, and HTTP/3
        clients, about 45 KiB per replacement before, left nothing after.
    *   Of the RPC part left, 6.5 KiB is the decoded messages of the beacon
        store's candidates, about 2.2 the clients cached per authority and
        their calls' state, and the rest the live connections' and the
        handshakes' parsed certificates.
*   **Mutations:** 12 of 12 killed: a closed connection's transport kept, a
    transport a request rides dropped, a request's leaving not dropping its
    transport, a late dial's connection kept open, held, or displacing the
    authority's transport, a transport made per request, an idle close
    reaching no transport or clearing the pools without closing, the riders
    uncounted, a transport dropped with its connection open, and a dropped
    transport's lingering connection dropping the authority's next.
*   **The pipeline passed.**
