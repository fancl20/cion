# Hold a mesh send no path serves

*   Status: implemented
*   Date: 2026-12-07
*   Specs: [architecture](/docs/02-specs/architecture.md),
    [engineering](/docs/02-specs/engineering.md)

[TOC]

## Summary

Every handshake attempt to a mesh peer no path composes to cost the node a
line of log. The device the WireGuard application raises for a peer carries a
persistent keepalive, so it attempts a handshake to the peer without end, and
each attempt that no path served failed in the bind. The device reported each
failure through the logger the device package constructs, which prints through
the standard logger: an unlevelled `ERROR: cion-wireguard…` line, on stdout,
that `--log.level` does not govern. A mesh device raised for one such peer
logs a hundred lines in ten minutes with no traffic.

The bind now holds a send no path serves, whatever the device handed it: the
socket counts it failed, the node logs it at debug naming the peer, and the
device is told nothing failed. The device's retransmission asks again as it
did, and the first attempt after a path composes leaves the node. A failure a
device still reports reaches the node's logger as a warning. The path library
reports a destination no path composes for by an error matching
`scion.ErrNoPath`, which the bind reads instead of an error's text. No wire
format, stored schema, or run argument changes.

## Motivation

The application raises one WireGuard device per directory peer, each with a
twenty-five second persistent keepalive. A node that leaves the air keeps its
directory entry, so the devices of its peers keep it. Its segments lapse, no
path composes to it, and the mesh bind gives each handshake attempt up with
`no path to destination`. wireguard-go retransmits a handshake that draws no
answer every five seconds for ninety seconds, then gives up, and the
persistent keepalive starts the round anew. Nothing leaves the node: the bind
reads the lease and returns before any write. What the attempts cost is the
line each one drew, the device's own `Failed to send handshake initiation`,
at its logger's error level.

On 2026-12-07 an operator reported a node printing the line over and over
while a peer was offline:

```
ERROR: cion-wireguard2026/12/07 12:02:35 peer(Gsg9…VJyc) - Failed to send handshake initiation: resolving a path to 23-fd97:1101:e39b: no path to destination {isd_as=23-fd97:1101:e39b}
```

Measured on the tree before this change, with one mesh device raised the way
the application raises it for a peer no path served, in virtual time and with
no traffic: a hundred lines in ten minutes. Nineteen attempts about five
seconds apart, a gap of twenty-five, and the round again — about six hundred
lines an hour per unreachable peer, each beside the errors the node itself
has to report, and none of them something the node's operator can act on.

The application already logs the same condition at debug where it meets it
elsewhere: the relay's forward, which rides the same send, and the warm-up of
the mesh peers' leases.

### Goals

*   Keep the node's sends to a peer no path serves out of its log at the
    default level, and readable at debug.
*   Let a path that composes again carry the first attempt after it, with no
    state to reopen.
*   Bring what a WireGuard device reports of a failure under the node's log
    level.

### Non-goals

*   Changing what a device does to reach the peer, beyond telling it that
    a held send succeeded. Its retransmission and its persistent keepalive
    stay its own, and so does the moment of their next attempt. What that
    one telling changes under a standing session is under Design.
*   The host device's sends. They leave through the host bind, where no hold
    stands: a datagram a host's session asked for that its leg could not
    carry — a host behind a node no path serves, a relay presence that is
    down, a UDP write that failed — stays the device's to report, under the
    change a warning.
*   Telling a peer's absence from a failed read of the path store. The
    provider reports both alike, and this change reads what the provider
    reports.
*   A device's verbose lines, discarded as before.
*   A line per outage at the default level: a peer's path going away, and
    coming back.

## Design

*   **A destination no path composes for is an error to test**
    ([provider.go](/pkg/libs/scion/provider.go)). `ErrNoPath` is what the
    path provider reports when it composed no path for a destination: no
    composition that is not near expiry serves it, and no bootstrap route.
    A lease's reads report it, and so does the local resolution behind
    `LocalPath`, both through `noPath`. The text is the one the errors
    carried, naming the destination, so a caller that retries reads it with
    `errors.Is`. The local ISD-AS stays another error, which no retry
    reaches.
*   **The mesh bind holds a send no path serves**
    ([bind.go](/pkg/apps/wireguard/bind.go)). `meshBind.Send` reads the
    error the socket's send returned with `errors.Is(err, scion.ErrNoPath)`.
    One that matches — the lease holds no path for the peer, and no arrival
    path stands in — the bind holds. The socket has counted the datagrams
    failed; the node logs the send at debug, naming the peer by its ISD-AS;
    and the bind returns nil. Every other failure, a write the underlay
    refused among them, it returns for the device to report. The bind reads
    the error's identity and never a message's text.
*   **What the hold covers.** Every datagram the device hands the mesh bind
    for the peer: a handshake initiation, a keepalive, and the data of a
    session whose keys still stand. A session's keys stand for three minutes
    from their creation, so when a path lapses under a live session a host's
    traffic toward the peer keeps reaching the bind as data until they lapse,
    and the handshake attempts that traffic draws afterwards reach it too.
    All of it is held alike. Nothing per send stands at the default level for
    that traffic: the send failures counter counts each send, and debug names
    it. A device reports a failed data send once per batch, so a report per
    send would be a report per batch of a host's traffic.
*   **The device is told nothing failed, and asks again.** wireguard-go takes
    a nil from its bind as a datagram sent. The timers of its handshake
    retransmission and its persistent keepalive are armed around the send by
    code the send's result does not reach, so the attempts continue at the
    pace they kept. Each attempt reads the lease anew, and the first after a
    path composes leaves the node. A device also opens a new handshake after
    a send it is told succeeded, under a session it opened whose keys are
    past their second minute. A send that failed skipped that, and a held
    one stands as succeeded: under such a session, with no path serving, a
    held send draws that handshake too. A failed data send drew a handshake
    about fifteen seconds later anyway, so there the attempt only comes
    sooner; under a session carrying keepalives alone, it starts where none
    did before the keys lapsed. It is held like every attempt, and leaves the
    node by the same rule. The device counts the held datagram in its own
    per-peer byte counter, which nothing in the node reads.
*   **The devices report through the node's logger**
    ([app.go](/pkg/apps/wireguard/app.go)). `deviceLogger` is the one logger
    the application hands its devices, the host device's and every mesh
    device's. Its error function logs the device's line as the node's
    warning, the line the record's `err` attribute; its verbose function
    discards. It replaces `device.NewLogger`, the device package's own,
    which prints through the standard logger to stdout beneath no level.
*   **A failed read of the path store reads as no path.** The provider's
    read of its up segments answers empty when the read fails, and logs
    nothing, so a destination only those segments serve reaches the bind as
    `ErrNoPath`, held like a peer that left the air. The lookup service logs
    each failed read of its own at error and answers empty. Nothing tells
    the bind a failed read from an absent peer. Before the change each
    attempt printed `no path to destination` at the device's error level,
    which named the peer's absence and never the store. After it the
    attempts leave the counter and debug alone.

## Alternatives

*   **Check whether the peer is online before the handshake:** nothing in the
    node holds that answer. The WireGuard directory keeps a departed node's
    entry and carries no liveness, and the path lease is the node's one
    reading of a peer's reachability, which the bind already reads on every
    attempt. A gate would be that reading kept behind another state, and it
    would need the retries it is meant to save: something has to ask again to
    see a path return.
*   **Return the error and classify the device's line:** a device hands its
    logger a formatted string, so the logger could tell an expected failure
    from a fault by its text alone. The bind knows the failure's identity,
    and reading it there keeps the text out of the decision.
*   **Hold handshakes and keepalives alone, and return a data send:** a
    host's traffic toward an unreachable peer would stand at warn while a
    session's keys lasted, and go unreported once the session lapsed and the
    same traffic drew handshake attempts instead. Whether the traffic was
    reported would turn on whether a session happened to stand.
*   **Hold every failed send:** a write the underlay refused would leave no
    record at the default level.
*   **Report a device's failures at error**, the level the device chooses for
    itself. They include what a remote peer causes, a handshake message that
    does not decode, and each repeats per occurrence. A warning keeps them in
    the log at the default level without the rank of a task the node lost.
*   **Route a device's verbose lines to debug:** a device's raise logs three
    lines per CPU of its routines starting, once per mesh peer. The held
    send is named at debug without them.
*   **Log a peer's path going away and returning, once each:** the default
    level would stay told of an unreachable peer. The warm-up's debug lines
    and the send failures counter already tell, and no goal calls for the
    state the bind would keep.

## Verification

### Test results

*   **The device, to a peer no path serves (`wireguard`):**
    `TestMeshDeviceHoldsItsHandshakesToAPeerNoPathServes` raises the device
    the application raises, through `newMeshDevice`, over a path database
    serving nothing, for ten minutes of virtual time. No record stands at
    warn or above; a held send is logged at debug in every minute, and the
    socket counts each failed and nothing sent. A route to the peer is then
    served, and a send leaves the node within the persistent keepalive's
    interval, with none held after it.
*   **The bind's send (`wireguard`):**
    `TestMeshBindHoldsASendNoPathServes` checks that a send no path serves is
    held, a handshake initiation and a data packet alike — nil returned,
    nothing sent, one failure counted, one debug record naming the peer and
    the error — and that a send a path serves, which the underlay refuses,
    is returned and logged by nothing.
*   **The devices' logger (`wireguard`):**
    `TestDeviceLoggerReportsThroughTheNodeLog` checks that a line the device
    reports at its error level is the node's warning, and that a verbose line
    is discarded.
*   **The error (`scion`):** `TestLeaseNoPath` checks that each read of a
    lease, by `Path`, `Peek`, and `Await`, reports `ErrNoPath` naming the
    destination, and that the same lease serves the destination once a path
    composes. `TestProviderNoPath` checks that `Path` and `LocalPath` report
    it too, and that the local ISD-AS reports an error `ErrNoPath` does not
    match.
*   **Targeted mutation testing:** with `Send` returning the error as it
    did, the bind's test fails and so does the device's; with the hold
    narrowed to datagrams that carry no data, the data packet's case fails;
    with every failure held, the refused write is held; with the held send
    unlogged or not naming the peer, the bind's test and the device's fail;
    with the device's error logged at debug, or its verbose line logged at
    all, the logger's test fails; with the lease's error, the local
    resolution's, or the one `noPath` builds, failing to match the sentinel,
    each test that reads `ErrNoPath` fails.
*   **Regression suites:** the network labs raise the WireGuard application
    across their nodes, so the full suites carry live mesh handshakes through
    the bind and the logger.

### Not exercised

*   **A device carrying a host's traffic toward the peer.** The data send is
    covered at the bind, which receives every datagram alike; the device
    test carries no traffic, as it has no second node to complete a
    handshake with and so no session to carry any.
*   **A path store that fails while the node serves.** The provider holds no
    test of a failed read, and the bind cannot tell its consequence from a
    peer's absence.
