# Mark congested one-hop arrivals

*   Status: implemented
*   Date: 2026-11-24
*   Specs: [architecture](/docs/02-specs/architecture.md)
*   ADRs: [ADR-0060](/docs/01-adrs/0060-regulate-link-load-and-grow-capacity-via-braking-and-ecn.md)

[TOC]

## Summary

This change grounds on
[ADR-0060](/docs/01-adrs/0060-regulate-link-load-and-grow-capacity-via-braking-and-ecn.md)
and the `dataplane` and `topology` contracts the
[architecture specification](/docs/02-specs/architecture.md) declares. The data
plane stamps CE on accepted inbound ECN-capable packets on SCION paths in
proportion to the fill of the arrival link's data egress queue, so packets
returning over a link tell their senders that the queue they answer held data.
Its one-hop path handler (`processOHP`) never called `markArrival`. Because the
topology selection's direct link echoes ride one-hop paths, and the responder
answers a one-hop echo request on a fresh one-hop path back across the link,
those echo replies never came back marked — leaving selection's marked-reply
branch inert for link echoes and letting any echo reply that crossed a filled
queue outside a throttled send read as cool. `processOHP` now calls
`markArrival` once an inbound one-hop arrival passes acceptance. No wire
format, stored state, or run argument changes.

Today:

*   **Only SCION-path arrivals mark.** `process` marks an ECN-capable packet
    that arrived over an external link on a SCION path once its hop MAC
    validated; `processOHP` delivers inbound one-hop arrivals to the node's
    host without calling `markArrival`
    ([processor.go](/pkg/core/dataplane/processor.go),
    [marks.go](/pkg/core/dataplane/marks.go)).
*   **Link-measurement echo replies ride one-hop paths unmarked.** The
    selection sends its direct link echoes over one-hop paths
    ([selection.go](/pkg/modules/topology/impl/measured/selection.go)), and the
    responder answers a one-hop echo request on a fresh one-hop path out of its
    arrival interface ([conn.go](/pkg/libs/scion/conn.go),
    [responder.go](/pkg/core/responder/responder.go)). Although `tally` sets
    aside replies that came back marked beside echoes sent while the link was
    throttled, no data plane hop stamps CE on a one-hop echo reply.

## Motivation

Under
[ADR-0060](/docs/01-adrs/0060-regulate-link-load-and-grow-capacity-via-braking-and-ecn.md),
packets returning over a link carry congestion marks driven by the fill of that
link's data egress queue, and topology and beacon delay readings set loaded
samples aside so self-queued load neither inflates a link's declared delay nor
drives link retirement or cap eviction.

For a direct link echo, the request leaves ahead of the data queue as a control
packet, and its reply returns across the same link on a one-hop path. While the
brake's throttle sets aside echoes sent within a step of a held write, an echo
sent before the brake first holds a write — as a line fills — or while the data
queue holds packets without a held write on that step relies on the return mark
to read as loaded.

### Goals

*   Stamp CE on an ECN-capable packet arriving over an external link on a
    one-hop path once the node accepts it, under the same egress-queue fill and
    congestion-policy rule as SCION-path arrivals.
*   Leave rejected one-hop arrivals, outbound one-hop sends, and BFD packets
    untouched, asking the congestion policy nothing.

### Non-goals

*   Copying request-side ECN marks into SCMP echo replies at the responder, or
    reading ECN marks on non-echo one-hop datagrams.

## Design

### Acceptance gate in `processOHP`

In `processOHP`'s inbound branch (`p.ingressFromLink != 0` in
[processor.go](/pkg/core/dataplane/processor.go)), after checking
`ohp.Info.ConsDir` and `p.d.localIA.Equal(s.DstIA)`, filling and MACing
`ohp.SecondHop`, rewriting the serialized SCION header via `updateSCIONLayer`,
and resolving the local destination via `resolveLocalDst`, the processor calls
`p.markArrival()` before returning `pForward`:

*   Calling `markArrival` after `updateSCIONLayer` keeps the header rewrite
    from overwriting the CE bits in `p.pkt.RawPacket` with the decoded
    `s.TrafficClass`.
*   Calling `markArrival` after `DstIA` and `resolveLocalDst` keeps discarded
    one-hop arrivals from modifying `RawPacket` or asking the congestion
    policy.

### Unauthenticated first hop

Unlike a SCION path, a one-hop path's first hop carries a MAC computed under
the sender's key, which the receiving router cannot verify
([security specification](/docs/02-specs/security.md)). Calling `markArrival`
after acceptance lets an unauthenticated one-hop packet addressed to the node's
IA and a resolved local host reach `policy.Mark(ifID, fill)` only while
`interfaces[ifID].EgressFill() > 0` — an empty data queue returns without
asking the policy — and `Mark` ([brake.go](/pkg/modules/congestion/impl/brake/brake.go))
only advances that link's bounded fractional mark debt (`owed`) by `fill`,
paying one unit per mark without changing link rates, throttles, or echo
samples.

### Consumers

`scion.Conn.ReadEchoFrom` ([scmp.go](/pkg/libs/scion/scmp.go)) already reads CE
from the SCION header's traffic class on every echo reply, and
`selection.tally`
([selection.go](/pkg/modules/topology/impl/measured/selection.go)) already
treats `marked || throttled` samples as loaded, holding the link's reading at
its last unloaded value while loaded samples remain in its span. Neither needs
code changes.

## Alternatives

*   **Leave one-hop arrivals unmarked and drop `marked` from `selection.tally`:**
    removes the dead branch, at the cost of counting echoes sent while a link's
    data queue holds packets before or outside a throttled write as cool.
*   **Mark only SCMP echo replies in `processOHP`:** restricts `policy.Mark`
    calls on one-hop arrivals to the packets whose CE bits a local reader
    inspects today, at the cost of coupling `markArrival` — otherwise
    protocol-agnostic across accepted ECT packets — to L4 SCMP inspection in
    the forwarding path.

## Verification

### Test plan

*   **Accepted and rejected one-hop arrivals:** an accepted ECN-capable one-hop
    arrival over a link whose egress queue holds data asks the policy for that
    link and carries CE when marked, leaving the bits beside ECN untouched; a
    one-hop arrival discarded for a foreign destination IA or an unresolved
    destination host keeps its ECN bits and asks the policy nothing.
*   **The flow lab:** `TestLoadedLinkDeclaresItsUnloadedDelay`, checking that a
    braked link keeps declaring its unloaded delay with one-hop return marks
    live.
*   **The brake and hub benchmarks:** `TestBenchBrakeTowardAQueue`,
    `TestBenchHubLoaded`, and `TestBenchHubRateFalls` with one-hop return marks
    live.
*   **Mutations** of the call and its placement across the acceptance gate.
*   **The pipeline.**

### Implementation history

*   **The code:** `processOHP` in
    [processor.go](/pkg/core/dataplane/processor.go), the doc comment in
    [marks.go](/pkg/core/dataplane/marks.go), and
    `TestArrivalsMarkedByTheirLinksQueue` in
    [marks_test.go](/pkg/core/dataplane/marks_test.go).
*   **The flow lab:** `TestLoadedLinkDeclaresItsUnloadedDelay` passed with
    one-hop return marks live.
*   **The brake and hub benchmarks:** `TestBenchBrakeTowardAQueue` used 95.8%
    of the 2 Mbit/s downlink with 2.8% dropped, 40.1ms mean wait, and 100% of
    the unqueued flow delivered. `TestBenchHubLoaded` promoted 6 links and
    drained 0 active links under load (4 pre-load passive links retired as
    their passive spans ended), delivering 92.1% of the hub's own flow and
    90.7% of transit with 42.5ms mean uplink wait, then drained 3 links after
    load stopped. `TestBenchHubRateFalls` promoted 10 links and drained 0
    while fallen, delivering 95.1% own and 96.1% transit with 32.6ms mean
    uplink wait, then drained 4 links and delivered 100% once restored.
*   **Mutations:** 4 of 4 killed: `markArrival` omitted from `processOHP`,
    placed before `updateSCIONLayer` where the header rewrite erases CE, placed
    in `processPkt` ahead of decoding and destination checks, and placed
    between `updateSCIONLayer` and `resolveLocalDst`.
*   **The pipeline passed.**
