# Validate one-hop packets and mark arrivals at forward

*   Status: implemented
*   Date: 2026-11-24
*   Specs: [architecture](/docs/02-specs/architecture.md)
*   ADRs: [ADR-0060](/docs/01-adrs/0060-regulate-link-load-and-grow-capacity-via-braking-and-ecn.md), [ADR-0062](/docs/01-adrs/0062-mark-congested-arrivals-across-forwarded-scion-and-one-hop-paths.md)

[TOC]

## Summary

This change realizes
[ADR-0062](/docs/01-adrs/0062-mark-congested-arrivals-across-forwarded-scion-and-one-hop-paths.md)
and the tightened `dataplane` and `responder` contracts in the
[architecture specification](/docs/02-specs/architecture.md) alongside
[ADR-0060](/docs/01-adrs/0060-regulate-link-load-and-grow-capacity-via-braking-and-ecn.md).
Ported from upstream `scionproto/scion` — where `OneHopPath` serves bootstrap
beacons between statically configured neighbor `ISD-AS` entries and replies
reverse into `SCIONPath` — CION uses `OneHopPath` in both directions across
passive, candidate, and NAT-rebound links without a static neighbor table.
Removing that static table left `processOHP` without the hop-expiry,
header/payload-length, source-host, loop-IA, external-egress, and traffic-type
rules `process` enforces on `scion.PathType`, while `markArrival` was called at
three leaf returns, inflated `HdrLen` values slipped past `onehop` and `scion`
path decoders, and `validateSrcHost` and `scion.peerAddr` panicked (or raised
non-IP SCMP replies) when a packet carried a service (`HostTypeSVC`) or
unassigned source address type. `processPkt` now validates exact `HdrLen` and
an IPv4/IPv6 `SrcAddrType` ahead of path dispatch, collects every path branch's
disposition, and calls `markArrival` once on `pForward`; `processOHP` enforces
the shared non-MAC validation and traffic-type rules; `srcAddrIs4In6` and
`peerAddr` validate IPv6 v4-mapped and non-IP source addresses cleanly; and
code comments document CION's departure from the SCION draft's `OneHopPath`
model. No wire format, stored state, or run argument changes.

## Motivation

In CION, passive links carry no PCB hop MACs and candidate or NAT-rebound links
exchange RPCs and echoes before BFD is `Up`, so both `OneHopPath` requests and
fresh `OneHopPath` replies cross `processOHP` continuously. Keeping
`markArrival` at individual leaf returns and leaving `processOHP` on a stripped
bootstrap-only check list risked future omissions, let expired, overlong-header,
malformed, self-looped, or non-IP-sourced packets bypass router validation (or
panic on `addr.Host.IP()`), and forced specification prose to enumerate branch
quirks instead of one post-forwarding invariant.

### Goals

*   Invoke `markArrival` from one post-validation `pForward` gate in
    `processPkt` across all path types and enforce exact SCION `HdrLen` before
    path dispatch.
*   Validate hop expiry, payload length, IP non-v4-mapped source host,
    non-looped `SrcIA`/`DstIA`, and external outbound egress on
    `onehop.PathType`, setting `ttOut` and `ttIn` consistently with
    `scion.PathType`.
*   Reject non-IP (`HostTypeSVC` and unassigned `SrcAddrType`) source addresses
    cleanly in `dataplane` and `scion.peerAddr` without panicking or addressing
    SCMP error replies to non-IP sources, and document why CION departs from the
    SCION draft's bootstrap-only `OneHopPath` and path-reversal rules.

### Non-goals

*   Sending SCMP error replies for discarded `onehop.PathType` packets
    (`packSCMP` reverses multi-hop paths only) or reversing `OneHopPath` into
    `SCIONPath` on reply sockets.

## Design

*   **Exact `HdrLen`, IP `SrcAddrType`, and single `pForward` arrival-marking
    gates** ([processor.go](/pkg/core/dataplane/processor.go),
    [marks.go](/pkg/core/dataplane/marks.go)): right after `decodeLayers`,
    `processPkt` verifies `len(p.scionLayer.Contents) == slayers.CmnHdrLen +
    p.scionLayer.AddrHdrLen() + p.scionLayer.Path.Len()` (closing the
    trailing-slack gap in `onehop.Path` and `scion.Raw` decoders that would
    break `updateSCIONLayer`'s same-size header rewrite) and `SrcAddrType ==
    T4Ip || SrcAddrType == T16Ip` (discarding `T4Svc` and unassigned source
    address types with `errInvalidSrcAddr` ahead of every `pSlowPath` check so
    `prepareSCMP` never addresses an SCMP error reply to a non-IP source). It
    then assigns `disp` across every `PathType` branch and calls
    `p.markArrival()` iff `disp == pForward`. BFD (`pDone`), slow-path
    (`pSlowPath`), and discarded (`pDiscard`) packets never reach
    `markArrival`, and locally originated forwards (`p.ingressFromLink == 0`)
    return immediately inside `markArrival`.
*   **Shared source-host and hop-expiry validation**
    ([processor.go](/pkg/core/dataplane/processor.go),
    [dataplane.go](/pkg/core/dataplane/dataplane.go),
    [conn.go](/pkg/libs/scion/conn.go),
    [scmp.go](/pkg/libs/scion/scmp.go),
    [responder.go](/pkg/core/responder/responder.go),
    [selection.go](/pkg/modules/topology/impl/measured/selection.go)):
    *   `hopExpired(ts, exp, now)` is shared by `validateHopExpiry` and
        `processOHP`.
    *   `srcAddrIs4In6(&s)` checks `Is4In6()` on `T16Ip` sources across both
        `validateSrcHost` (`pSlowPath` `SCMPCodeInvalidSourceAddress` on
        `scion.PathType`, including transit arrivals) and `processOHP`
        (`pDiscard` `ErrUnsupportedV4MappedV6Address` on `onehop.PathType`),
        while `peerAddr` in `pkg/libs/scion` rejects `err != nil || src.Type()
        != addr.HostTypeIP` before calling `src.IP()`. Comments in `conn.go`,
        `scmp.go`, `responder.go`, and `selection.go` align with
        `architecture.md` on answering `OneHopPath` arrivals over a fresh
        `OneHopPath` out of the arrival interface.
*   **Consistent `processOHP` checks and `trafficType`**
    ([processor.go](/pkg/core/dataplane/processor.go)): `processOHP` documents
    the departure from Sections 2.4.3 and 4.2.2 of the SCION data-plane draft
    and rejects expired `FirstHop`, `int(s.PayloadLen) != len(s.Payload)`,
    invalid source hosts, self-looped `SrcIA == DstIA` (`s.DstIA == localIA` on
    outbound; `s.SrcIA == localIA` on inbound), and — after outbound `FirstHop`
    MAC verification so unauthenticated tags still report
    `errMacVerificationFailed` — missing or non-external `ConsEgress` links,
    stamping `ttOut` on outbound forwards and `ttIn` on inbound forwards.

## Alternatives

*   **Reverse `OneHopPath` into `SCIONPath` in `peerAddr` as upstream `slayers`
    supports:** fails on candidate and NAT-rebound links whose BFD session is
    `Down` (`validateEgressUp` drops `SCIONPath` egress and `externalLink`
    routes `SCIONPath` to the persisted locator rather than `answerAddr()`),
    and leaves passive-link initiation on `OneHopPath` regardless.
*   **Keep per-branch `markArrival` calls and minimal `processOHP` checks:**
    leaves scattered hooks, `HostTypeSVC` panics, overlong `HdrLen` header
    shifts, and validation asymmetry in `processor.go`.

## Verification

### Test plan

*   **One-hop validation and forwarding (`TestProcessOHP`):** valid outbound
    (`ttOut`, exact updated `SegID`) and valid IPv4/IPv6 inbound (`ttIn`,
    `SecondHop` populated and MAC'd) packets forward under a fixed clock;
    packets against construction direction, with an expired first hop, overlong
    `HdrLen`, mismatched `PayloadLen`, service or v4-mapped IPv6 source host,
    wrong or self-looped `SrcIA`/`DstIA`, invalid outbound MAC, internal or
    unknown outbound `ConsEgress`, or unresolved local destination discard.
*   **Source-host and header-length validation
    (`TestValidateSrcHostOnSCIONPath`, `TestPeerAddrRejectsServiceSource`):**
    local and inbound `HostTypeSVC` sources and inbound unassigned
    `SrcAddrType` sources (both on valid hops and paired with an expired hop),
    plus inbound overlong `HdrLen` headers, discard cleanly in `dataplane` (and
    `HostTypeSVC` returns an error in `peerAddr`) without panicking or raising
    non-IP SCMP replies; inbound IPv6 sources forward; and inbound v4-mapped
    IPv6 sources raise `SCMPCodeInvalidSourceAddress` on the slow path.
*   **Arrival marking (`TestArrivalsMarkedByTheirLinksQueue`)** and **metrics
    discard counts (`TestMetricsScrapedOverTheVerifiedChannel`):** forwarded
    external arrivals (`scion.PathType` and `onehop.PathType`) consult the
    policy and mark `CE`, while slow-path (`pSlowPath`), BFD (`pDone`), and
    discarded (`pDiscard`) arrivals ask nothing; metrics pass unchanged.
*   **Mutations** across `processPkt`'s `HdrLen`, `SrcAddrType`, and `pForward`
    gates, `srcAddrIs4In6`, `peerAddr`, and every `processOHP` validation
    branch.
*   **The pipeline.**

### Implementation history

*   **The code:** `processPkt`, `processOHP`, `hopExpired`, `srcAddrIs4In6`,
    and `validateSrcHost` in [processor.go](/pkg/core/dataplane/processor.go);
    error sentinels in [dataplane.go](/pkg/core/dataplane/dataplane.go); doc
    comments in [marks.go](/pkg/core/dataplane/marks.go),
    [scmp.go](/pkg/libs/scion/scmp.go),
    [responder.go](/pkg/core/responder/responder.go), and
    [selection.go](/pkg/modules/topology/impl/measured/selection.go);
    `peerAddr` in [conn.go](/pkg/libs/scion/conn.go); `TestProcessOHP` and
    `TestValidateSrcHostOnSCIONPath` in
    [processor_test.go](/pkg/core/dataplane/processor_test.go),
    `TestArrivalsMarkedByTheirLinksQueue` in
    [marks_test.go](/pkg/core/dataplane/marks_test.go), and
    `TestEchoExchange` and `TestPeerAddrRejectsServiceSource` in
    [scmp_test.go](/pkg/libs/scion/scmp_test.go).
*   **Mutations:** 23 of 23 killed: dropping `processPkt`'s exact-`HdrLen`
    check or non-IP `SrcAddrType` gate (or narrowing it to `T4Svc` only),
    omitting `markArrival` at `pForward`, running `markArrival` on all,
    non-`pDiscard` (`pSlowPath`), or `pDone` (BFD) dispositions, bypassing it
    from `processOHP` or `processSCION`, dropping `processOHP`'s hop-expiry,
    payload-length, v4-mapped source-host, outbound loop-IA, internal-egress,
    unknown-egress, `SegID` update, outbound `ttOut`, inbound loop-IA, or
    inbound `ttIn` rules, dropping `validateSrcHost`'s v4-mapped check or
    treating all IPv6 sources as v4-mapped, and dropping `peerAddr`'s non-IP
    check.
*   **The pipeline passed.**
