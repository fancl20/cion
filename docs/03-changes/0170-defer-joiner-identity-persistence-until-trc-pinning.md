# Defer joiner identity persistence until TRC pinning

*   Status: implemented
*   Date: 2026-11-25
*   Specs: [security](/docs/02-specs/security.md), [architecture](/docs/02-specs/architecture.md)
*   ADRs: [ADR-0053](/docs/01-adrs/0053-adopt-single-node-per-as-scion-architecture.md), [ADR-0055](/docs/01-adrs/0055-anchor-network-trust-in-founder-governed-trc-and-membership-chains.md)

[TOC]

## Summary

This change fixes premature first-start identity persistence on local joiners
and hardens rendezvous ISD validation in the measured topology provider,
upholding the WebPKI TRC-anchoring and single-ISD invariants in the
[security specification](/docs/02-specs/security.md) and
[system architecture specification](/docs/02-specs/architecture.md). Previously,
`setupNode` wrote a first-start local joiner's `IAFile` (`ia`) immediately after
`CompleteIdentity` received an unauthenticated UDP `RendezvousReply` — prior to
connecting to the founding core over WebPKI TLS and verifying the network's base
TRC — so a mistyped `--topology.neighbor` or spoofed rendezvous packet claiming
a wrong ISD permanently locked the state directory across restarts. Measured
`ASTypeNormal` joiners now hold their adopted `ISD-AS` provisionally in memory
until a verified TRC for that ISD is present in `trust.db`, clear uncommitted
`links.db` entries on startup whenever `ia` was absent at boot, and reject
wildcard or cross-ISD `RendezvousReply` messages in `CompleteIdentity` and
`dialJoins`.

## Motivation

First-contact underlay rendezvous is intentionally unauthenticated because a
brand-new joiner holds neither a pinned TRC nor an operational certificate
chain; cryptographic proof of the network's ISD arrives only when the joiner
fetches and verifies the base TRC over WebPKI TLS against `--trust.domain`.
Persisting `IAFile` before that WebPKI TRC check commits unauthenticated UDP
claims into permanent identity state. Deferring `IAFile` persistence until TRC
verification (rather than waiting for CSR approval) also preserves a joiner's
`ISD-AS` across restarts while awaiting operator admission under `portal` or
`telegram`.

### Goals

*   Defer `trust.PersistIA` on first-start measured `ASTypeNormal` joiners until
    a verified TRC for the adopted ISD is in `trust.db`, retrying persistence on
    subsequent `SignedTRC` and `InsertChain` calls if a transient write error
    occurred.
*   Clear uncommitted `links.db` entries on startup whenever `IAFile` was absent
    at boot, after acquiring the `bbolt` file lock so held-database detection
    remains intact.
*   Reject wildcard and cross-ISD `RendezvousReply` messages across
    `CompleteIdentity` (both legs) and `dialJoins`.

### Non-goals

*   Changing immediate `IAFile` persistence on founding cores (which own their
    drawn ISD), joining authoritative cores (whose voting and root certificates
    bind the completed `ISD-AS` during assembly), or static
    `--topology.link-set` nodes (whose `ISD` comes from operator-supplied
    configuration).

## Design

*   **TRC-gated `IAFile` commit and uncommitted link cleanup**
    ([node.go](/internal/services/node.go),
    [controlplane.go](/internal/services/controlplane.go),
    [topology.go](/pkg/modules/topology/topology.go)):
    On `created && role == ASTypeNormal && LinkSet == ""`, `setupNode` sets
    `n.iaPending` instead of calling `trust.PersistIA`. In `openState`, once
    every store lock (`trust.db`, `membership.db`, `path.db`, `links.db`) is
    acquired under `storeLockTimeout` and any stale `links.db` entries from an
    aborted uncommitted boot are cleared, `uncommitted := n.iaPending.Load()`
    commits `IAFile` if `trust.db` already holds a TRC from a crash between
    `InsertTRC` and `PersistIA` or otherwise wraps `rawTrustDB` in
    `iaPinningTrustDB`. `iaPinningTrustDB` commits `IAFile` on `InsertTRC`,
    `SignedTRC`, and (once a TRC for that ISD is stored) `InsertChain`.
*   **Wildcard and cross-ISD rendezvous rejection**
    ([provider.go](/pkg/modules/topology/impl/measured/provider.go),
    [linkports.go](/pkg/modules/topology/impl/measured/linkports.go)):
    `CompleteIdentity` skips neighbors returning wildcard `ISD-AS` values or
    failing/mismatching on the naming leg without mutating the provisional draw,
    burning any local link port whose first leg received a reply from a rejected
    neighbor and reserving both burned ports and `z.bootstrap.local` (including
    wildcard `0.0.0.0` / `[::]` port matches) in `Seed`. `dialJoins` rejects
    replies whose `IA` is wildcard or differs from `z.env.IA.ISD()`.

## Alternatives

*   **Defer `IAFile` until chain issuance rather than TRC pinning:** loses a
    node's pending `ISD-AS` across restarts while waiting for interactive
    operator approval in `--trust.enroll-auth portal` or `telegram`, even though
    WebPKI TLS has already authenticated the network's base TRC and ISD.
*   **Unlink `links.db` before opening `bbolt`:** bypasses `storeLockTimeout`
    when another live process holds `links.db` in the same state directory.

## Verification

### Test plan

*   **Unit tests (`measured`, `services`):**
    `TestDialJoinsRejectsWildcardAndCrossISD` for `CompleteIdentity` skipping
    wildcard neighbors and `dialJoins` rejecting wildcard and cross-ISD replies,
    and `TestIAPinningTrustDBRetriesAndClearsCrashLinks` for pre-TRC
    `InsertChain` non-persistence, transient write-error retry on
    `SignedTRC`/`InsertChain`, and crash-window `links.db` clearing.
*   **End-to-end lab (`internal/testnetwork/identity_test.go`):**
    `TestDeferredIAPersistenceSurvivesSpoofedISD` boots a local joiner against a
    rogue `--topology.neighbor` advertising a spoofed ISD, verifies `IAFile`
    remains unwritten, and reboots the same state directory against the real
    founding core to verify stale links clear, `IAFile` persists after TRC
    pinning, and `ping` succeeds.
