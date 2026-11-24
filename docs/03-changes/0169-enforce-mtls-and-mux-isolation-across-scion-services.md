# Enforce mTLS and mux isolation across SCION services

*   Status: implemented
*   Date: 2026-11-24
*   Specs: [security](/docs/02-specs/security.md), [architecture](/docs/02-specs/architecture.md)
*   ADRs: [ADR-0053](/docs/01-adrs/0053-adopt-single-node-per-as-scion-architecture.md), [ADR-0055](/docs/01-adrs/0055-anchor-network-trust-in-founder-governed-trc-and-membership-chains.md), [ADR-0057](/docs/01-adrs/0057-serve-hosts-and-operators-through-tailnet-coordination-wireguard-relays-and-passkey-portal.md), [ADR-0063](/docs/01-adrs/0063-enforce-mtls-and-mux-isolation-across-scion-services.md)

[TOC]

## Summary

This change realizes
[ADR-0063](/docs/01-adrs/0063-enforce-mtls-and-mux-isolation-across-scion-services.md)
and the tightened `scionrpc`, `controlplane`, `topology`, and `wireguard`
security invariants in the [security specification](/docs/02-specs/security.md)
and [system architecture specification](/docs/02-specs/architecture.md).
Previously, `EndpointTLS` routed the founding core's WebPKI (`NoClientCert`)
bootstrap channel and a joiner's pre-TRC unpinned channel onto the same
`controlplane.NewServer` HTTP mux as verified mTLS connections while
`peeria.Authenticate` passed unauthenticated requests through to handlers. An
unenrolled client holding a valid multi-hop SCION path to the founder (or a
removed member) could therefore scrape `/metrics`, query
`SegmentLookupService.Segments`, trigger unauthenticated outbound callbacks via
`SegmentRegistrationService.SegmentsRegistration`, or reach `Beacon` without
authenticated sender binding. `peeria.Authenticate` and `scionrpc.ServeHTTP3`
now fail closed (`403 Forbidden`), `scionrpc.ServeEndpoint` and
`controlplane.Server` isolate `Bootstrap`, `Unpinned`, and `Verified` muxes,
`withholdUnverified` binds `RemoteAddr.IA` to the peer certificate's `ISD-AS`,
`retireOutlived` retires pre-pin connections as soon as a TRC is pinned, handler
checks bind segment and link identities to `AuthenticatedIA`, static import/AST
gates confine raw TLS and HTTP/3 listeners to audited seams, and a
reflection-driven `testnetwork` probe suite verifies every registered SCION
service and mount live.

## Motivation

In CION's permissionless join flow, any host linked to an enrolled neighbor
receives propagated beacons and obtains a working SCION path to the founding
core before passing `enrollauth`. Security of internal SCION services and
mounted applications therefore cannot rely on path secrecy or per-handler
boilerplate: handshake regimes without verified client chains must be isolated
onto minimal muxes, member surfaces must fail closed at the middleware and
transport seam, SCION packet source `ISD-AS` headers must be corroborated by
the verified TLS certificate chain, and automated static and live tests must
catch any future unauthenticated service or transport bypass.

### Goals

*   Make `peeria.Authenticate` and `scionrpc.ServeHTTP3` fail closed (`403
    Forbidden`) whenever no verified peer `ISD-AS` is present.
*   Partition `scionrpc.ServeEndpoint` and `controlplane.Server` into
    `Bootstrap` (`TrustMaterialService` and `ChainRenewalService` only),
    `Unpinned` (`SegmentCreationService` only), and `Verified` (all services and
    mounts behind `peeria.Authenticate`), retiring pre-pin connections as soon
    as `AnchorPool()` becomes non-empty.
*   Enforce `RemoteAddr.IA == certIA` in `withholdUnverified`, bind `Beacon`
    (once TRC-pinned) and `SegmentsRegistration` (`LastIA` and registrant
    callback target) plus `Segments` and `wireguard.DirectoryService.List` to
    `AuthenticatedIA`, and bind `measured.NodeDirectory` (`Push`/`Sync`) to the
    neighbor recorded on `remote.IfID`.
*   Enforce transport-seam exclusivity statically via `walk_test.go` and AST
    inspections and dynamically via `protoregistry.GlobalFiles` reflection
    probes in `internal/testnetwork`.

### Non-goals

*   Client-key gating on the HTTPS `/derp` relay (`coordination`'s `derpMap`
    disables UDP STUN so `tsnet`'s `netcheck` probes `/derp` with ephemeral
    node keys, `derpBridge` dials concurrently with `Publish`, and `/derp`
    relays only opaque WireGuard frames rejected by `hostDevice` unless keyed
    to an admitted `HostEntry`).

## Design

*   **Fail-closed peer middleware** ([peeria.go](/pkg/libs/peeria/peeria.go)):
    `Authenticate` returns `403 Forbidden` whenever neither the incoming
    context nor `r.TLS.PeerCertificates[0]` yields a non-zero `ISD-AS`.
*   **Regime-partitioned `Endpoint`, `SrcIA == CertIA`, and pre-pin retirement**
    ([mtls.go](/pkg/libs/scionrpc/mtls.go),
    [serve.go](/pkg/libs/scionrpc/serve.go)):
    *   `handshake` tracks `bootstrap` (set by `EndpointTLS` on the WebPKI
        `SNI == Domain` arm) and `unpinned` (set by `nativeServerTLS` when
        `verifyPeerChain` sees an empty `AnchorPool`).
    *   `ServeEndpoint` routes `h.bootstrap` to `ep.Bootstrap`,
        `h.unpinned != nil` to `ep.Unpinned`, and `h.verified` to
        `peeria.Authenticate(ep.Verified)`, answering `403 Forbidden` whenever
        a connection carries none of those regime marks or the selected regime
        handler is `nil`; `ServeHTTP3` delegates to `ServeEndpoint` with
        `Endpoint{Verified: handler}`.
    *   `withholdUnverified` extracts `cppki.ExtractIA` from the verified leaf
        certificate and clears `PeerCertificates` unless `remote != nil` and
        `remote.IA.Equal(certIA)`.
    *   `retireOutlived` closes connections accepted while `h.unpinned != nil`
        with `H3_REQUEST_REJECTED` (and answers `403 Forbidden`) at their next
        request once `(*creds).AnchorPool()` is non-empty or errors (as well as
        connections accepted while `h.chainless != nil` once `holdsChain`
        becomes true).
*   **Control-plane, topology, and WireGuard handler bindings**
    ([server.go](/pkg/core/controlplane/server.go),
    [beacon.go](/pkg/core/controlplane/beacon.go),
    [segmentservice.go](/pkg/core/controlplane/segmentservice.go),
    [node.go](/internal/services/node.go),
    [directoryservice.go](/pkg/apps/wireguard/directoryservice.go),
    [directory.go](/pkg/modules/topology/impl/measured/directory.go)):
    *   `controlplane.NewServer` builds disjoint `Handler` (verified),
        `Bootstrap`, and `Unpinned` muxes and exposes `Endpoint()`, wired in
        `internal/services/node.go`.
    *   `SegmentService.Beacon` routes unauthenticated (`sender.IsZero()`)
        arrivals exclusively through `Beaconer.HandleBootstrapBeacon` (which
        samples `trcPinned()` once, returning `ErrPinnedRequiresAuth` mapped to
        `CodePermissionDenied` if pinned and recording only unverified
        bootstrap routes otherwise, avoiding any TOCTOU into pinned signature
        verification or candidate storage), and requires non-empty `Entries`
        and `sender.Equal(pcb.LastIA())` whenever `sender` is non-zero;
        `SegmentsRegistration` requires non-zero `AuthenticatedIA`, verifies
        `pcb.LastIA().Equal(peer)`, and addresses `registrantServer` to `peer`;
        `Segments` and `wireguard.DirectoryService.List` require non-zero
        `AuthenticatedIA`.
    *   `measured.NodeDirectory.sender` verifies that
        `Links.Latest().Table()[remote.IfID]` equals `from` whenever
        `Links != nil`.
*   **Static and dynamic invariant gates**
    ([walk_test.go](/pkg/core/walk_test.go),
    [walk_test.go](/pkg/modules/walk_test.go),
    [walk_test.go](/pkg/apps/walk_test.go),
    [transport_seam_test.go](/internal/services/transport_seam_test.go),
    [security_surface_test.go](/internal/testnetwork/security_surface_test.go)):
    production imports of `crypto/tls` and `github.com/quic-go/quic-go/http3`
    are forbidden across `pkg/core` (outside `webpki`), `pkg/modules`, and
    `pkg/apps`; `TestTransportSeam` inspects ASTs across `pkg/`, `internal/`,
    and `cmd/` to confine `ServeEndpoint`, `EndpointTLSConfig.WebPKI`,
    `http3.Server`, `http.Server`, `tls.NewListener`/`tls.Listen`, and
    `.Listen*` calls to audited packages; and `TestSecuritySurface*` discovers
    every registered ConnectRPC method via `protoregistry.GlobalFiles` plus
    `/metrics` and probes them live.

## Alternatives

*   **Leave a shared mux and rely on per-handler `AuthenticatedIA` checks:**
    fragile against future mounts or RPC handlers and leaves unmounted regimes
    reachable up to application parsing.
*   **Gate `/derp` with `VerifyClientsURL`:** breaks `tsnet` `netcheck` HTTPS
    probes (which generate ephemeral node keys because `STUNPort == -1`) and
    races `derpBridge` startup against `DirectoryService.Publish`, without
    adding payload security beyond WireGuard's cryptographic peer admission.

## Verification

### Test plan

*   **Unit tests (`peeria`, `scionrpc`, `controlplane`, `internal/services`,
    `wireguard`, `measured`):** fail-closed `peeria.Authenticate` (`403` on nil
    TLS, empty certs, missing/zero IA);
    `TestServeEndpointIsolatesRegimesAndBindsSourceIA` (WebPKI isolated to
    `Bootstrap`, `ServeHTTP3` rejecting WebPKI with `403`, `SrcIA != CertIA`
    presenting a valid TRC-anchored chain rejected with `403`, matching
    `SrcIA == CertIA` admitted);
    `TestEndpointServesNoIdentityItDidNotVerify` (immediate pre-pin retirement
    on TRC pin) and `TestWithholdUnverifiedAndDispatchClosure` (`nil`
    `RemoteAddr`, unmarked handshake dispatch, `AnchorPool` errors, `nil`
    connection retirement); `TestEndpointPartitionsServices` and
    `TestSegmentServiceEnforcesPeerIdentity`; `metrics_test.go`,
    `directory_test.go`, and `measured/directory_test.go` spoofed-neighbor
    refusal.
*   **Static transport-seam gates (`TestImportRule`, `TestTransportSeam`,
    `TestTransportSeamFixtures`):** verify production import and AST listener
    invariants plus synthetic failing fixtures.
*   **Live adversarial surface probes
    (`TestSecuritySurfaceUnenrolledPathToFounder`,
    `TestSecuritySurfaceRemovedMemberRefused`):** dynamically enumerate all
    ConnectRPC methods via `protoregistry.GlobalFiles` (cross-checked against
    `/proto/` `.proto` files on disk) and `/metrics`, verifying multi-hop
    unenrolled WebPKI and native TLS, unpinned joiner mux isolation and pre-pin
    retirement, and unadmitted, rotated-key, and removed-core chains fail
    closed across `SvcCS` and `SvcDirectory`.
*   **Mutations** across `peeria.Authenticate`, `scionrpc` regime dispatch,
    `SrcIA == CertIA` withholding, and pre-pin retirement, `controlplane` mux
    partitioning and segment identity bindings, `wireguard` `List` auth, and
    `measured` link-neighbor binding.
*   **The pipeline.**

### Implementation history

*   **The code:** [peeria.go](/pkg/libs/peeria/peeria.go) and
    [peeria_test.go](/pkg/libs/peeria/peeria_test.go);
    [mtls.go](/pkg/libs/scionrpc/mtls.go),
    [serve.go](/pkg/libs/scionrpc/serve.go),
    [serve_test.go](/pkg/libs/scionrpc/serve_test.go), and
    [client_chain_test.go](/pkg/libs/scionrpc/client_chain_test.go);
    [server.go](/pkg/core/controlplane/server.go),
    [beacon.go](/pkg/core/controlplane/beacon.go),
    [segmentservice.go](/pkg/core/controlplane/segmentservice.go),
    [server_test.go](/pkg/core/controlplane/server_test.go),
    [segmentservice_test.go](/pkg/core/controlplane/segmentservice_test.go), and
    [enroll_test.go](/pkg/core/controlplane/enroll_test.go);
    [node.go](/internal/services/node.go),
    [metrics_test.go](/internal/services/metrics_test.go), and
    [transport_seam_test.go](/internal/services/transport_seam_test.go);
    [directoryservice.go](/pkg/apps/wireguard/directoryservice.go),
    [directory_test.go](/pkg/apps/wireguard/directory_test.go), and
    [directoryclient_test.go](/pkg/apps/wireguard/directoryclient_test.go);
    [directory.go](/pkg/modules/topology/impl/measured/directory.go) and
    [directory_test.go](/pkg/modules/topology/impl/measured/directory_test.go);
    [walk_test.go](/pkg/core/walk_test.go),
    [walk_test.go](/pkg/modules/walk_test.go), and
    [walk_test.go](/pkg/apps/walk_test.go); and
    [security_surface_test.go](/internal/testnetwork/security_surface_test.go).
*   **Mutations:** 29 of 29 killed: making `peeria.Authenticate` pass through on
    zero IA; omitting `EndpointTLS` bootstrap or `nativeServerTLS` unpinned
    handshake marks; exposing `ServeHTTP3` on `Bootstrap`; routing `Bootstrap`,
    `Unpinned`, or unmarked handshakes to `Verified`/`Unpinned` or omitting
    `peeria.Authenticate` on `Verified` in `dispatchEndpoint`; omitting pre-pin
    TRC-anchor or error retirement in `handshake.outlived` or `retireOutlived`'s
    `403` fallback when `conn == nil`; omitting `remote == nil` or
    `RemoteAddr.IA == certIA` in `withholdUnverified`; omitting
    `peeria.Authenticate` on `Server.Handler`, leaking `SegmentLookupService`,
    `SegmentRegistrationService`, or `Mounts` onto `Bootstrap`, or leaking
    `TrustMaterialService` onto `Unpinned`; allowing unauthenticated `Beacon`
    on a pinned node in `HandleBootstrapBeacon` or routing `sender.IsZero()`
    into `HandleBeacon`, omitting `Beacon` or `SegmentsRegistration` `LastIA`
    or empty-entries checks, omitting `SegmentsRegistration`, `Segments`, or
    `wireguard.DirectoryService.List` peer authentication, addressing
    `registrantServer` to `remote.IA` instead of `peer`, and omitting
    `measured.NodeDirectory.sender`'s link-neighbor IA check.
*   **The pipeline passed.**
