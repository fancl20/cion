# Security specification

This document is the normative **Declaration** of CION's trust boundaries,
cryptographic invariants, admission controls, and failure-posture obligations,
grounded in the [product intent](/docs/00-intent/product.md) and the
[engineering intent](/docs/00-intent/engineering.md), and paired with the
[system architecture specification](/docs/02-specs/architecture.md).

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD",
"SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be
interpreted as described in [RFC 2119](https://www.ietf.org/rfc/rfc2119.txt)
and [RFC 8174](https://www.ietf.org/rfc/rfc8174.txt).

[TOC]

## Trust boundaries and threat model

A CION node enforces five distinct external boundaries:

1.  **Endhost to home node:** Endhost sessions addressed to remote exit nodes
    (or remote node peers) by their WireGuard keys crossing the home node
    MUST remain encrypted end-to-end under the host's WireGuard session so
    the relaying home node possesses no keys to decrypt them, while
    cross-node host-to-host packets traverse encrypted node-to-node WireGuard
    mesh tunnels between the communicating hosts' home nodes. A packet a host
    addresses into the overlay's IPv6 network names an exit by address
    instead of by key: the node the host enters through ends the host's
    session for it and MUST carry the packet by the range its destination
    names — over a mesh tunnel to the node holding the range, or to its own
    default delivery when it holds the range itself — as a site's gateway
    carries its site's traffic. Every node MUST route an overlay packet only
    from a source the tunnel that carried it admits for its peer. Endhost
    coordination login MUST authenticate the founding core over WebPKI TLS
    and bind the host's Tailscale machine key over the coordination channel.
2.  **Node to founding core (`webpki` channel):** A joining node's initial fetch
    of the founding core's base TRC MUST be authenticated via WebPKI TLS (even
    when carried over an unverified reversed bootstrap beacon route). Once the
    base TRC is pinned locally, all TRCs and certificate chains received over
    the founding core's WebPKI-TLS channel (including enrollment, founder
    membership renewal, core TRC pulls, and fallback fetches) MUST be verified
    cryptographically against the pinned TRC so WebPKI authorities cannot forge
    network trust material, and peer-to-peer node control channels (`scionrpc`)
    MUST NOT depend on WebPKI authorities.
3.  **Node to node (unauthenticated first contact):** Unauthenticated underlay
    `Rendezvous` messages MUST NOT transition or re-aim `established` links;
    binding replies MUST NOT mutate link state or exceed the request datagram's
    byte length; domain-tagged broadcast discovery binding probes MUST be
    rejected unless carried on a binding request with a non-zero 32-byte
    SHA-256 digest matching the acceptor's configured `--trust.domain` while the
    acceptor holds a locally valid TRC-anchored operational certificate chain;
    and unauthenticated rendezvous and enrollment endpoints MUST enforce
    per-source or per-claim rate and candidate bounds.
4.  **Node to node (control and forwarding):** Every SCION-borne HTTP/3 RPC
    endpoint (`scionrpc`) MUST partition request routing by TLS handshake
    regime and fail closed whenever an unauthenticated or unverified connection
    targets a member-only surface — aborting peer-unverified native-TLS
    handshakes on TRC-pinned endpoints at TLS setup, omitting member-only
    routes from minimal bootstrap and pre-TRC multiplexers, and answering
    `403 Forbidden` whenever an unpopulated regime or a verified-member
    multiplexer is reached without a verified, source-consistent peer chain:
    *   The founding core's WebPKI-TLS bootstrap regime MUST expose ONLY
        `TrustMaterialService` and `ChainRenewalService`.
    *   An unpinned joiner's pre-TRC server regime MUST expose ONLY
        `SegmentCreationService` (`Beacon`), and MUST retire any connection
        accepted before TRC pinning at its next request once the base TRC is
        pinned locally.
    *   Every other SCION-borne RPC procedure and HTTP mount (including
        `SegmentRegistrationService`, `SegmentLookupService`, pinned `Beacon`
        reception, topology `LinkService` and `DirectoryService`, `voting`,
        `/metrics`, and the `wireguard` directory service; `Beacon` and `Probe`
        client dials omit server-chain verification solely on the dialer side)
        MUST require mutually verified non-expired TRC-anchored operational
        certificate chains (plus founder-issued membership chains when
        `founder` membership mode is active) AND MUST verify that the SCION
        packet source `ISD-AS` equals the peer leaf certificate's subject
        `ISD-AS`, withholding peer identity whenever they differ.
    *   Candidate beacons (excluding unstored joiner bootstrap routes) and
        node-directory entries MUST verify against TRC-anchored chains, and
        forwarded SCION `scion.PathType` packets and outbound `onehop.PathType`
        packets MUST verify or compute hop-field MACs under the local AS's
        forwarding key in accordance with the
        [SCION data-plane specification](/docs/99-external/specs/draft-dekater-scion-dataplane.txt).
5.  **Transit nodes:** Confidentiality and integrity of inter-node control RPCs
    and endhost/mesh traffic MUST be enforced end-to-end above the SCION
    forwarding layer (`scionrpc` QUIC/TLS for control RPCs, WireGuard for
    host/mesh payloads) without trusting transit ASes with payload keys.

## Key and identity invariants

*   Each node MUST generate its SCION AS, forwarding, voting, CA/root, and
    WireGuard private keys locally (on initial startup or key rotation), persist
    state files with owner-only permissions (`0600`), and MUST NOT read those
    private keys from CLI arguments or transmit private keys over the network
    (the founding core MAY load an operator-supplied WebPKI TLS key via
    `--trust.key-file`).
*   A node MUST hold no privilege of its host's kernel to serve a site: the
    making of the intake it reads the site's packets through, and the
    direction of the site's packets into it, MUST stand in a process apart
    from the node, which MUST run none of the node's work nor hold a key, an
    address, or a certificate of it.
*   On interactive channels, a peer's authenticated identity (`ISD-AS`) MUST be
    derived exclusively from its verified operational certificate chain (and its
    founder membership chain when `--trust.membership=founder`) corroborated
    against the SCION source `ISD-AS`, never from unauthenticated underlay
    IP/port locators or unverified SCION headers alone. Once a node has pinned
    its TRC, `Beacon` reception and `SegmentsRegistration` MUST require the
    authenticated peer `ISD-AS` to match the segment's last-hop `ISD-AS` (and
    missing registration trust material MUST be fetched solely from that
    authenticated registrant `ISD-AS`), and topology `DirectoryService`
    (`Push`/`Sync`) MUST require the authenticated peer `ISD-AS` to match the
    neighbor bound to the arrival link interface. Arriving packets MAY update a
    link's volatile one-hop reply and BFD keepalive address (and unproven
    candidate links MAY follow BFD up-state prior to establishment), whereas
    updating an established link's persisted transit forwarding locators from
    network traffic MUST require either a mutually TRC-authenticated
    `LinkService` confirmation arriving over that direct link or a mutually
    TRC-authenticated `LinkService` punch while that link's BFD verdict is
    `down`.
*   An AS MUST appear in a valid forwarding path ONLY via hop fields signed by
    that AS's own forwarding/MAC key in accordance with the
    [SCION data-plane specification](/docs/99-external/specs/draft-dekater-scion-dataplane.txt)
    and
    [SCION PKI specification](/docs/99-external/specs/draft-dekater-scion-pki.txt).

## Admission, membership, and core-governance controls

*   **Single admission gate:** Initial first-issuance node enrollment for an
    unbound `ISD-AS`, initial unregistered endhost coordination login, and
    sensitive TRC core-voting submissions short of the founder's vote at the
    founding core MUST pass through the configured `enrollauth` authorizer when
    set.
*   **No open founding CLI gate by default:** Founding-core CLI startup (`cion
    run core` without `--topology.neighbor`) MUST refuse to start unless an
    explicit `--trust.enroll-auth` method is configured; when no authorizer is configured in service assembly,
    unregistered host coordination login and sensitive core-voting admission
    MUST deny, initial host admission MUST additionally deny when missing a
    valid policy-minted credential, and any admission check whose backing signal
    or verifier fails or is unreachable MUST fail closed (deny).
*   **Host key-to-node binding:** Host authorization keys minted for tailnet
    registration MUST bind the admitted host to a designated home node `ISD-AS`.
*   **Founder-anchored membership and core removal:**
    *   Under `--trust.membership=founder`, every interactive `scionrpc` peer
        verification (outside server-unverified `Beacon`/`Probe` dials and
        unpinned joiner handshakes) MUST require — alongside a non-expired
        operational certificate chain — a founder-issued membership chain
        binding the peer's `ISD-AS` to its subject key, verified
        cryptographically at its issuance timestamp and, once the verifier holds
        its own founder membership chain, accepted only when the peer's
        membership issuance timestamp precedes the verifier's own by at most a
        bounded window.
    *   Removing a node at the founding core MUST release its `ISD-AS` admission
        binding so its founder membership cannot renew.
    *   Removing an onboarded core MUST take effect via a TRC update signed by
        the founding core's sensitive vote alone (with zero grace period under
        `founder` membership, or rotation grace period under `none` membership),
        dropping all certificates naming that core and removing it from
        `CoreASes` and `AuthoritativeASes` in the new TRC while interactive TLS
        handshakes select remaining TRC-anchored chains.
    *   Every node MUST require the predecessor TRC's founding sensitive voter
        signature on every non-base TRC update, and the founding core MUST
        co-sign a presenting core's update ONLY when (1) the update is a valid
        successor modifying solely that presenting core's own material without
        dropping any previously held certificate class of that core and with
        proof-of-possession on any added root certificate, and (2) the update
        either satisfies predecessor regular-voting verification on its own or
        is a sensitive update approved by `enrollauth`.
*   **Expiration over revocation lists:** Operational certificates and TRCs MUST
    enforce finite validity intervals at verification time, `founder` membership
    chains MUST enforce the bounded issuance-timestamp window above once own
    membership is initialized, and nodes MUST NOT distribute or consult
    Certificate Revocation Lists (CRLs); exact validity durations, window
    bounds, and renewal cadences MAY vary in Layer 3.

## Failure-posture invariants

*   **Fail-closed security gates:** Signature verification failures, invalid
    TRC or membership bindings, and unreachable admission authorizers MUST
    reject the exchange or packet unconditionally.
*   **Fail-open forwarding survival:** Unauthenticated SCMP
    `ExternalInterfaceDown` notifications MUST NOT flip link BFD liveness or
    retire `links` entries (serving only to mark composed paths suspect and
    prompt probing), `links` entries MUST NOT be retired immediately on
    unauthenticated failure packets, and failure or absence of optional
    resident applications (`wireguard`, `coordination`, `egress`, `gateway`,
    `mihomo`, `voting`, `portal`, `ping`) MUST NOT halt core SCION packet
    forwarding or link liveness on surviving links.
