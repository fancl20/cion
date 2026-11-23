# Anchor network trust in founder-governed TRC and membership chains

*   Status: accepted
*   Date: 2026-11-22
*   Intents: [product](/docs/00-intent/product.md), [engineering](/docs/00-intent/engineering.md)
*   Specs: [security](/docs/02-specs/security.md), [architecture](/docs/02-specs/architecture.md)
*   Supersedes: [ADR-0003](/docs/01-adrs/0003-bootstrap-trust-with-self-issuing-core.md), [ADR-0010](/docs/01-adrs/0010-gate-enrollment-with-a-pluggable-authorizer.md), [ADR-0015](/docs/01-adrs/0015-onboard-authoritative-cores-by-sensitive-trc-update.md), [ADR-0021](/docs/01-adrs/0021-certify-the-neighbor-observe-its-locator.md), [ADR-0029](/docs/01-adrs/0029-follow-each-links-own-flow.md), [ADR-0033](/docs/01-adrs/0033-renew-chains-at-every-core.md), [ADR-0034](/docs/01-adrs/0034-verify-each-chains-membership-and-remove-cores-at-once.md)

[TOC]

## Context and problem statement

Under the [product intent](/docs/00-intent/product.md) and
[engineering intent](/docs/00-intent/engineering.md), nodes and endhosts joining
across an untrusted underlay need cryptographic identities, mutual
authentication, core redundancy for routine certificate renewal, and node or
core removal — without offline root ceremonies, pre-shared node key files,
continuous runtime dependence on external WebPKI certificate authorities, or
distributed revocation-list infrastructure.

At the same time, allowing multiple cores to renew operational certificate
chains introduces a critical authority hazard: if any onboarded core's CA key
can unilaterally mint arbitrary `ISD-AS` identities or linger after compromise,
compromising one secondary core compromises identity across the entire Isolation
Domain.

How should trust bootstrap, admission, multi-core renewal, identity-to-locator
separation, and node/core removal be structured?

## Decision drivers

*   **Automatic convergence after admission (`product`):** Enable automated node
    bootstrap from the founding core's public identity while gating admission
    through an explicit operator-chosen policy seam.
*   **Operator sovereignty and endpoint-only payload trust (`product`):**
    Prevent external WebPKI authorities from governing post-bootstrap trust and
    prevent non-founder cores from minting unauthorized `ISD-AS` identities or
    blocking their own removal.
*   **Empirical runtime adaptation (`product`):** Authenticate peer identity
    cryptographically while allowing underlay IP/port locators to roam across
    NATs and dynamic addresses without re-issuing certificates.
*   **Soundness and fault containment (`engineering`):** Refuse
    startup when no admission policy is configured, deny closed when
    cryptographic verification or policy signals are absent, and keep routine
    chain renewal available across surviving cores during temporary founder
    outages.

## Considered options

*   **Manual offline PKI ceremony and static pre-distributed certificates:**
    Generate TRCs and AS certificates out-of-band and distribute key files to
    nodes prior to deployment.
*   **Continuous WebPKI / ACME certificates for every node:** Authenticate
    all inter-node channels directly with public WebPKI certificates and public
    DNS names.
*   **Equal-quorum multi-founder TRC with Certificate Revocation Lists (CRLs):**
    Require multi-core voting thresholds for all TRC changes and distribute
    signed CRLs to revoke nodes and cores.
*   **WebPKI-bootstrapped founder-governed TRC, pluggable admission seam,
    multi-core operational renewal bounded by founder membership chains, and
    expiration-based lifecycle.**

## Decision outcome

Chosen option: **WebPKI-bootstrapped founder-governed TRC with pluggable
admission, multi-core renewal, and founder membership bindings**, realized as
follows:

1.  **Local keys and WebPKI-bootstrapped TRC trust:** Each node generates its
    private keys locally on first start. The founding core self-issues the base
    TRC and serves its trust endpoint over WebPKI TLS; joiners trust WebPKI to
    authenticate the initial base TRC fetch, verify all subsequent TRCs and
    issued chains cryptographically against the pinned TRC (even when contacting
    the founder's WebPKI-TLS endpoint for enrollment, founder membership
    renewal, or fallback pulls), and authenticate peer-to-peer control channels
    solely with TRC-anchored chains.
2.  **Unified pluggable admission gate on verified facts:** First-time node
    enrollment, host registration, and sensitive core onboarding at the founding
    core pass through one pluggable authorizer seam supplied only with verified
    cryptographic keys and return-routability observations, refusing startup if
    no admission policy is configured and failing closed when the policy signal
    is unreachable.
3.  **Multi-core operational renewal bounded by founder membership:** Onboarded
    authoritative cores join the TRC via sensitive updates signed by the
    founding core so any reachable core can renew operational AS chains. Under
    the default founder membership model, peers additionally present a
    founder-issued membership chain binding their `ISD-AS` to their public key
    (accepted within a bounded validity window so temporary founder outages do
    not disrupt renewals), preventing a secondary core from minting unbound
    identities.
4.  **Unilateral founder removal and expiration-only retirement:** Removing a
    node releases its enrollment record so its membership ages out at
    expiration; removing an onboarded core drops its certificates and core roles
    via a TRC update signed by the founding core's sensitive vote alone while
    interactive handshakes select remaining TRC-anchored chains, requiring no
    CRLs.
5.  **Identity certified, underlay locator observed:** Certificates bind only
    `ISD-AS` identity and public keys, never IP addresses or ports. Per-link
    arrivals steer volatile one-hop replies and BFD keepalives, unproven
    candidate links follow BFD up-state during establishment, and moving an
    established link's persisted transit forwarding locator from network traffic
    requires mutually TRC-authenticated link confirmation over that link (or
    authenticated punch coordination while the link is down).

### Positive consequences

*   Nodes join without manual key distribution or public DNS names while keeping
    all post-bootstrap cryptographic verification independent of external CAs.
*   Secondary cores provide operational renewal availability without gaining the
    power to forge new `ISD-AS` memberships or resist founder removal.
*   Nodes behind dynamic IPs or NATs roam without certificate churn.

### Negative consequences

*   The founding core is the root trust anchor of the ISD: compromise of the
    founding core compromises ISD governance, and permanent loss of its
    sensitive key halts TRC updates until redeployment.
*   Removed nodes retain verifiable chains until short-lived certificate and
    membership windows expire.

## Pros and cons of the options

### Manual offline PKI ceremony and pre-distributed key files

*   Good, because offline air-gapped roots minimize online key exposure.
*   Bad, because manual signing and secret distribution violate
    zero-coordination convergence.

### Continuous WebPKI certificates for every node

*   Good, because ACME issuance is widely standardized.
*   Bad, because requiring public DNS names/ports on NATed nodes and trusting
    public CAs for ongoing inter-AS control violate sovereignty and dynamic
    underlay operation.

### Equal-quorum multi-founder TRC with CRLs

*   Good, because no single founder holds unilateral sensitive-vote authority.
*   Bad, because quorum deadlocks under small-network churn and global CRL
    gossip break availability under partition.

### Founder-governed TRC with pluggable admission and membership bindings

*   Good, because it combines one-command bootstrap, operator-controlled
    admission, multi-core renewal resilience, and bounded secondary-core blast
    radius without CRLs.
*   Bad, because security rests on protecting the founding core and sizing
    validity windows appropriately.
