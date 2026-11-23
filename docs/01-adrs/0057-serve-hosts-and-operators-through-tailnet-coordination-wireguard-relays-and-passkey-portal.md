# Serve hosts and operators via tailnet, WireGuard relays, and passkey portal

*   Status: accepted
*   Date: 2026-11-22
*   Intents: [product](/docs/00-intent/product.md), [engineering](/docs/00-intent/engineering.md)
*   Specs: [architecture](/docs/02-specs/architecture.md), [security](/docs/02-specs/security.md)
*   Supersedes: [ADR-0005](/docs/01-adrs/0005-serve-endhosts-with-a-wireguard-gateway.md), [ADR-0011](/docs/01-adrs/0011-serve-hosts-with-a-tailscale-coordination-service.md), [ADR-0022](/docs/01-adrs/0022-serve-the-operators-console-as-a-passkey-portal.md), [ADR-0023](/docs/01-adrs/0023-admit-every-host-by-a-key-that-names-its-node.md), [ADR-0024](/docs/01-adrs/0024-serve-egress-as-exit-nodes-relayed-by-the-hosts-node.md)

[TOC]

## Context and problem statement

Under the [product intent](/docs/00-intent/product.md) and
[engineering intent](/docs/00-intent/engineering.md), client endhosts (laptops,
phones, workstations, and servers) need encrypted host-to-host connectivity and
selectable multi-operator internet exit nodes over the SCION network without
installing bespoke SCION client daemons or granting nodes elevated host-kernel
routing privileges. Operators likewise need a phishing-resistant interface to
approve node/core admissions, mint host keys, and remove nodes or cores without
external identity providers.

How should endhost onboarding, overlay data transport, internet egress, and
operator administration be integrated into CION nodes?

## Decision drivers

*   **Minimal operational footprint (`product`):** Terminate overlay tunnels,
    outbound egress, and operator administration inside the self-contained
    unprivileged node binary without external identity/coordination servers or
    privileged host-kernel interfaces.
*   **Automatic convergence after admission (`product`):** Connect admitted
    endhosts and expose selectable exit nodes automatically from a single login
    URL and authorization key.
*   **Operator sovereignty and endpoint-only payload trust (`product`):** Bind
    each host authorization key explicitly to its home operator's node while
    keeping host sessions encrypted end-to-end with keys unknown to relaying or
    transit nodes.
*   **Fault containment (`engineering`):** Run host coordination, WireGuard
    relaying, internet egress, and operator administration as optional services
    whose failures never interrupt core inter-AS forwarding.
*   **Off-the-shelf client adoption:** Allow unmodified, widely deployed client
    applications on desktop, mobile, and server OSes to join without shipping
    and maintaining custom per-OS CION client daemons.

## Considered options

*   **Custom SCION host agent and SOCKS5 egress proxy:** Ship a custom host
    daemon speaking SCION directly and expose remote internet exits as overlay
    SOCKS5 proxies.
*   **External Headscale / OIDC stack with kernel WireGuard interfaces:** Rely
    on external coordination/identity services and kernel-level WireGuard/NAT
    forwarding.
*   **Built-in Tailscale coordination, node-naming host auth keys, userspace
    WireGuard mesh with home-node exit relaying, netstack egress, and a
    WebAuthn passkey operator portal.**

## Decision outcome

Chosen option: **Built-in Tailscale coordination, node-naming host auth keys,
userspace WireGuard mesh with home-node exit relaying, netstack egress, and a
WebAuthn passkey portal**, realized as follows:

1.  **Standard Tailscale client onboarding with node-naming auth keys:** The
    founding core serves a built-in Tailscale-compatible coordination endpoint
    (with an embedded DERP fallback relay) and a founder-hosted WireGuard and
    tailnet directory assigning per-node tailnet slices and distributing node
    keys and host registrations. Endhosts join using unmodified Tailscale
    clients and authorization keys that bind each host to its home node `ISD-AS`
    and pass through the unified admission gate.
2.  **Userspace WireGuard mesh and unopened home-node relaying:** Nodes run
    userspace WireGuard endpoints over SCION paths. Every node appears as a
    selectable exit peer in a host's netmap; the host's home node relays the
    host's encrypted WireGuard packets to remote nodes over SCION paths without
    possessing keys to decrypt the session.
3.  **Userspace netstack internet egress and per-exit proxy service:** Nodes
    offering internet exit terminate authorized exit TCP/UDP flows in an
    in-process userspace netstack (originating outbound connections from
    unprivileged node sockets while coordination distributes configured exit DNS
    resolvers in the netmap) alongside an optional proxy-provider surface for
    per-flow exit selection.
4.  **Passkey-authenticated operator portal:** When paired with portal
    admission, the founding core serves a built-in WebAuthn passkey web console
    for approving node enrollments and core votes, minting node-bound host keys,
    and removing hosts, nodes, or cores.

### Positive consequences

*   Endhosts across all major operating systems join and select exit nodes
    natively with zero CION-specific client software while riding path-aware
    SCION forwarding underneath.
*   Home nodes carry their hosts' remote exit traffic onto SCION paths without
    breaking end-to-end host-to-exit encryption, and nodes run without root or
    `CAP_NET_ADMIN` privileges.
*   Operators administer trust and host onboarding with hardware-backed passkeys
    and zero external OIDC dependencies.

### Negative consequences

*   Maintaining compatibility with the Tailscale client control protocol and
    running userspace WireGuard plus netstack per node increases memory and CPU
    overhead compared to raw kernel packet forwarding.

## Pros and cons of the options

### Custom SCION host agent and SOCKS5 egress proxy

*   Good, because endhosts become native SCION endpoints directly.
*   Bad, because building/maintaining cross-platform TUN/mobile clients and
    configuring per-application SOCKS5 proxies creates severe user friction.

### External Headscale / OIDC stack with kernel WireGuard

*   Good, because it delegates coordination and TUN forwarding to external
    components.
*   Bad, because external services and root kernel interfaces violate
    single-process unprivileged deployment.

### Built-in tailnet coordination, WireGuard relay, and passkey portal

*   Good, because unmodified Tailscale clients, unprivileged single-binary
    nodes, end-to-end encryption, and passkey administration work out of the
    box.
*   Bad, because buffer sizing and userspace packet processing require careful
    memory and throughput engineering.
