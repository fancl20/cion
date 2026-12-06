# Serve a site's LAN as packets behind a privileged helper

*   Status: accepted
*   Date: 2026-12-03
*   Intents: [product](/docs/00-intent/product.md), [engineering](/docs/00-intent/engineering.md)
*   Specs: [architecture](/docs/02-specs/architecture.md), [security](/docs/02-specs/security.md)

[TOC]

## Context and problem statement

Under the [product intent](/docs/00-intent/product.md) and the
[engineering intent](/docs/00-intent/engineering.md), a host reaches the
internet through an exit it names in the destination: a packet addressed to
the exit's range of the overlay's IPv6 network rides the WireGuard mesh by
range, and the named exit alone opens the flow from its own sockets
([ADR-0065](/docs/01-adrs/0065-name-each-exit-in-the-address-and-carry-it-as-ipv4-embedded-ipv6.md)).
The devices of a site — the phones, consoles, and laptops of one LAN — hold
no key and run no client. That record presumes a gateway that translates a
site's packets and names an exit for each flow by rule, and decides neither
how a site's packets reach a node nor what such a gateway is. A node,
meanwhile, is one unprivileged userspace process, requiring no forwarding,
routing-table, or virtual-interface privilege of its host
([ADR-0053](/docs/01-adrs/0053-adopt-single-node-per-as-scion-architecture.md);
[architecture](/docs/02-specs/architecture.md)), and a LAN's packets can reach
it only through that host's kernel.

Three facts shape the seam. A site's traffic goes two ways — some of it
belongs on the site's own line to the internet, the rest goes through the
network — and a split made in userspace costs every packet on the site's own
line a round trip through the node, where the kernel's traffic-control hook
at a LAN's interface can make it before a packet climbs the stack, as
[dae](https://github.com/daeuniverse/dae) does. The node's outbound is a
tunnel, which carries packets: a proxy protocol, dae's kind of outbound,
speaks only through a socket, and the hook can hand a packet to a socket as
readily as to a device. And taking a packet from the kernel into a process
takes a virtual interface, which only a privileged process can create.

How does a site's LAN reach a node, where is the split made, which privileges
does that take and where do they live, and what does a site's device get that
a host gets? The rule engine itself — what a rule may match, and where a
site's names resolve — is decided apart.

## Decision drivers

*   **Endpoint path agency (`product`):** Which exit serves a flow is chosen
    per flow and at once, in the data plane — by the communicating endpoint,
    or by the site's gateway that meets the network on a device's behalf.
*   **Minimal operational footprint (`product`):** A site's devices need no
    client and no key of their own, a site no login of its own, and an exit
    keeps no state per site.
*   **Endpoint-only payload trust (`product`):** A site's flow is readable at
    its gateway and at the exit it names alone, and the process that directs
    the site's packets holds no key.
*   **Local reasoning and clarity (`engineering`):** The node meets whatever
    holds the site's privileges at one seam — a descriptor through which
    packets pass and nothing else, the node's start beside it — and the
    gateway carries no transport machinery of its own.
*   **Soundness (`engineering`):** The node acts on a packet only as far as
    what delivered it vouches for, and a packet the network cannot carry fails
    visibly at the gateway, back to its sender.
*   **Fault containment (`engineering`):** A failure in what holds the site's
    privileges costs neither the node's keys nor its forwarding, and a node
    that serves no site is left as it is.
*   **The site's own line is not the network's (unanchored):** Traffic a site
    sends on its own line gains nothing from the network, and the node's
    process carries none of it.

## Considered options

*   **A packet intake behind a helper:** the kernel splits the site's traffic
    at the LAN interface, and the packets bound for the node enter it through
    a virtual interface that a privileged process on the site's host, the
    helper, creates and hands over.
*   **A socket intake behind the same helper:** the kernel ends each device's
    connection in a socket and hands the socket to the gateway, which opens
    the connection again toward an exit — dae's own shape.
*   **The privileges inside the node process:** the node creates the interface
    and loads the program itself, wherever its gateway application is loaded.
*   **Every packet into the node:** no program in the kernel; the node reads
    all of the site's traffic and sends what belongs on the site's own line
    back to the kernel.
*   **A stock client as the site's router:** a client at the site advertises
    the LAN's prefix and selects an exit, as a host does.

## Decision outcome

Chosen option: **a packet intake behind a helper**, realized as follows:

1.  **A node serves a site as a gateway application.** The gateway is a
    resident application, optional and selected by name like the egress, and
    it borrows the WireGuard application's router, as the egress does. Left
    to the node's inference, it loads on any of its arguments standing, and
    given halfway it refuses the start, naming the argument to give, rather
    than the node serving no site in silence — the inference rule permitting
    this of an application. It takes the site's packets in through the
    descriptor of a virtual interface — the intake — and terminates no
    connection of its own: a
    device's TCP and UDP run between the device and the exit's netstack, and
    its ICMP is relayed there, as a host's are. It names an exit for each
    flow by rule — a flow being the packets of one connection or of one echo
    exchange, told apart by its protocol, its addresses, and its ports where
    it has them — and hands each packet to the router. The devices of the
    site keep their addresses and hold no key and no client.
2.  **The split is made in the kernel, at the site's LAN interface.** A
    program on the interface's traffic-control hook decides each packet by
    the site's split rules: a packet on the site's own line is forwarded by
    the kernel and never enters the node's process, and a packet bound for
    the node is directed into the intake. The packets of one flow take one
    way — the verdict is the datagram's, a fragment taking the way of its
    first fragment — and a packet that belongs to no flow the exits serve, an
    IPv6 packet or a protocol beyond TCP, UDP, and ICMP, stays on the site's
    own line.
3.  **The privileges live in a helper, and the node keeps none.** The hook,
    the interface, and the forwarding of the site's own line take privileges
    the node does not hold and must not. A separate process on the site's
    host, the helper, holds them: it installs the program and the interface
    and hands the node the interface's descriptor, and it may start the node
    too, as the node's user, stopping it when the helper is stopped. For the
    site's packets, that descriptor is the whole seam between them. The
    helper is no part of the node: it runs none of the node's work — it may
    be the node's own binary, entered by another command — and it holds no
    key, no address, and no certificate of the node, so it can direct the
    site's packets, start the node and stop it, and nothing more. The node
    stays the one unprivileged process it is.
4.  **Each packet rides by the range, as a host's does.** The gateway names
    the exit in the destination — the exit's range around the IPv4
    destination — and sends from its own range around the device's address,
    for a source among the site's addresses alone, as each tunnel admits its
    peer's addresses alone. The node carries the packet by range to the exit:
    over a mesh tunnel, or — when the range is the node's own — to the egress
    beside the gateway, a gateway's packet taking the way a device's decrypted
    packet does. The answer returns by the gateway's range, and among the
    addresses of a node's own range the router tells the addresses a gateway
    claims — its site's devices — from the internet destinations a client
    names the node for: the former go to the gateway, the latter to the
    egress. The gateway keeps one row for each flow a device opens, for as
    long as the flow speaks: the exit its first packet was given. The flow's
    later packets take that exit, for another would show the peer a new
    source address; and only a packet answering the flow, from the range of
    that exit, reaches the device, restored to the device's shape and sent
    back through the intake. Anything else the network sends to a claimed
    address is dropped.
5.  **The gateway answers the device as a router does.** It reports what it
    cannot carry instead of dropping it in silence: a datagram too large for
    the mesh, a datagram's first fragment, for no exit takes a fragment, and
    a packet no exit is named for — a rule that names none, the gateway's
    own node with no egress beside it, or a flow the gateway can hold no row
    for. And the device's own ICMP, an echo, is carried to the exit its rule
    names.

### Positive consequences

*   The devices of a site reach every exit its rules may name with no client,
    no key, and no login, and the exit is chosen per flow.
*   Traffic on the site's own line costs the node nothing: the kernel
    forwards it, and the node never sees it.
*   Each packet bound for the network enters the node once, and no connection
    ends at the site: the device's transport runs to its exit, so ICMP and the
    path's packet size reach the device as on any router.
*   The node process stays unprivileged and alone with the network's keys; a
    node that serves no site is untouched, and the helper that holds a site's
    privileges can direct packets, start the node and stop it, and no more.
*   An exit keeps no context per site — a site's flow arrives as a host's —
    and nothing changes in the directory or on the wire.

### Negative consequences

*   **Trust:** the gateway reads all its site's traffic and seals it anew on
    the mesh toward the exit — the trust a site's device places in its
    gateway.
*   **Agency at the gateway:** a site's device does not choose its exit; its
    gateway chooses for it, by the site's rules.
*   **A second, privileged process:** a site runs the helper beside the node,
    on the host that carries its LAN interface, on Linux alone and on a kernel
    that carries the hook, and it configures its split rules for the helper
    apart from the exit choice it configures for the node.
*   **IPv4 alone, inherited:** a site's IPv6 traffic does not enter the
    network — the range carries an IPv4 destination alone
    ([ADR-0065](/docs/01-adrs/0065-name-each-exit-in-the-address-and-carry-it-as-ipv4-embedded-ipv6.md))
    — and the kernel's verdict leaves it on the site's own line.
*   **A claimed address is no destination:** no flow is opened inbound to a
    site's device — the gateway hands a device the answers to its own flows
    alone — and a device's address, once its gateway claims it, is no longer
    an internet destination its node's exit serves: a client that names the
    node for it reaches the gateway, which drops the packet. The range holds
    a site's devices and its internet destinations alike, as that record
    said; a claimed address is the device's.
*   **Shared bounds:** a site's flows count against the bounds of the exits
    they name, as one host's do, so a busy site can crowd an exit.
*   **The mesh's path:** the gateway chooses the exit of a flow and never its
    path, which stays the lease of the mesh.
*   **One address space per site:** the segments of a site share one gateway
    only while their addresses do not overlap.

## Pros and cons of the options

### A packet intake behind a helper

*   Good, because a packet bound for the network enters the node once and
    ends no connection there, and the device's transport runs to the exit.
*   Good, because traffic on the site's own line is forwarded by the kernel
    and never enters the node.
*   Good, because the node stays one unprivileged process, as its partition
    decided
    ([ADR-0054](/docs/01-adrs/0054-partition-node-into-core-libraries-modules-and-applications.md)),
    alone with the network's keys.
*   Bad, because a site runs a second, privileged process, on Linux alone.
*   Bad, because the gateway owes a device what a router owes — the path's
    packet size, and ICMP — which a terminated connection would have hidden.

### A socket intake behind the same helper

*   Good, because the kernel ends the device's transport and the gateway
    opens it again toward an exit, with no packet header for the gateway to
    rewrite.
*   Good, because the shape is dae's own, and runs.
*   Bad, because each connection costs a termination and a second transport
    endpoint at the site, with a copy each way, where a tunnel needs none.
*   Bad, because a socket carries no ICMP, and a datagram larger than the
    mesh's packet is lost without a word to the device.

### The privileges inside the node process

*   Good, because the node and its gateway are one process with no seam
    between them.
*   Bad, because the process holding the network's keys would load a program
    into the kernel and own a virtual interface — the authority the node was
    kept from — on every host that serves a site.
*   Bad, because a fault in that code costs keys and forwarding together.

### Every packet into the node

*   Good, because no program runs in the kernel, and the node sees every
    packet of the site.
*   Bad, because traffic on the site's own line then costs two crossings,
    into the node and back to the kernel, and the way back needs the same
    privileges.
*   Bad, because the node's process then handles traffic that never belongs to
    the network.

### A stock client as the site's router

*   Good, because nothing is built: a client at the site and the LAN's default
    route suffice.
*   Bad, because the site is then a host — a key and a login of its own —
    and its devices ride as that host's, on an exit selected from its netmap;
    a choice per flow is the proxy provider's alone
    ([ADR-0057](/docs/01-adrs/0057-serve-hosts-and-operators-through-tailnet-coordination-wireguard-relays-and-passkey-portal.md)),
    so the router would have to run a host's proxy engine.
