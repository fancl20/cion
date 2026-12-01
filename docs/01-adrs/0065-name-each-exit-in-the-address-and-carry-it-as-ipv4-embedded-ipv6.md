# Name each exit in the address and carry it as IPv4-embedded IPv6

*   Status: accepted
*   Date: 2026-12-01
*   Intents: [product](/docs/00-intent/product.md), [engineering](/docs/00-intent/engineering.md)
*   Specs: [architecture](/docs/02-specs/architecture.md), [security](/docs/02-specs/security.md)

[TOC]

## Context and problem statement

Under the [product intent](/docs/00-intent/product.md) and the
[engineering intent](/docs/00-intent/engineering.md), a host reaches the
internet through exit nodes, each a peer under its own WireGuard key
([ADR-0057](/docs/01-adrs/0057-serve-hosts-and-operators-through-tailnet-coordination-wireguard-relays-and-passkey-portal.md)):
the host's session ends at the exit it selected, and its own node relays the
session's datagrams unopened. An exit is a key the host encrypts to. A host
that would choose an exit per flow therefore holds one session per exit —
one login, one address, and one WireGuard device per exit, every exit's key
in it, and a handshake for each exit it first uses — and every node holds
every host, so that any exit can terminate its session.

The devices of a site hold no key at all. A device on a LAN hands its IPv4
packets to a gateway, and the gateway has to carry each flow to an exit:
either as the site's own IPv4, every exit keeping a netstack per gateway so
that a reply finds the device behind a prefix that may collide with another
site's, or rewritten into an address the network routes by itself.

A packet carries no field for the exit its sender chose, so the choice has
to live where forwarding already reads: the destination address. An IPv6
address has the room — a network's prefix, six bytes of a node's ISD-AS
(the ISD's last and the AS's last five), and a whole IPv4 address beside
them — and the node-to-node mesh is WireGuard over SCION paths, carrying
IPv6 as well as IPv4. How should a client name the exit that serves a flow,
how does the choice reach the exit, and who may read the flow on the way?

## Decision drivers

*   **Endpoint path agency (`product`):** Which exit serves a flow is the
    communicating endpoint's choice, made in its data plane at once.
*   **Minimal operational footprint (`product`):** Choosing among many
    exits costs a client no key, session, or login per exit, and an exit no
    state per client site.
*   **Endpoint-only payload trust (`product`):** Transit nodes hold no
    payload keys, and who may read a flow follows from how its sender
    addressed it.
*   **Local reasoning and clarity (`engineering`):** One flat rule decides
    where a packet goes, stated where it is decided.
*   **Soundness (`engineering`):** A node acts on an address only as far as
    the tunnel that carried the packet vouches for it.
*   **External behavioral evidence (`engineering`):** The design is judged
    by the flows the exits serve to clients.

## Considered options

*   **A session per exit:** each exit a peer under its own key; what exists.
*   **An identity per exit on the host's node:** the node derives a WireGuard
    identity per exit and forwards by the identity a host selects.
*   **The site's IPv4, carried as it is:** the mesh carries the LAN's IPv4
    and each exit keeps a netstack per gateway.
*   **The overlay's IPv6 around the IPv4 destination:** every node holds a
    range of one IPv6 network, built from its ISD-AS and the whole IPv4
    address space; a client writes the exit's range around the IPv4
    destination and hands the packet to whichever node it enters through.
*   **A new carrier beside the mesh:** QUIC datagrams over SCION, or the
    SCION data plane alone.

## Decision outcome

Chosen option: **the overlay's IPv6 around the IPv4 destination**, carried
over the WireGuard mesh, realized as follows:

1.  **One range per node, derived from its ISD-AS.** The overlay's IPv6 side
    is one network, a unique-local prefix; a node's range is its slice of
    the network — the prefix, then the node's ISD in one byte and its AS in
    the five beside it, and nothing beside — so the range derives from the
    ISD-AS alone, and no assignment and no directory field exists for it.
    The range holds the whole IPv4 address space: an address of it is the
    range around an IPv4 address, a host's or a site device's own, or a
    destination on the internet.
2.  **A client names its exit in the destination.** A packet for the
    internet through a node is addressed to that node's range around the
    IPv4 destination and handed to whichever node the client enters
    through. The entry carries it by range to the named node — over the
    mesh tunnel, or to its own egress when the entry is that node — and the
    named node alone reads the IPv4 destination and opens the flow from its
    own sockets. No key, session, or handshake with the exit is the
    client's: an exit is an address.
3.  **The answer follows the source's range.** A client sends from an
    address of its entry's range — a registered host from the range around
    its tailnet address, a site's device from the range around its own — and
    the exit answers from the address the flow was addressed by. The answer
    returns to the entry by the source's range, which hands it to the client.
    An answer to an address of the network never enters a host device for a
    host the answering node does not own.
4.  **Each tunnel admits its peer's addresses alone.** A mesh peer admits
    its node's tailnet slice and range; a host peer admits its tailnet
    address and its address inside its owning node's range. A node routes an
    overlay packet only from a source the tunnel that carried it admits, so
    the IPv4 address a packet carries is vouched for by the node or the host
    whose tunnel it rode.
5.  **The mesh carries both families.** IPv4 rides the tailnet range and
    IPv6 the network, each over the same WireGuard tunnels on SCION paths.
    A session keyed to a remote node's key is relayed unopened as before.
6.  **An exit serves both shapes.** The egress terminates the IPv4 flows and
    the flows of its node's range alike in its userspace netstack — an IPv6
    flow whose transport header follows the IPv6 header directly — opens
    each toward the IPv4 address it names, answers from the address the flow
    was addressed by, and refuses the tailnet and the node's loopback.

### Positive consequences

*   One tunnel to the entry serves every exit: a client holds no exit key,
    makes no handshake with a cold exit, and needs no login or address per
    exit.
*   The devices of a site need no key and no address of their own. A
    gateway names an exit per flow by rule, and an exit keeps no context per
    site: one netstack and one flat rule, matched by prefix.
*   An exit is never given a host's key: a client that names exits by
    address is known to its entry alone.
*   Nothing changes in the directory or on the wire: every entry already
    carries the ISD-AS a range derives from.
*   An address names its network's ISD: networks holding different ISDs
    share no address, whatever AS numbers they drew or pinned.
*   The exit a flow leaves through is readable from its address.

### Negative consequences

*   **Trust:** a flow named by address ends at the node the client enters
    through, which decrypts it and encrypts it anew on the mesh to the exit
    — the trust a site's device places in its gateway. A session keyed to an
    exit's key stays sealed to the exit, and a client chooses per packet
    which it asks for; a client that never names an exit by address gives up
    nothing.
*   An address carries an IPv4 destination alone; an IPv6 destination does
    not fit beside a node's ISD-AS.
*   A range leaves each address 32 bits of host part, too few for SLAAC on a
    site's LAN. A site's devices stay IPv4 with the gateway translating and
    choosing; an IPv6-native client holds a static address, and something on
    it writes the exit into each destination.
*   A site's addresses and its internet destinations share the range. That
    is unambiguous only while a site's devices are sources — nothing is
    addressed inbound to them — and an exit serving them inbound needs a
    prefix of its own.
*   A range keeps the ISD's last byte and the AS's last forty bits. That is
    exact for every node the network draws — an ISD of the private range, an
    AS the private range's marker beside forty bits — and two networks share
    an address only when both coincide. An AS pinned with another first byte
    shares its range with any node whose last forty bits match, and every
    network shares the one IPv6 network, as they share the tailnet range.
*   Every node's router and egress read two address families, and a segment
    of an IPv6 flow carries twenty bytes less than one of an IPv4 flow.

## Pros and cons of the options

### A session per exit

*   Good, because the host's session ends at the exit and nothing on the way
    reads it.
*   Bad, because every exit costs the client a key, a handshake, and a
    session, per-flow choice costs a login and an address per exit, and
    every exit holds every host's key.
*   Bad, because the devices of a site hold no key to begin with.

### An identity per exit on the host's node

*   Good, because exit traffic rides the mesh tunnels that exist and one
    client identity serves every exit.
*   Bad, because every node derives and publishes an identity per exit,
    holds a device for each, and reads the traffic it forwards — the same
    trust as an address names, at a far higher price.
*   Bad, because each exit's peer needs an address nothing else routes.

### The site's IPv4, carried as it is

*   Good, because the gateway translates nothing and the mesh carries what
    the site sends.
*   Bad, because home sites number their LANs alike, so an exit keeps one
    netstack per gateway and writes every reply back into the gateway's own
    tunnel.
*   Bad, because a router that knows only the tailnet range counts a site's
    address unroutable.

### The overlay's IPv6 around the IPv4 destination

*   Good, because the destination names the exit, so the entry only routes
    and the client holds one tunnel.
*   Good, because every address on the mesh is one flat prefix-matched
    space, a site's beside a host's beside an internet destination, and an
    exit needs no context per site.
*   Bad, because the node the client enters through reads the flow, the
    scheme carries IPv4 destinations alone, and every node reads two address
    families.

### A new carrier beside the mesh

*   Good, because one trust system — the nodes' certificate chains — admits
    a gateway without a key of its own.
*   Bad, because it is a new framing on both ends, its congestion control
    paces the tunnel, and the data plane alone authenticates neither a
    payload nor its source.
