# Carry exits named in the address as IPv4-embedded IPv6

*   Status: implemented
*   Date: 2026-12-01
*   Specs: [architecture](/docs/02-specs/architecture.md), [security](/docs/02-specs/security.md)
*   ADRs: [ADR-0065](/docs/01-adrs/0065-name-each-exit-in-the-address-and-carry-it-as-ipv4-embedded-ipv6.md)

[TOC]

## Summary

This change realizes
[ADR-0065](/docs/01-adrs/0065-name-each-exit-in-the-address-and-carry-it-as-ipv4-embedded-ipv6.md)
on the terms the [architecture specification](/docs/02-specs/architecture.md)
and the [security specification](/docs/02-specs/security.md) state: the
overlay's second address family. Every node holds a range of one IPv6
network, derived from its ISD-AS, and an address of a range carries an IPv4
address. A client names an exit by writing the exit's range around an IPv4
destination and hands the packet to its entry; the entry hands it on by
range — over the WireGuard mesh, or to its own egress — the named exit
unwraps the IPv4 destination in its netstack and opens the flow from its own
sockets, and the answer returns to the client's entry by the source's range.
Before, the mesh
carried the tailnet's IPv4 alone and an egress served IPv4 alone. The
directory, the wire, and the tailnet's IPv4 are unchanged.

## Motivation

An exit was a key a host's session was encrypted to. Choosing an exit per
flow therefore cost a client one session, one handshake, and one exit key
per exit, and the devices of a site — which hold no key and hand their IPv4
packets to a gateway — could not choose at all: the gateway would have had
to carry each flow to an exit as the site's own IPv4, every exit keeping a
netstack per gateway so that an answer found the device behind a prefix that
may collide with another site's. A packet carries no field for its sender's
choice of exit, so the choice belongs in the destination address, and the
mesh had no room for it in the tailnet's IPv4.

### Goals

*   Derive a node's range of the overlay's IPv6 network from its ISD-AS
    alone, with no directory field and no wire change.
*   Carry a packet by the range its destination names: the entry routes it to
    the named node's mesh tunnel, and a node hands the packets of its own
    range to its egress.
*   Serve a flow of the node's range in the egress beside the tailnet's IPv4
    flows — TCP, UDP, and echo — opening it toward the IPv4 address the
    address carries and answering from the address the flow was addressed by.
*   Keep the tailnet and the node's loopback out of reach behind an address
    of the network, as they are behind an IPv4 destination.
*   Prove the design on a real network: a client holding one session with its
    entry reaches the internet through whichever exit it names.

### Non-goals

*   The site's gateway: its intake, its rules, its DNS, and its MSS clamp and
    Packet Too Big. A device of a site is the labs' client here, and no
    application's yet.
*   IPv6 destinations: an address of a range carries an IPv4 destination
    alone.
*   Inbound to a site's devices: a range holds a site's addresses and its
    internet destinations alike.
*   An IPv6 network of each network's own: every network shares the one
    prefix, as they share the tailnet range.
*   The client: nothing writes an exit into a destination for a stock client.
*   The node's own address in IPv6: the egress still serves it in IPv4 alone.
*   The private AS range as a rule: nothing refuses an AS outside it. A range
    rests on a network's ASes differing in their last forty bits, as the
    drawn ones do by construction.
*   A delivery by prefix: no application claims a site's addresses yet, so
    the router's deliveries stay address-exact.

## Design

*   **The addressing** ([address.go](/pkg/apps/wireguard/address.go)):
    `Network` is the overlay's IPv6 network, one fixed unique-local `/48`;
    `Range` is a node's `/96` of it, around the node's ISD-AS — the ISD's
    last byte, then the AS without its first; `Address` is the range around
    an IPv4 address; and `Embedded` reads back the IPv4 address an address
    carries — the address itself for an IPv4 one. A range derives from the
    ISD-AS every directory entry carries, so neither the store nor the wire
    form changes. The ISD fits because the network issues chains for the
    private ISD range alone, which a byte holds. The AS loses a byte a drawn
    AS never varies — the private range's marker, beside forty bits — so a
    range names its node alone among drawn ASes.
*   **The router** ([router.go](/pkg/apps/wireguard/router.go),
    [app.go](/pkg/apps/wireguard/app.go)): the table holds every host under
    both its addresses and every mesh peer's slice beside its range, and
    `admit` reads either family's header. Three arrival rules share one
    table:
    *   A packet a device decrypted for a destination inside the overlay
        walks the table: this node's own host to the host device, a served
        address to its delivery, the node's own range to the default
        delivery, and a slice or range to its mesh device.
    *   A packet the host device decrypted for a destination outside both
        ranges takes the default delivery, an IPv6 one outside the network
        as an IPv4 one outside the tailnet — the egress refuses it.
    *   A packet the node's own services produce never takes the default. It
        enters the host device for a directory host's tailnet address — the
        exit sessions that end at the node answer through it — and for this
        node's own hosts alone at their addresses of the network; any other
        address of the network rides to the node whose range holds it.
*   **The devices** ([app.go](/pkg/apps/wireguard/app.go)): each mesh peer's
    allowed IPs gain its range and each host peer's its address of the
    network, so every tunnel admits its peer's second family beside its
    first, and WireGuard's own source check holds for both.
*   **The egress** ([app.go](/pkg/apps/egress/app.go),
    [flows.go](/pkg/apps/egress/flows.go),
    [echo.go](/pkg/apps/egress/echo.go)): the netstack speaks IPv6 beside
    IPv4 and routes the network beside the tailnet; the default delivery
    takes the packets of the node's range, keeping the loopback out as for
    IPv4 and refusing everything but TCP, UDP, and ICMP; the forwarders dial
    the embedded IPv4 address, refusing the tailnet; the echo relay pings it
    and answers in the family the request came in, its ICMPv6 checksum over
    the pseudo-header; and a packet enters the netstack as the family its
    header declares. No address joins the NIC for IPv6: promiscuous, it
    delivers a flow of the range to its forwarders and, spoofing, answers
    from the addressed one.
*   **The segment size**: no constant changes. The netstack advertises
    1220-byte segments for an IPv6 flow and 1240 for an IPv4 one from the
    1280 the router enforces, so a segment of either family fits the overlay
    on its way to the client.

## Alternatives

*   **A delivery of the node's own, beside the default, for the node's
    range:** the egress would have installed a second delivery. The packets
    are the internet's either way, and a packet the node's own services
    produce must never take it; the default takes both shapes, and `Route`
    stops short of the range.
*   **An IPv6 address of the node's own on the egress's NIC:** measured
    through a build overlay before any code changed — the netstack delivers
    a flow of the range to its forwarders and answers it with none. The
    claim would have tied the exit's IPv6 to the directory's assignment for
    nothing.
*   **An answer to a directory host's address of the network entering the
    host device**, as its tailnet address does: falsified on the real
    network. The exit's host device holds no session with a client that
    named it by address, so the answer died there while the entry's relay
    and the exit's host port both stood still. The answer rides by range.
*   **A session per exit beside the entry's, each exit named by its range:**
    a client holding every exit's key reaches an exit's egress with its
    request sealed, but its answer rides back by range through the entry,
    which reads it. Not a sealed session, so not offered as one.
*   **IPv4-mapped addresses for the internet's range:** the netstack's IPv6
    layer drops a v4-mapped destination, and one range for the whole
    internet names no exit.
*   **A next-header check in the echo's parser:** the relay is reached
    through the delivery's dispatch, which hands it ICMP alone, so a packet
    behind an extension header drops there; the parser's own check guarded
    nothing and left.
*   **The node's AS alone, the ISD left out:** the first shape of this
    change. It is exact while a network spans one ISD and its ASes differ in
    all forty-eight bits, but it names no network, so two networks that
    pinned the same AS shared a range. The ISD's last byte fits where a
    drawn AS keeps its marker.
*   **A delivery by prefix for a site's addresses:** nothing claims a site's
    range yet. The gateway's change generalizes `Deliver` when one does.
*   **Asserting that neither node dropped an inner packet:** falsified by the
    pipeline's own run. The counter counts a full queue's drops beside an
    oversized packet's, and under the race detector, with the package's labs
    in parallel, a stream's burst filled a queue — six packets on the exit,
    each retransmitted, the stream returning whole. The counter says nothing
    about the MTU; the stream completing does.

## Verification

### Test plan

*   **The addressing (`wireguard`):** `TestRangeDerivesFromTheISDAS` — the
    range is the network's prefix around the ISD's last byte and the AS's
    last five, a masked `/96` that neither another ISD's nor another AS's
    range overlaps; `TestRangeKeepsTheASsLastFortyBits` — the AS's first
    byte names nothing, the premise a drawn AS satisfies;
    `TestRangeHoldsTheDrawnISDAS` — the premises read from the identity the
    network draws: every ISD fits the byte the range keeps, and a drawn AS's
    first byte is one marker;
    `TestAddressEmbedsTheIPv4Address` — an address is the range around an
    IPv4 address at the edges of the address space and inside it, and
    another ISD's range holds the same address apart from the node;
    `TestEmbeddedReadsTheIPv4Address` — an address reads back as itself and
    an overlay address as the IPv4 address it was built around.
*   **The router (`wireguard`):** `TestRouterCarriesTheNetworksPackets` — a
    table-driven walk of every arrival and destination the second family
    adds: a host naming either of two far exits, an answer toward a site's
    device, the mesh and the host each handing the node its own range, a
    reply to a host of the node, the exit's answer to a client of another
    node riding by range, a served address outranking its range's exit, a
    range no device holds, a destination outside the network from the mesh
    and from a host, and the node's own packets never taking the default;
    without the default the node's own range counts unroutable.
    `TestRouterDropsOversized` keeps a packet too short for its IPv6 header
    dropping. `TestWireguardAppliesDirectoryDiff` and
    `TestWireguardAppliesHostEntries` — each mesh peer admits its slice and
    its range and each host peer its two addresses, and the router's table
    follows the directory under both.
*   **A relayed session (`wireguard`):** `TestRelayedSessionCompletes` — a
    host holding an exit's key names the exit by its range; the packet rides
    the session unopened, the exit's host device admits its source under the
    address of the network, and the exit's router hands it to the default
    delivery.
*   **The egress (`egress`):** `TestServesFlowsNamedByTheNetwork` — a TCP
    stream of 200 KiB and a UDP flow from a host's address of the network
    reach the internet destinations their addresses carry, the outbound legs
    dialed toward the IPv4 address alone, answered from the address each
    flow was addressed by; `TestRefusesTheTailnetNamedByTheNetwork` — a
    tailnet address behind an address of the network dials nothing and ends
    in a reset or an unreachable port; `TestSegmentSizeFollowsTheHeader` —
    1240 and 1220 bytes advertised; `TestRelaysEchoNamedByTheNetwork` — an
    echo request pings the embedded IPv4 address and its reply returns with
    the host's identifier and sequence and a checksum over the
    pseudo-header, a stranger's reply routing nothing;
    `TestDropsLoopbackNamedByTheNetwork`, `TestDropsWhatTheNetworkCarriesNot`,
    and `TestIPv6OutsideTheNetworkNeverEnters` — the loopback, a protocol
    the egress carries none of, a packet behind a fragment header, a
    malformed packet, a message that is no echo request, and IPv6 outside
    the network drop and count. The IPv4-only `TestIPv6NeverEnters` is
    replaced by the last of these.
*   **The network (`internal/testnetwork`):** `TestExitsNamedInTheAddress` —
    on the WireGuard topology with the egress loaded beside it, a client
    that speaks the overlay's IPv6 alone, a WireGuard device holding its
    entry's key and nothing else, sits on the leaf and names the core, then
    the leaf, then the core again; each time a TCP stream long enough to
    segment across the overlay's MTU and a UDP datagram are answered by the
    services of the exit it named. The entry relayed no datagram and the
    exit's host port received none. The stream completing is the proof that
    its segments fit the MTU: the router drops an oversized inner packet at
    every retransmission, which would leave the stream unfinished.
*   **Mutations:** each rule above broken in a scratch copy through a build
    overlay, the working tree untouched, fails its tests; the mutants and
    what caught them are in the results.

### Results

*   **Mutations:** twenty-four mutants, each a rule of this change broken in
    a scratch copy through a build overlay against the final tree, the
    working tree untouched; every one failed its tests, none survived, and
    none failed to build. One candidate was set aside as equivalent, since
    breaking it changes nothing: the two addresses of an ICMPv6 checksum
    swapped leave the pseudo-header's sum standing.
    *   The router, by `TestRouterCarriesTheNetworksPackets`: the node's own
        range exits packets a device decrypted alone; an answer to another
        node's host rides by range; the router admits IPv6; a host's IPv6
        destination inside the network stays in the overlay.
    *   The devices and the table, by `TestWireguardAppliesDirectoryDiff`,
        `TestWireguardAppliesHostEntries`, and
        `TestRelayedSessionCompletes`: a mesh peer's range, a host peer's
        address of the network, each range's route, and each host's address
        of the network in the table.
    *   The addressing, by `TestRangeDerivesFromTheISDAS`,
        `TestRangeKeepsTheASsLastFortyBits`,
        `TestAddressEmbedsTheIPv4Address`, and
        `TestEmbeddedReadsTheIPv4Address`: the ISD's byte dropped from the
        range, the AS's first byte kept in it, and the embedded address read
        from the last 32 bits.
    *   The egress, by `TestServesFlowsNamedByTheNetwork`,
        `TestIPv6OutsideTheNetworkNeverEnters`,
        `TestDropsLoopbackNamedByTheNetwork`, `TestDropsLoopbackDestinations`,
        `TestRefusesTheTailnetNamedByTheNetwork`,
        `TestRelaysEchoNamedByTheNetwork`, and
        `TestDropsWhatTheNetworkCarriesNot`: a packet injected in its
        family; the netstack's IPv6; the network's route; the network alone
        entering; the loopback kept out; the outbound leg dialed toward the
        embedded IPv4 address; the echo pinging it; its answer's addresses
        and checksum; a packet behind an extension header dropped.
    *   On the real network, by `TestExitsNamedInTheAddress`: a mesh peer's
        range, each host's address of the network in the table, an answer
        riding by range, and a packet injected in its family.
*   **The pipeline**, on the final tree and in the engineering
    specification's order: `goimports`, `go fmt`, `go fix`, and `go vet` with
    no diff, and `golangci-lint` with no issues; `go test -race -count=2
    -timeout 20m ./...` passing in all 53 tested packages with no race
    warning, in 16 minutes 26 seconds — its longest package,
    `internal/testnetwork`, at 979 seconds of its twenty-minute budget; and
    `go test -count=2 -timeout 20m ./internal/testnetwork/behavior/`
    passing in 10 minutes 10 seconds. An earlier run of the race suite
    failed on the lab's assertion about the dropped-packet counter, since
    removed, as the alternatives record.
