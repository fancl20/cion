# Serve a site's LAN through the gateway application

*   Status: implemented
*   Date: 2026-12-05
*   Specs: [architecture](/docs/02-specs/architecture.md), [security](/docs/02-specs/security.md)
*   ADRs: [ADR-0068](/docs/01-adrs/0068-serve-a-sites-lan-as-packets-behind-a-privileged-helper.md)

[TOC]

## Summary

This change realizes
[ADR-0068](/docs/01-adrs/0068-serve-a-sites-lan-as-packets-behind-a-privileged-helper.md)
in its node and in the helper. The devices of a site — a LAN's phones,
consoles, and laptops, holding no key and no client — reach the network in
plain IPv4 through a node that takes their packets as its kernel hands them
over. The helper is the node's own binary entered by another command,
`cion gateway`: entered as root, it makes the intake — a virtual interface —
and starts the node as the user named for it, with the interface's
descriptor inherited, so the node holds no privilege from its first
instruction and the descriptor is the whole seam between the two for the
site's packets. The gateway reads each
packet through it; translates it into the overlay's shape, the exit's range
around the destination and the node's own around the device's address; and
hands it to the WireGuard application's router, which carries it by range as
it carries a host's. The router gains two rules: an address of the node's
own range that the gateway claims reaches the gateway whichever way the
packet arrived, and a gateway's packet for the node's own range takes the
default delivery as a decrypted packet's does. A device receives the answers
to the flows it opened alone, each from the range of the exit its packets
were given to, and what the gateway cannot carry it reports to the device as
a router does. The exit, the directory, and the wire are unchanged. The
split of a site's traffic in its kernel — the program on the LAN interface
that decides which packets enter the intake — is left to a change of its
own: until it stands, the host routes the packets into the interface by its
own means.

## Motivation

Since [Change 0175](/docs/03-changes/0175-carry-exits-named-in-the-address-as-ipv4-embedded-ipv6.md)
an exit is an address: a packet names the node it leaves through in its
destination, and the entry node carries it by range without holding the
exit's key. That record left a site's devices as the labs' client: a device
holds no key, hands its IPv4 packet to a gateway, and the gateway owes it
what a router owes — the path's packet size and ICMP — while choosing an
exit for each flow. Nothing took the site's packets, nothing told an answer
to a site's device from an internet destination a client names the node for,
and the router refused a gateway's packet naming its own node.

### Goals

*   A gateway application that takes a site's packets through an intake's
    descriptor alone, terminates no connection, and carries each packet by
    the range.
*   The router's two rules: a claimed address of the node's own range
    reaches the gateway, and a gateway's packet for the node's own range
    takes the default delivery.
*   One row per flow, holding the exit its first packet was given, so a
    connection keeps its exit and a device receives the answers to its own
    flows alone.
*   The reports a router owes a device: a datagram too large for the mesh,
    a packet no exit is named for, and the errors an exit's netstack
    reports about a device's flow.
*   The helper: one command of the node's binary that makes the interface
    and starts the node as its own user with the descriptor inherited, and a
    node that refuses an interface of a shape it does not serve.
*   The helper's trust held mechanically: its package and the seam import
    nothing of the node.
*   A proof on the real topology that a site's device reaches the internet
    through the exit the gateway names, with no key and no client.

### Non-goals

*   The kernel's split: nothing installs a program on the LAN interface, and
    nothing routes, forwards, or brings the interface up. The labs hand the
    gateway an intake in process; on a host, the operator's own commands do
    the rest, as the command's usage text sketches. The split's program needs
    a loader dependency, which is a decision of its own.
*   The rule engine: one exit serves every flow, the argument names it.
    What a rule may match and where a site's names resolve are decided
    apart.
*   Fragments: a datagram that arrives fragmented is refused to its sender,
    not reassembled, for no exit takes a fragment.
*   IPv6 on the site's LAN, flows opened inbound to a device, and a path per
    flow, as the record says.
*   The exit: unchanged. A site's flows count against its bounds as a
    host's do.
*   A device's echo end to end in the labs: the exit's echo relay has no
    place in the harness's internet.

## Design

*   **The seam** ([intake](/pkg/apps/gateway/intake/device.go)):
    `intake.Device` is a TUN device narrowed to what passes packets — a
    read, a write, the MTU, and the close — carrying bare IP datagrams, one
    to a buffer, with no packet-information prefix and no virtio header. The
    helper starts the node with the interface's descriptor inherited as its
    first descriptor after the standard streams, and the node's argument
    `--gateway.intake-fd` names it there; both take the number and the
    argument's name from the seam. `Served` holds a descriptor to that shape
    by the interface's flags, and the node's `TakeIntake` wraps it with the
    WireGuard module's constructor for a handed-over descriptor, which needs
    no privilege.
*   **The helper** ([helper](/pkg/apps/gateway/helper/helper.go)): `Create`
    opens a TUN interface of the served shape by a name given — the one call
    that takes the privilege the node does not hold. `Run` starts the node:
    the running binary with the node's command line, verbatim, and the
    descriptor's argument appended, the descriptor inherited, as the node's
    user with that user's groups — never as root, never in root's group,
    and never with a capability: a helper holding root is refused until the
    node's user is named, root is no user to name and root's group no group
    to put the node in whoever the helper is, a helper that is not root yet
    holds a capability refuses, for Linux would hand the node what the
    helper holds and only root's start takes it from the node — the
    inheritable set alone excepted, which follows the node and raises
    nothing under the command's lock — and one holding no privilege at all
    leaves the node as itself only where the user database and the kernel's
    own account already put it outside root's — no group it holds or
    belongs to, and no user it may return to, the real and the saved beside
    the effective, for a process takes either back without a privilege —
    for changing a user or its groups is root's.
    A root helper whose securebits would keep its capabilities through that
    change of user refuses too. The intake's descriptor is all the node
    takes: every other the helper was started with is marked to close on the
    node's start.
    The node takes the helper's environment with its own home where a user
    is named. It returns when the node ends, with how; told to stop, it
    stops the node too.
*   **The command** ([gateway.go](/cmd/cion/gateway.go),
    [privileges_linux.go](/cmd/cion/privileges_linux.go)): `cion gateway
    [flags] -- run <role> [the node's arguments]`. Its first act is a lock
    against ever gaining a privilege, which the node inherits across its
    start, so no program the node runs — a binary carrying file capabilities
    among them — can raise it. The kernel keeps the lock per thread and a
    start hands the node the state of the thread that starts it, so the
    command holds its goroutine to one thread from the lock to the start.
    The node's user is read before the interface is made, so a name that is
    no user leaves nothing behind; nothing stands between its flags and
    `--`; and the helper ends with the node's own status, for whatever
    watches the site to read.
*   **The helper's trust** ([walk_test.go](/pkg/apps/walk_test.go),
    [gateway_test.go](/cmd/cion/gateway_test.go)): the helper's package and
    the seam import nothing of the node — no package of the module but each
    other, and nothing outside the standard library — and the entry file
    imports nothing of the node but the helper; walk tests hold both, with
    fixtures, every file of the command's package that is no test named the
    entry's or the node's own. The helper is entered through the node's
    binary, whose every
    linked package initializes before the entry dispatches; the rules keep
    the entry's own code from depending on any of them, so it can reach no
    key, address, or certificate.
*   **A device's packets** ([gateway.go](/pkg/apps/gateway/gateway.go)):
    each datagram the intake hands over is checked sound — its header whole
    and no longer than the datagram it declares — and admitted from a
    source among the site's addresses alone. A later fragment, a destination
    no router forwards, and a protocol or ICMP message no exit carries drop
    in silence. A
    first fragment, a destination no exit serves — the tailnet's, or one
    among the site's own addresses, which the site reaches on its own line —
    a flow past the row bound, and a packet naming the node's own exit with
    no egress beside it are refused to the device; a datagram above 1260
    bytes — the overlay MTU less the twenty an IPv6 header holds over an
    IPv4 one — is reported too big when it may not fragment and refused
    when it may.
*   **The rows** ([flows.go](/pkg/apps/gateway/flows.go)): a flow is told
    apart by its protocol, the device's address and the destination's, and
    the ports where it has them, an echo holding its identifier in the
    device's port. The first packet opens the row with the exit named for
    it; later packets take that exit, and a flow whose row is forgotten
    opens again on the exit named then. A row stands while its flow speaks
    within five minutes, and one gateway holds 16384.
*   **The answers** ([report.go](/pkg/apps/gateway/report.go)): a packet
    for a claimed address restores to the device only when a row names its
    flow and it comes from the range of the exit the row holds — the peer's
    address alone decides nothing, every exit's range holding the same peer.
    An ICMPv6 error an exit's netstack reports about a TCP or UDP flow of
    the device's returns as the ICMPv4 error it is, the device's datagram
    quoted in its IPv4 shape. A packet its range refuses touches no row: a
    stranger's packet keeps no dead flow alive.
*   **The translation** ([translate.go](/pkg/apps/gateway/translate.go)):
    the IPv4 and IPv6 headers exchange, the segment untouched, and its
    checksum moves from one pseudo-header to the other without a pass over
    the segment, so a checksum a device computed wrongly stays wrong. A UDP
    segment left unchecked is checked in full, IPv6 taking no unchecked
    datagram. A blank checksum is none, which one's complement spells
    0x0000 or 0xffff alike and a segment may rightly sum to, and it moves as
    every standing checksum does. An echo changes type with its header, ICMP
    summing its message alone.
*   **The reports**: from the destination the datagram addressed — the
    gateway holds no address of its own on the site — quoting the
    datagram's header and the first eight bytes of its segment.
*   **The router** ([router.go](/pkg/apps/wireguard/router.go)): `Claim`
    installs a delivery by prefix inside the node's own range, and the
    table consults the claims after the directory's hosts and the served
    addresses, whichever way the packet arrived. `Carry` sends a packet the
    way a device's decrypted packet goes and reports whether anything took
    it; `Route` is unchanged in what it refuses — the default delivery —
    and gains the claims.
*   **The entry** ([gateway.go](/pkg/apps/gateway.go),
    [table.go](/pkg/apps/table.go)): `gateway` follows the egress in the
    table and requires the WireGuard application. Its three arguments —
    `--gateway.exit`, `--gateway.site`, and `--gateway.intake-fd` — all given
    load it under the inference beside the WireGuard application, whose own
    missing argument skips it with that application; given halfway it
    loads all the same, and its assembly refuses the boot, naming the
    argument to give. The block's zero value names no descriptor, and a descriptor is
    named from the inherited one's number upward, the standard streams
    never being an intake. A site may not overlap the tailnet range nor the
    loopback, nor any range no device of a site holds — the unspecified,
    the link-local, the multicast, and the broadcast — each refusing at the
    assembly rather than dropping the site's packets in silence.

### Packages touched

| Package                              | Change                                                             |
| :----------------------------------- | :----------------------------------------------------------------- |
| `pkg/apps/wireguard`                 | `Claim` and `Carry` on the router, the claims in the table         |
| `pkg/apps/egress`                    | Its lab's router double grown for the router's two rules, and its description of the default delivery |
| `pkg/apps/gateway/intake`            | The seam: the served shape and the descriptor's place in the node  |
| `pkg/apps/gateway/helper`            | The interface's making and the node's start                        |
| `pkg/apps/gateway`                   | The application, and the node's take of the descriptor             |
| `cmd/cion`                           | The `gateway` command, and its entry's import rule                 |
| `pkg/apps`                           | The `gateway` entry and its arguments, and the helper's import rule |
| `internal/services`                  | The harness's stand-in for the hand-over                           |
| `internal/testnetwork`               | The site's labs                                                    |
| `docs`                               | The record's acceptance and the specifications' edits              |

## Alternatives

*   **A separate helper binary, handing the descriptor over a Unix socket:**
    the first shape, built to its tests: a small binary serving the
    descriptor to the node's user alone, over a socket the node dialed. The
    principal chose the helper in the node's binary instead: one artifact,
    the node's command line given once, no socket, no listener for the
    repository's audit to admit, and the helper the node's supervisor, so
    the site's interface lives exactly as long as its node. What it gives
    up is the small binary's root-time surface: the node's binary links the
    node whole, and every linked package initializes in the helper before
    the entry dispatches. The helper's own code is held to importing
    nothing of the node, which is what an entry's code can be held to.
*   **The record's "nothing of the node runs in it":** true of a separate
    binary and strictly false of the node's own entered by another command,
    for those initializers. The record and the security specification now
    say the helper runs none of the node's work.
*   **Claims for a device's decrypted packets alone:** the first shape. A
    gateway naming its own node failed on the real topology: the egress's
    answer leaves through `Route`, which consulted no claim, and counted
    unroutable. The claims now hold whichever way the packet arrived.
*   **The claims installed under the rows' lock:** found by reading before
    a lab could hit it. A claim takes packets the moment it stands, and the
    delivery takes that lock under the router's own — with two site
    prefixes, a packet arriving between the two claims would have locked
    the gateway at its start. No router method runs under the lock, and the
    router's double counts every call made there.
*   **The flow's ports read from the destination:** written for the
    answer's direction, and falsified by the first run: the row stored the
    ports turned around and every answer to a device dropped.
*   **The peer's address as an answer's credential:** the row's key holds
    the peer's embedded address, the same from every exit; a test's answer
    from another exit's range reached the device. The row's exit range now
    admits the answer.
*   **A destination among the site's addresses carried to an exit:** such a
    datagram, should the kernel send it into the intake, rode to the exit as
    an internet destination — the exit dialing into whatever answers at its
    own site. The gateway refuses it: the site's addresses are the site's
    to reach, on its own line.
*   **A validity check before the size:** a datagram the intake cut short
    at the overlay's MTU named its length in its header and dropped in
    silence. The header's soundness is judged apart from the datagram's
    length, and a datagram cut short past the carried size is reported.
*   **A header checksum from the library's sum:** the netstack's header
    library returns the one's-complement sum uncomplemented; the first
    reports carried the sum where the checksum belongs. All three IPv4
    headers the gateway writes now carry the complement, as the library's
    own writers do.
*   **The quoted datagram read at its declared length:** an error's quote
    names the whole datagram and holds its first bytes; reading it as a
    payload sliced past the buffer. The bytes are copied where they lie.
*   **An echo's checksum moved without its type:** the type changes with
    the header, a word of the message's sum; leaving it out failed the
    property test on every odd-length echo.
*   **An intake of any shape accepted:** the node wrapped whatever TUN
    descriptor it was handed. An interface with a virtio header fails every
    write and one with a packet-information prefix drops every datagram,
    each in silence. The node now holds the descriptor to the served shape
    by its flags, refusing the boot and naming what to make; the shape's
    judgement is a function of the flags, tried on synthetic ones, for this
    container makes no TUN interface.
*   **The WireGuard module's own constructor for the helper's interface:**
    it sets the virtio-header flag, an interface the gateway cannot serve.
    The helper makes its request with the two flags of the served shape
    alone.
*   **The node's user changed by an unprivileged helper:** the first shape
    set the node's groups even where the helper held no privilege, which
    Linux refuses. A helper holding no privilege now leaves the node as it
    is.
*   **Root named as the node's user:** the first shape refused a helper
    holding root that named no user, and took any user named — root
    included, which would have handed the node the privilege the helper
    keeps from it. A cold-start review found it; root now refuses as the
    node's user whoever the helper is, and the test reads on users of its
    own, so it holds whoever runs it.
*   **The source's class judged per packet:** each packet's source was held
    to the global unicast addresses beside the site's prefixes. A site
    prefix overlapping a range no device holds can never send a packet the
    gateway takes, so the assembly refuses it, and the packet asks one
    question of the source, the site's.
*   **The sweep's wiring tested on the wall clock:** a poll around an idle
    bound passes and fails by the runner's load. The test runs in virtual
    time, where the sweep's own clock forgets the row.
*   **The helper's entry outside the import rule:** the rule held the
    helper's library, and the entry file lives in the node's command
    package, whose other files import the node whole. The entry file's own
    imports are held to the helper and the command library.
*   **The descriptor's argument read as given at zero:** changing it from a
    socket's path to a number made the block's zero value name descriptor
    zero, and the inference loaded the gateway with none of its arguments
    given — caught by the table's tests. The zero value names none, and a
    descriptor is named from the inherited one's number upward.
*   **Reassembly of fragments:** declined. A datagram reassembled above the
    carried size could not ride either, and a report for its first fragment
    says what the device must know at once.
*   **A packet too big for a datagram that may fragment:** a smaller
    fragment would not pass, so the device is told the flow is refused
    instead of being sent one that earns another report.
*   **The checksum property drawn at random:** the first shape drew three
    thousand datagrams at random, covering barely half the carried lengths.
    The test enumerates every length of each protocol instead.
*   **A user of root's group named:** the first shape judged the user by
    its id alone, so a node user belonging to group 0 would have run with
    root-group file access. Root's group now refuses as root does, as the
    user's group or among its groups — by the user database where a user is
    named, and by the kernel's own account of the helper's groups where the
    helper holds no privilege to change the user, which a service manager
    can set without the database saying so.
*   **Securebits left by the helper's launcher:** the node's capabilities
    are taken from it by the kernel's fixup at the change of user, unless
    the helper's securebits suspend that fixup or keep the capabilities
    through it — which the kernel does not show in its account of the
    process. A root helper holding either bit refuses.
*   **The report rule read wider than the code a second time:** the
    sentence listed what no exit carries among the silent drops, while a
    datagram's first fragment — the one packet no exit carries — is
    refused to the device, and its later fragments are dropped silently.
    The sentence names the three reports and the silent classes.
*   **Every descriptor the helper held handed to the node:** the node
    inherited whatever the helper's starter had handed over unmarked. The
    intake's descriptor is now the only one that passes.
*   **Stray arguments before `--`:** `cion gateway junk -- run local`
    started the node. The command refuses anything standing between its
    flags and `--`.
*   **A run's start racing the release:** claims installed by a `Run`
    starting as `Close` ran would have stood with nothing to uninstall
    them. The release marks the gateway closed, and a claim installed
    after it uninstalls at once.
*   **A helper holding a capability:** the first shape judged the helper by
    its user alone. A helper that is not root yet holds `CAP_NET_ADMIN` — a
    service given that one capability — would have handed it to the node,
    for Linux carries ambient capabilities across a start and only root's
    takes them from the node. A cold-start review found it; such a helper
    now refuses, and the command locks itself, and the node with it, against
    gaining a privilege.
*   **The root helper's environment handed to the node:** the node ran as
    its own user with the helper's home. The node's home is its user's where
    a user is named.
*   **A stranger's packet refreshing a row:** the row was touched before
    the answer's range was judged, so a host knowing a connection's tuple
    could keep a dead flow's row alive. An answer its range admits is the
    flow speaking; a refused one touches nothing.
*   **The report rule read wider than the code:** the specification's
    sentence read as though a protocol no exit carries were reported. The
    sentence now says what the gateway drops in silence.
*   **A packet no exit takes, uncounted:** a counter's comment promised the
    drop, and the code let the packet go by uncounted, the router's own
    counter alone moving. The gateway counts it, as a router's next hop
    that is down.
*   **The checksum recomputed over the segment:** simpler, and it launders
    a checksum a device computed wrongly, for the exit to serve what the
    destination would have dropped. The checksum moves instead.
*   **A gateway naming its own node refused at the boot:** the record
    reports it to the device per packet, an egress failing beside the
    gateway being the same case.
*   **A delivery per device address:** the record's claim is by the site's
    prefixes, as [Change 0175](/docs/03-changes/0175-carry-exits-named-in-the-address-as-ipv4-embedded-ipv6.md)
    anticipated; a site's devices need not be known ahead of their packets.
*   **A half-given argument block skipped by the inference:** the inference
    cannot refuse, so the gateway would have been absent in silence. It
    loads on any of its arguments, and its assembly refuses. The
    specification's inference rule now permits it, on the principal's
    ruling: an application may be inferred with its required arguments half
    given, for its assembly to refuse the startup naming the argument to
    give. The record's first outcome carries the ruling, as the governance
    asks of a rule in a specification.
*   **The row's life tested on the wall clock:** sleeps around an idle bound
    fail when a loaded runner stalls. The sweep takes the clock it is given,
    and the test gives it one.
*   **A checksum of none left unmoved:** the translation took a blank
    checksum for none given, as it is for UDP alone, and a segment that sums
    to none — one's complement writes none as 0x0000 or 0xffff alike, and
    Linux and the netstack both write the former — rode with its checksum
    unmoved, wrong under the other header's pseudo-header, to be dropped
    where it landed: an echo in some 65,536 by its identifier, and a TCP
    segment in as many, a busy site's connection stalling on one. Two
    cold-start reviews found it, the ninth correcting the eighth, which had
    taken none for a checksum TCP may not carry. The property test draws its
    contents from a seed and met the case in neither direction. None moves
    for TCP and for an echo as every standing checksum does, and UDP alone
    has a blank checksum computed.
*   **The flow rule without its bound:** the specification bound every flow
    to its first packet's exit with no end, and a row is forgotten after
    five silent minutes. One exit serves every flow, so nothing differs
    today; a rule naming more than one would move a connection silent longer
    than that to another source address. The rule holds for as long as the
    gateway keeps the flow, how long being Layer 3's.
*   **An ICMP message that is no echo in no class:** the specification
    dropped in silence a protocol no exit carries, and the gateway dropped
    an ICMP message that is no echo — of a protocol the exit carries — under
    no class it named. The class is a protocol or ICMP message no exit
    carries.
*   **The helper judged by its effective user alone:** a helper whose real
    user was root while it ran as another, holding no capability — a
    contrived state, a set-user-id binary partway through dropping root —
    left the node that real user, which it could take back as its effective
    one without a privilege; its effective and saved group stood outside the
    rule the same way. The users and the groups are read as the kernel keeps
    the three of each — the real, the effective, and the saved — and the node
    is left as the helper only where none of them is root's.
*   **The entry's files listed by hand:** the rule held the three files it
    named, and a fourth of the entry's would have escaped it in silence.
    Every file of the command's package that is no test is named the entry's
    or the node's own, and one in neither list fails the rule.
*   **The record's descriptor "the whole seam," said without its bound:**
    true of the site's packets alone once the helper starts the node, whose
    command line, user, and lifetime are then the helper's too, under the
    shape the principal chose. The record's decision says the helper may
    start the node and stop with it, the descriptor remaining the whole seam
    for the site's packets, and its driver holds the seam to packets, the
    node's start beside it.
*   **The third report's sources left to the code:** the specification
    named a packet no exit is named for, and three things name none — a
    rule, the gateway's own node with no egress beside it, and a flow past
    the row bound, refused to the device the same way rather than dropped.
    The sentence names the three; the record's own list of reports, which
    held the first fragment out, gains it and the third source. The third
    was first written a flow the gateway holds no row for — which a flow
    whose row was forgotten also is, its next packet carried all the same.
    It is the gateway unable to hold a row; the two now say so.
*   **The lock taken for the process's:** the kernel keeps a lock against
    gaining a privilege per thread, and a start hands a child the state of
    the thread that makes it. The command took the lock on one thread and
    started the node later from the same goroutine, which the scheduler may
    move to another: the node then started without the lock, in silence. The
    lock's own test read `/proc/self/status`, a process's first thread
    alone, and failed by chance on a runner where the lock was taken on
    another; a stand-in pushed off its thread between the two started its
    child without the lock in 12 rounds of 30, and with its goroutine held
    to its thread in none. The command holds its goroutine to one thread
    from the lock to the start.
*   **The reports and the silences as two lists:** a packet could stand in
    both — a first fragment from outside the site, an oversized datagram of
    a protocol no exit carries — and the specification said which stood
    nowhere. The sentence gives four silences whatever else the packet is,
    as the gateway reads them first, and the rest where no report stands.
*   **The gateway's rules in the endhost's boundary:** the security
    specification's first boundary, between an endhost and its home node,
    took the gateway's three rules — a device's packet admitted from the
    site's addresses alone, a device answered on its own flows alone, and
    the node holding no privilege of the site's kernel. A site's device is
    no endhost, and from outside the gateway is no boundary of the
    network's: it admits no one into it, and its packets are its node's own
    over the mesh. On the principal's ruling that an application's security
    is the application's, the boundary keeps to endhosts; the first two
    rules stay where the architecture specification states them, in its
    gateway paragraph, and the third, a node alone with its keys, stands
    among the key and identity invariants.

## Verification

### Test plan

*   **The translation (`gateway`):** `TestTranslationMovesTheChecksums` —
    every datagram the mesh carries, 3,687 in all — each protocol's every
    segment length from its least to the largest that fits, so of either
    parity, with contents drawn from a fixed seed: a segment sealed for its
    IPv4 pseudo-header rides
    with a checksum holding for the IPv6 one, the answer restores holding
    for IPv4 with the very segment sent, an unchecked UDP segment is checked
    on the way out and never blank again;
    `TestAWrongChecksumStaysWrong` — a checksum wrong by one comes back
    wrong by one; `TestAZeroChecksumIsWrittenAsAllOnes`;
    `TestASegmentSummingToNoneMovesItsChecksum` — a TCP segment that sums
    to none carries the checksum 0x0000 and rides with its checksum moved
    and holding, out and back, and an echo the same, its request out and
    its reply back.
*   **The device's packets (`gateway`):**
    `TestCarriesAFlowsPacketsByRange` — the way out and the way back, with
    a stranger's answer and an unsought one dropped;
    `TestReportsWhatTheDeviceMustKnow` — fifteen cases of report and
    silence, six refused; `TestCarriesTheLargestDatagram` — 1260 bytes
    carried, one more reported; `TestAnswersForNoNamedExit`;
    `TestRefusesAFlowPastTheRows`.
*   **The rows (`gateway`):** `TestKeepsTheFlowsFirstExit`,
    `TestBindsAFlowByWhatTellsItApart`, `TestForgetsASilentFlow`, on a
    clock handed to the sweep, and `TestSweepsSilentFlows`,
    `TestAStrangersAnswerKeepsNoRowAlive`,
    `TestAnAdmittedAnswerKeepsTheRowAlive`, and `TestDropsWhatNoExitTakes`,
    in virtual time.
*   **The answers (`gateway`):** `TestCarriesAnEcho`,
    `TestRelaysAnExitsError` — every error an exit's netstack may report
    about the device's flow — an unreachable port, a packet too big of a
    smaller MTU converted to the IPv4 datagram's terms, a time exceeded,
    and the other unreachable codes — reaches the device as the ICMP error
    it is; seven strangers reach nothing.
*   **The life and the assembly (`gateway`):**
    `TestRunClaimsTheSiteAndCloseUnclaims` — two site prefixes claimed, no
    router call under the rows' lock, an unrun gateway releasing its
    intake alone, and a claim installed after the release undone;
    `TestRunUnclaimsWhatStoodWhenAClaimRefuses`;
    `TestSiteRefusesWhatNoSiteHolds` — fifteen refusals, the ranges no
    device holds among them; `TestTakeIntakeRefusesWhatIsNoIntake`.
*   **The seam (`intake`):** `TestServedRefusesWhatIsNoIntake` — a pipe's
    end, a file's, a socket's, and no descriptor each refuse;
    `TestServedShape` — six flag combinations.
*   **The helper (`helper`):** `TestRunStartsTheNodeWithTheDescriptor` —
    the test binary stands in for the node, started twice over one
    descriptor, reading each time what the helper's side wrote, ending as
    told with its status handed back, and taking no descriptor the helper
    was started with; a command line with nothing to start or naming the
    descriptor refuses; `TestRunStopsTheNodeWhenTold` — a node serving,
    waiting on its descriptor, is stopped by the helper told to stop, with
    the signal a node takes as its own, and the helper ends with the node's
    end by it; `TestStart` — twenty-five cases of what the node starts as,
    on identities of the test's own and privileges it hands over: two of a
    helper holding a capability, three of root's group by the user database,
    three of securebits that would keep capabilities through a change of
    user, four of a helper whose own groups hold root's, five of a helper
    with no privilege whose real or saved user is root or whose effective or
    saved group is root's, and one of a helper holding root by its effective
    user alone;
    `TestCredentials` — the identity read from the user database;
    `TestHeld` — the helper's privileges as the kernel accounts for them,
    each read a second way;
    `TestCapabilities` and `TestReadIDs` — that account's capability sets
    and its ids read on a fabricated one;
    `TestEnviron` — the node's home; `TestCreateRefusesALongName`.
*   **The command (`cmd/cion`):** `TestGatewayCommand` — the node's
    command line after `--` reaches the helper as given, after the
    interface is made, with the user named, the lock taken first: two
    handings and five refusals; `TestNodeEnded` — four;
    `TestLockPrivileges` — the kernel's own reading of the thread's lock,
    and a child started from the thread inheriting it;
    `TestGatewayCommandKeepsTheLockToTheNode` — the command's goroutine on
    one thread from the lock to the start, across a move a goroutine free
    to move would make, and the node's stand-in reading the lock inherited.
*   **The helper's trust (`apps`, `cmd/cion`):**
    `TestHelperImportsNothingOfTheNode` over the tree, and its five
    fixtures; `TestGatewayEntryImportsNothingOfTheNode` over the entry's
    three files, and over every file of the command's package that is no
    test being named the entry's or the node's own;
    `TestGatewayEntryImportProblemsFixtures` — four;
    `TestUnlistedFilesFixtures` — three.
*   **The router (`wireguard`):** `TestRouterClaimsASitesAddresses` and
    `TestRouterCarriesAGatewaysPackets`.
*   **The table (`apps`):** `TestSelectInfers`, `TestSelectRefuses`, and
    `TestGatewayRefusesItsArguments`.
*   **The network (`internal/testnetwork`):** `TestASiteRidesTheGateway` —
    on the WireGuard topology with the gateway on the leaf, a device's plain
    IPv4 stack reaches the lab's internet through the core when the gateway
    names the core and through the leaf when it names its own node with the
    egress beside it, a TCP stream long enough to segment across the
    overlay's MTU and a UDP datagram answered by the exit's own services;
    naming its own node with no egress beside it, the device's connection
    is refused back with its datagram quoted.
    `TestASiteHearsWhatTheMeshCannotCarry` — a datagram too large is
    reported too big at 1260 or refused by its fragment flag, and a
    stranger's answer routed from the far exit over the mesh drops.
*   **Mutations:** each rule above broken in a scratch copy through a build
    overlay, the working tree untouched, fails its tests; the mutants and
    what caught them are in the results.

### Results

*   **Mutations:** 129 mutants, each a rule of this change broken in a
    scratch copy through a build overlay against the final tree, the
    working tree untouched; every one failed its tests — none survived,
    none failed to build, none failed to apply — three of them by a panic
    the rule's absence lets loose: a claim deadlocking the router, and two
    reads past the end of a segment.
    *   The helper, twenty-six, fourteen by `TestStart` and the rest by
        `TestRunStartsTheNodeWithTheDescriptor`,
        `TestRunStopsTheNodeWhenTold`, `TestCapabilities`, `TestHeld`,
        `TestCredentials`, `TestReadIDs`, `TestEnviron`, and
        `TestCreateRefusesALongName`: the node's user, groups, and
        capabilities, every refusal, the descriptor handed over and the
        others kept from the node, the ids as the kernel keeps them, the
        home, the stop.
    *   The answers and the reports, twenty-three, twelve by
        `TestRelaysAnExitsError`, five by `TestReportsWhatTheDeviceMustKnow`,
        and the others by `TestCarriesAFlowsPacketsByRange`,
        `TestCarriesAnEcho`, `TestBindsAFlowByWhatTellsItApart`,
        `TestAStrangersAnswerKeepsNoRowAlive`, and
        `TestAnAdmittedAnswerKeepsTheRowAlive`: the range an answer is
        admitted from, the ports' direction, every error's kind and quote,
        the reports' source and contents.
    *   The device's packets, eighteen, ten by
        `TestReportsWhatTheDeviceMustKnow`, three by
        `TestSiteRefusesWhatNoSiteHolds`, two by `TestAnswersForNoNamedExit`,
        and one each by `TestCarriesTheLargestDatagram`, `TestCarriesAnEcho`,
        and `TestCarriesAFlowsPacketsByRange`: the source, the fragments,
        the destinations, the size, the node's own exit, a rule naming none,
        the site's addresses, the claim's prefix.
    *   The translation, fourteen, five by
        `TestTranslationMovesTheChecksums`, five by
        `TestCarriesAFlowsPacketsByRange`, three by `TestCarriesAnEcho`, two
        by `TestAZeroChecksumIsWrittenAsAllOnes`, and one each by
        `TestAWrongChecksumStaysWrong`,
        `TestASegmentSummingToNoneMovesItsChecksum`, and
        `TestKeepsTheFlowsFirstExit`: the checksum's move, none and a wrong
        one, the unchecked datagram, the echo's type, the hop limit, the
        addresses, the restored datagram's header.
    *   The command and its entry, twelve, five by `TestGatewayCommand`, two
        each by `TestNodeEnded`, `TestGatewayEntryImportsNothingOfTheNode`,
        and `TestGatewayCommandKeepsTheLockToTheNode`, and one each by
        `TestGatewayEntryImportProblemsFixtures` and
        `TestUnlistedFilesFixtures`: the argument refusals, the lock taken
        first and kept to the node's start on one thread, the node's status
        handed back, the entry's imports and its files.
    *   The gateway's life, ten, five by
        `TestRunClaimsTheSiteAndCloseUnclaims`, two by
        `TestDropsWhatNoExitTakes`, and one each by
        `TestAnswersForNoNamedExit`,
        `TestRunUnclaimsWhatStoodWhenAClaimRefuses`, and
        `TestSweepsSilentFlows`: the claims and their undo, no router call
        under the rows' lock, the drops counted, the sweep.
    *   The router, eight, six by `TestRouterClaimsASitesAddresses` and two
        by `TestRouterCarriesAGatewaysPackets`; the table and the entry's
        arguments, seven, four by `TestGatewayRefusesItsArguments`, two by
        `TestSelectRefuses`, and two by `TestSelectInfers`, one by both; the
        seam's shape, four, three by `TestServedShape` and one by
        `TestTakeIntakeRefusesWhatIsNoIntake`; the helper's import rule,
        four, each by `TestHelperImportsNothingOfTheNodeFixtures` and two of
        them by `TestHelperImportsNothingOfTheNode` as well; the rows, three,
        one each by `TestRefusesAFlowPastTheRows`,
        `TestKeepsTheFlowsFirstExit`, and `TestForgetsASilentFlow`.
*   **The pipeline**, on the final tree and in the engineering
    specification's order: `goimports`, `go fmt`, `go fix`, and `go vet` with
    no diff, and `golangci-lint` with no issues; `go test -race -count=2
    -timeout 20m ./...` passing in all 56 tested packages with no race
    warning, in 17 minutes 17 seconds — its longest package,
    `internal/testnetwork`, at 1028 seconds of its twenty-minute budget; and
    `go test -count=2 -timeout 20m ./internal/testnetwork/behavior/`
    passing in 10 minutes 13 seconds.

### Not exercised here

This container has no `/dev/net/tun` and no privilege over its network, so
five things ran nowhere and stand on reasoning alone: the helper's
`Create` — the interface request with the two flags — the node's reading of
them, `flagsOf`, a root helper's making the node another user, a helper
holding a capability, holding root among its users or groups — a group it
sits in or belongs to, a user it may return to — or keeping capabilities
through its securebits meeting its refusal on a real host, and the `cion
gateway` command's own making of an interface. Here the helper holds no
capability and the node starts as the helper's own user. The shape each
makes and reads is tried apart from them, on synthetic flags; the starting
of the node is tried end to end, with the test binary standing in for the
node and reading a pipe's descriptor, and its stopping the same way, the
stand-in ending by the helper's signal as any process does; and the lock is
read from a child the command's goroutine starts, with the kernel's own
reading of the thread beside it. The host's own part — the
packets forwarded, the routing into the interface, and the reverse-path
filtering the answers need — was not run either; the command's usage text
sketches it.
