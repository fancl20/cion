# Bind the shared host port first

*   Status: implemented
*   Date: 2026-11-19
*   ADRs: [ADR-0005](/docs/01-adrs/0005-serve-endhosts-with-a-wireguard-gateway.md)

[TOC]

## Summary

This proposal grounds on the shared host-facing port of
[ADR-0005](/docs/01-adrs/0005-serve-endhosts-with-a-wireguard-gateway.md) and
on the default
[proposal 0030](/docs/03-changes/0030-assign-the-ports-by-convention-and-stability.md)
gives it: a collision at the shared port fails the boot loudly, and the
override remedies it. The node binds the port before any other socket, so a
socket of the node's own never holds it first. No wire message, stored field,
run argument, or constant changes.

The WireGuard application binds the shared host port, 51820 by default, as
it assembles ([app.go](/pkg/apps/wireguard/app.go)). By then the node has
bound its rendezvous socket, its control endpoint, its echo responder, and
the SCION sockets of its control plane and of the application itself, many
of them on port zero ([node.go](/internal/services/node.go)). 51820 lies in
the kernels' ephemeral ranges, Linux's default 32768 to 60999 and IANA's
49152 to 65535, where a bind on port zero takes any free port. A socket the
node bound on port zero, on the control host or on the wildcard, can take
51820 first, and the boot then fails at the host port: the failure proposal
0030 meant for a machine's existing WireGuard interface, caused by the node
itself.

The labs met the race: in the parallel test packages, a lab that bound 51820
on its host failed now and then with "address already in use", until the labs
drew their ports from the pinned band.

This proposal:

*   **Binds the shared host port first,** once the run arguments resolve and
    before anything else binds, on the control host at the port the WireGuard
    entry names, and hands the socket to the application, which binds it no
    more.
*   **Fails a boot whose shared port another socket holds at once,** the
    failure naming the bind, before the node binds any other socket.

## Motivation

### Goals

*   No socket of the node's own takes the shared host port: the node binds
    it before any other.
*   A boot whose shared port another socket holds fails before the node binds
    any other socket, the failure naming the host port's bind, as today.
*   The application serves the socket the node bound: its port is the shared
    port, and its host the bind host the application publishes when the
    node's state names no host.

### Non-goals

*   **Other processes' sockets.** A socket another process bound on port zero
    before the node starts can still hold 51820: the override remedies it, as
    proposal 0030 has it, and so does reserving the port from the kernel's
    ephemeral range (`net.ipv4.ip_local_reserved_ports`).
*   **The node's other fixed ports.** The endhost port and the three underlay
    ports, 30041 to 30044, lie below every ephemeral range.

## Design

*   **The entry names its port.** `apps.Entry` gains `HostPort`: the shared
    host-facing UDP port the application serves hosts on, read from the run
    arguments; nil for an application that serves none. The WireGuard entry
    reads `--wireguard.host-port`.
*   **The node binds it first.** `apps.BindHostPort` binds the port the
    first selected entry names, on the control host, and none where no
    selected entry serves hosts. The node calls it as soon as the run
    arguments resolve, before the identity's completion binds the rendezvous
    socket and before anything else binds; its group releases the socket on
    a failed boot or a stop, after the application that takes it.
*   **The application takes the socket.** `apps.Environment` gains
    `HostConn` in place of `ControlHost`, which the WireGuard entry alone
    read, for the bind host. The WireGuard application's configuration takes
    the socket in place of the listen host and port: the socket's port is the
    shared port, and its address the bind host the application publishes
    when the node's state names no host.

### Packages touched

| Package                | Change                                                           |
| :--------------------- | :--------------------------------------------------------------- |
| `pkg/apps`             | The entry's `HostPort`, `BindHostPort`, the environment's socket |
| `pkg/apps/wireguard`   | The application serves the socket it is handed                   |
| `internal/services`    | The node binds the shared host port first                        |
| `internal/testnetwork` | The held port refuses the boot before any other bind             |

## Alternatives

No separate alternatives section was recorded prior to the Change 0163 schema migration.

## Verification

### Test plan

*   **The order.** On a socket source that counts the node's binds, a boot
    whose shared port another socket holds fails naming the host port's bind,
    having bound no other socket; today it binds several before it fails.
*   **The release.** A boot that fails after the shared port binds holds the
    port until its group stops, and frees it then.
*   **The bind.** `BindHostPort` binds the port the selected entry names on
    the host given, binds nothing where no selected entry serves hosts, and
    names the bind in its failure.
*   **The application.** The WireGuard application serves the socket it is
    handed: its host port, and the endpoint it publishes when the node's state
    names no host, read the socket.
*   **The labs** of the WireGuard and coordination applications pass
    unchanged.

### Implementation history

*   **The code:** the entry's `HostPort` and `BindHostPort`, in
    [table.go](/pkg/apps/table.go); the environment's socket, in
    [apps.go](/pkg/apps/apps.go), which the WireGuard entry hands the
    application in [wireguard.go](/pkg/apps/wireguard.go); the
    configuration's socket and the reads of its address, in
    [app.go](/pkg/apps/wireguard/app.go) and
    [directory.go](/pkg/apps/wireguard/directory.go); the bind and its
    release, in `setupNode` ([node.go](/internal/services/node.go)), and the
    socket's place in the environment, in
    [applications.go](/internal/services/applications.go).
*   **The order** in `TestHeldHostPortRefusesBoot`
    ([join_test.go](/internal/testnetwork/join_test.go)), which counts the
    binds through the node's socket source: with the bind moved back before
    the applications, the refused boot bound eight sockets first. **The
    release** in `TestFailedBootReleasesTheHostPort`
    ([node_test.go](/internal/services/node_test.go)), the boot failing at an
    unreadable ISD-AS. The application's tests bind the socket they hand it,
    so no reserved port is released before its bind.
*   **Mutations:** 6 of 6 killed: a bind that binds nothing, a bind moved
    back before the applications, a group that does not release the socket,
    an entry and an application that each read another port than the
    socket's, and an entry that hands the application no socket.
