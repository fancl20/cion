# Take the intake as the helper hands it and the kernel accounts it

*   Status: implemented
*   Date: 2026-12-07
*   Specs: [architecture](/docs/02-specs/architecture.md), [security](/docs/02-specs/security.md)
*   ADRs: [ADR-0068](/docs/01-adrs/0068-serve-a-sites-lan-as-packets-behind-a-privileged-helper.md)

[TOC]

## Summary

This change grounds on the gateway paragraph of the
[architecture specification](/docs/02-specs/architecture.md), which has a
node serving a site take the intake's descriptor from outside itself, and on
the [security specification](/docs/02-specs/security.md), which has that node
hold no privilege of the site's kernel. Two defects kept the node from the
first and let it serve an intake it cannot read. Its command line refused the
argument the helper appends, the intake's descriptor, so no node the helper
started could boot; and its check of the interface's shape could not tell a
TUN that prefixes its packets from one of bare datagrams, so it served the
first and dropped every datagram the site sent. The node now registers the
argument by its name, and reads the interface's flags from the kernel's link
information, which reads without a privilege. No wire format, stored schema,
or run argument changes.

## Motivation

The helper ends the node's command line with the intake's descriptor as an
argument, `--gateway.intake-fd`, and the node registered the flag under that
spelling, dashes included. A command line's flag name carries none, so the
node refused the one argument the helper appends.

The node held a descriptor to the served shape by the flags its own request
returns. The kernel sets `IFF_NOFILTER` on that reply for every descriptor
without a socket filter, and that flag is `IFF_NO_PI`'s bit: the reply shows
a TUN that prefixes its packets as one of bare datagrams. On Linux 6.18 such
an interface was served, and every datagram the site sent through it was
dropped in silence.

### Goals

*   Have the node take the descriptor's argument as the helper appends it.
*   Have the node refuse an intake that prefixes its packets, as it refuses
    one with a virtio header and a TAP, and one whose shape it cannot read.
*   Keep the seam to the standard library, and the node without a privilege.

### Non-goals

*   What the helper makes or hands the node: unchanged, and of the served
    shape.
*   Judging a descriptor by anything but its interface's link information.

## Design

*   **The argument's name** ([gateway.go](/pkg/apps/gateway.go)): the
    gateway's entry registers the descriptor's flag under the seam's argument
    without the dashes that mark an argument, so the argument and its name
    have one source. The usage text names `cion gateway` without the
    back-quotes the command library reads as the value's name.
*   **The shape by the link information**
    ([shape_linux.go](/pkg/apps/gateway/intake/shape_linux.go),
    [link_linux.go](/pkg/apps/gateway/intake/link_linux.go)): `Served` reads
    the interface's name by the descriptor's own request, then its flags as
    the kernel accounts them in the interface's link information, and judges
    them as before by `ServedShape`. `linkFlags` reads the links through the
    standard library's `NetlinkRIB`; `flagsInLinks` finds the link by its
    name; `tunFlags` reads the kind, and inside it the type, the
    packet-information flag, and the virtio-header flag. A link of another
    kind, a fact missing, and a report that is no links' each refuse.

## Alternatives

*   **The descriptor's own flags, as before:** `IFF_NOFILTER` stands on every
    reply, so a prefix cannot be told.
*   **The prefix judged by the first datagram read:** the gateway reads none
    before it runs, and the datagram spent on the guess is lost to the site.
*   **A socket filter on the descriptor, to make its reply truthful:** the
    kernel runs a descriptor's filter over the packets the node reads from
    it, so one would stand on the site's traffic.
*   **The prefix from the link information, the type and the virtio header
    from the descriptor:** two accounts of one interface to keep together,
    where the link's carries the three.
*   **A route netlink request written by hand for the one link:** the
    standard library's dump reads the links, and a request of the seam's own
    would be socket code beside it.
*   **The flags under sysfs:** no `tun_flags` file stood under the `/sys`
    this was tried on.
*   **The descriptor's flags where the links cannot be read:** a prefix would
    pass exactly where the node cannot look.
*   **A second constant in the seam for the name, or the name written as a
    literal at the entry:** two spellings of one argument to keep equal,
    which is the defect; the entry derives the name from the argument.
*   **Leave it:** no node the helper starts boots, and a prefixed intake
    serves with every datagram dropped.

## Verification

### Test results

*   **Unit test (`cmd/cion`):** `TestGatewayArgumentParses` parses, on `run
    core` and `run local`, the argument as the helper appends it and reads
    the descriptor it names; unpassed, it names none.
*   **Unit tests (`pkg/apps/gateway/intake`):**
    `TestTunFlagsReadTheKernelsWords` reads the link information Linux 6.18
    wrote for a TUN that prefixes its packets as a TUN without the flag of
    bare datagrams. `TestLinkFlagsReadTheLinks` reads each shape a TUN
    device makes, the named link among others and its nested attributes
    flagged as nested or not, and refuses a link of another kind by the
    name, a fact left out, bytes ending inside an attribute, a message
    running past its bytes, and no link by the name.
    `TestLinkFlagsReadTheHostsLinks` reads the host's own links, the
    loopback refusing as a link the TUN device made none of.
*   **On the host's interfaces (`pkg/apps/gateway/intake`):**
    `TestServedOnTheHostsInterfaces` makes a TUN of each shape by the
    kernel's request and holds `Served` to its verdict: the served shape
    serves, and a TUN that prefixes its packets, one with a virtio header,
    and a TAP refuse. It skips where the runner holds no privilege.
*   **Targeted mutation testing:** with the flag registered under its dashed
    spelling again, the command's test fails. With the type, the prefix, or
    the virtio header not read, the kind not judged, a nested attribute's
    flags not masked, the link taken whatever its name, or a missing fact
    tolerated, the seam's unit tests fail. With the descriptor's own flags
    trusted again, or the interface's name misread, only the host's
    interfaces test fails, with privilege.
*   **Regression suites:** `go test -race -count=2 ./...` and the behavior
    labs.

### Not exercised

`Served` along a failed reading of the links. Its refusals are tried where
they are decided, in `flagsInLinks`, on a report that is no links'; driving
`Served` along one takes a descriptor whose interface stands in another
network namespace, and no test passes a descriptor between namespaces. A
`Served` that served the intake on a failed reading would fail no test.
