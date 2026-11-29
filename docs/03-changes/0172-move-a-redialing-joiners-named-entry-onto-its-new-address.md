# Move a redialing joiner's named entry onto its new address

*   Status: implemented
*   Date: 2026-11-29
*   Specs: [architecture](/docs/02-specs/architecture.md), [security](/docs/02-specs/security.md)
*   ADRs: [ADR-0056](/docs/01-adrs/0056-form-topology-and-adapt-paths-from-active-measurements-and-replicated-directory.md)

[TOC]

## Summary

This change grounds on the rendezvous acceptor the measured topology
provider mounts, which the
[architecture specification](/docs/02-specs/architecture.md) places under
topology formation and the
[security specification](/docs/02-specs/security.md) bounds at its
unauthenticated first-contact boundary. A joiner dialing a neighbor again
from another socket has its unnamed dial mint an entry at the new source;
its named dial then finds the entry an earlier dial named at the old one and
moves it, which the store refused whenever the minted entry held the new
address. The claim was answered with nothing, and the joiner read a neighbor
that never answers. The acceptor now retires that unnamed entry and lands
the move. Every refusal that protects a named or an established entry
stands. No wire format, stored schema, or run argument changes.

## Motivation

A joiner's first start dials each neighbor twice from one socket: an
unnamed claim, which mints a candidate at the joiner's observed source, and
a named one, which names that candidate. Should the joiner dial the same
neighbor again in the same boot from another socket — the zero-configuration
flow presents its one draw to the local network's peers and then to those
its domain resolves to, so a neighbor reachable at both is dialed twice, the
second dial following a first whose named reply was lost or whose named
answer it rejected — the unnamed dial mints a second entry at the new
source, and the named dial finds the first dial's named candidate at the old
one. The acceptor moves a named candidate onto the claim's address, and the
store refused the move: the entry just minted is serving at that address.
The retry on a refused move covers a duplicate neighbor or local address
alone, so the claim was dropped without a reply, three attempts through,
and the joiner's boot failed on a neighbor that was answering.

### Goals

*   Let a joiner's named dial move its named candidate onto the address its
    unnamed dial just claimed, the unnamed entry minted there standing aside.
*   Keep every refusal that protects a named or an established entry.

### Non-goals

*   Naming the entry the unnamed dial minted and retiring the old named one,
    which retires an entry that carries a name.
*   Authenticating rendezvous claims, or changing their rate and candidate
    bounds.
*   A claim at an address an entry of another name holds: it stays refused.

## Design

*   **The move past the claim's own unnamed entry**
    ([rendezvous.go](/pkg/modules/topology/impl/measured/rendezvous.go)):
    When the store refuses a named candidate's move with
    `links.ErrDuplicateRemote`, `admit` calls `standAside`, which reads the
    live entry at the claim's address and retires it when it is an unnamed
    candidate, then lands the move. Without such an entry the refusal
    stands: an address another name holds turns the claim away as before,
    and an established link keeps the address its peer's request recorded.
*   **What the change adds, and what it leaves.** A claim carries no
    cryptography, and the change adds one thing a claim can make the
    acceptor do: retire an unnamed candidate, the one at the claim's own
    observed source, where before no claim retired an entry. Its reach over
    every other entry is unchanged. A named candidate moves only as a
    named-only claim already moved it, onto an address no entry holds; an
    entry a name holds keeps its address; an established link is never
    moved; and the mutually authenticated in-band link confirmation that
    rides the link records the address the link observes. A claim's source
    is its observed address alone, so a sender able to forge a joiner's
    source address can set that joiner's unnamed candidate aside between its
    two dials and leave a named candidate at the joiner's address, which
    turns the joiner's named claim away until that candidate leaves. The
    rate and candidate bounds hold such claims as they held every claim.

## Alternatives

*   **Name the minted entry and retire the old named one:** an unauthenticated
    claim would retire an entry that carries a name.
*   **Leave the refusal:** a restart draws a fresh identity and adopts a new
    entry, so the joiner recovers at the cost of a failed boot; the
    zero-configuration flow presents one draw twice within a boot.

## Verification

### Test plan

*   **Unit test (`measured`):**
    `TestRendezvousRedialFromAnotherSocket` dials an acceptor as a joiner
    that names a candidate at one socket, then dials again from another:
    the unnamed dial mints an entry there, the named dial answers with the
    named entry's side, the entry stands at the new address as a candidate,
    the minted entry is retired, and no live entry is left unnamed. The same
    test holds another name at a third socket and checks that the joiner's
    named claim from there is refused with `links.ErrDuplicateRemote`, both
    named entries keeping their addresses.
*   **Targeted mutation testing:** without the move, the test fails at the
    named dial from the new socket, unanswered; without the unnamed-only
    limit, it fails three ways at once — the claim from another name's
    socket is answered, the joiner's entry moves there, and the other's
    entry is gone.
*   **Regression suites:** `go test -race -count=2 ./...` and the behavior
    labs, which boot the join flow end to end.
