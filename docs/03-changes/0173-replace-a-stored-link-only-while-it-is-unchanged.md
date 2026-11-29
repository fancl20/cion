# Replace a stored link only while it is unchanged

*   Status: implemented
*   Date: 2026-11-29
*   Specs: [architecture](/docs/02-specs/architecture.md), [security](/docs/02-specs/security.md)
*   ADRs: [ADR-0054](/docs/01-adrs/0054-partition-node-into-core-libraries-modules-and-applications.md), [ADR-0056](/docs/01-adrs/0056-form-topology-and-adapt-paths-from-active-measurements-and-replicated-directory.md)

[TOC]

## Summary

This change grounds on the `links` storage module the
[architecture specification](/docs/02-specs/architecture.md) declares — the
authoritative neighbor table — on the rendezvous acceptor that writes it
under topology formation, and on the
[security specification](/docs/02-specs/security.md), which lets no
unauthenticated rendezvous message transition an established link. The store
hands out copies of its entries and replaces them whole, so a writer deciding
on a copy overwrote whatever another writer had made of the entry between its
read and its write: an acceptor moving a neighbor's candidate could turn a
link the in-band link service had just confirmed back into a candidate.
`links.DB` gains
`UpdateIf`, which replaces the stored entry only while it is unchanged since
the caller read it and refuses with `ErrChanged` otherwise; both stores and
the notifying wrapper implement it, under the shared contract suite. The
rendezvous acceptor writes each entry it read conditionally and looks again
when the store refuses. No wire format or stored format changes; the module
contract gains one operation.

## Motivation

Every writer of the neighbor table reads a copy, decides on it, and writes
the entry it decided on. The store makes each call atomic and checks each
write against the table, so two writers cannot both record one neighbor or
put two entries on one address; nothing stops the second of two writers to
one entry from replacing the first's result with a decision made on what
the entry was before. The rendezvous acceptor holds no lock with the other
writers — the in-band link service, the provider's own confirmation of a
candidate, the selection's establishment, the mode changes, and the
retirements — so a claim that read a candidate and found the link confirmed
by the time it wrote replaced the confirmed entry with its candidate: the
peer stood behind an established link and the node's table called it
unproven. The window is the few store calls between the acceptor's read and
its write, and through it a claim no one authenticates transitioned an
established link, which the security specification forbids a rendezvous
message.

### Goals

*   Give `links.DB` a write that lands only while the entry is unchanged
    since its caller read it, decided inside the write, under the store's
    own lock or transaction.
*   Have both stores and the notifying wrapper carry it, under the contract
    suite every implementation runs.
*   Have the rendezvous acceptor write each entry it read conditionally —
    naming an unnamed candidate, moving a named candidate onto a new
    address, standing an unnamed candidate aside — and look again when the
    store refuses.

### Non-goals

*   Converting the link table's other writers. The in-band link service, the
    provider's confirmation, the selection's establishment, the mode
    changes, and the retirements keep reading a copy and replacing the
    entry; each needs its own answer to a refused write.
*   A version stamp on the entry or a stored-format change.
*   Changing what a rendezvous claim may do to a candidate.

## Design

*   **The conditional write**
    ([links.go](/pkg/modules/links/links.go),
    [memory](/pkg/modules/links/impl/memory/db.go),
    [bbolt](/pkg/modules/links/impl/bbolt/db.go)):
    `UpdateIf(ctx, read, l)` replaces the stored entry with `l` only while
    the stored entry is unchanged since the caller read it, stamping
    `Updated`. `Link.Unchanged` decides it: the entry and the read are equal
    in every field but their timestamps, which the store stamps at its
    writes, so a write that changed nothing else is no change. The store
    decides inside the write — under the memory table's lock, inside the
    bbolt write transaction — ahead of the `links.Check` every write passes,
    and answers `ErrChanged` with the entry left as it stands. The
    replacement and the read name one interface ID. Each store's
    replacement is the one code path its `Update` takes. `Notifying`
    signals a conditional write that landed and none that was refused.
*   **The acceptor's conditional writes**
    ([rendezvous.go](/pkg/modules/topology/impl/measured/rendezvous.go)):
    `admit` passes each read copy to `UpdateIf` beside the replacement it
    builds from that copy, and `handle` runs `admit` once more on
    `ErrChanged`, as it does on a claim that lost the race to record a
    peer. On the second read a candidate confirmed meanwhile answers with
    its recorded side and is not moved; an unnamed candidate retired
    meanwhile is gone from the lookups, so the claim mints a fresh one
    instead of bringing it back under a name; and an unnamed candidate
    named meanwhile stands, its socket's address now another name's, and
    the claim is refused with `ErrDuplicateRemote`. That last case is the
    unnamed-only limit of standing aside holding at the write: decided on
    the read copy alone, it held only until another writer named the entry.

## Alternatives

*   **A predicate the store evaluates on the stored entry:** it names ahead
    of time what counts as a change — a field the predicate leaves out is
    overwritten — and it puts callbacks inside the store's lock.
*   **A version stamp on the entry:** a stored-format change across both
    stores for what the entry's own fields already tell.
*   **Reading the entry again just before writing:** the window narrows and
    stays, and the write still lands on what changed after the second read.
*   **One lock over every read-modify-write of the table:** it touches
    every writer, where the race was found in one.
*   **Comparing with `go-cmp`:** its first use outside tests, and a plain
    `cmp.Equal` panics on the entry's `netip.AddrPort` fields unless paired
    with an option to compare them by value.

## Verification

### Test plan

*   **Contract suite (`links`):** the `dbtest` case "update if unchanged"
    runs against the memory store, the bbolt store, and the notifying
    wrapper. It checks a conditional write landing while the entry is
    unchanged — counted unchanged after a write that stamped it and changed
    nothing else — and refused with `ErrChanged` after another writer's
    update, the entry left as that writer made it; refused with
    `ErrDuplicateRemote` onto a held address, as `Update` is; and an
    unstored interface ID and a replacement naming another interface ID
    than the entry read answering as errors.
    `TestNotifyingSignalsWrites` checks that a landed conditional write
    signals once and a refused one never.
*   **Acceptor (`measured`):** a store whose armed lookup hands out a copy
    and then lets another writer change the entry. With the in-band
    service confirming the candidate under the claim,
    `TestRendezvousSparesAnEntryConfirmedUnderIt` checks that the claim
    answers with the confirmed side and moves nothing. With the candidate
    window retiring the unnamed entry under the naming,
    `TestRendezvousNamesNoRetiredCandidate` checks that the claim mints a
    fresh entry and leaves the retired one retired and unnamed. With the
    unnamed entry gaining a name under the standing aside,
    `TestRendezvousSparesACandidateNamedUnderIt` checks that the claim is
    refused with `ErrDuplicateRemote` and both named entries keep their
    addresses.
*   **Targeted mutation testing:** eight mutations, each caught. Either
    store ignoring its condition fails the suite case for that store — the
    memory store's also the wrapper's and the acceptor's tests; `Unchanged`
    always true, and `Unchanged` counting the `Updated` stamp, fail the
    suite in both stores; each of the acceptor's three writes as a plain
    `Update` fails its own test; and a changed entry not looked again fails
    all three.
*   **Regression suites:** `go test -race -count=2 ./...` and the behavior
    labs, which boot the join flow end to end.
