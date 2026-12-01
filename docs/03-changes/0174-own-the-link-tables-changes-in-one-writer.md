# Own the link table's changes in one writer

*   Status: implemented
*   Date: 2026-12-01
*   Specs: [architecture](/docs/02-specs/architecture.md), [security](/docs/02-specs/security.md)
*   ADRs: [ADR-0054](/docs/01-adrs/0054-partition-node-into-core-libraries-modules-and-applications.md), [ADR-0056](/docs/01-adrs/0056-form-topology-and-adapt-paths-from-active-measurements-and-replicated-directory.md)

[TOC]

## Summary

This change grounds on the `links` storage module the
[architecture specification](/docs/02-specs/architecture.md) declares — the
authoritative neighbor table — on the topology providers that write it, and
on the rendezvous acceptor, whose claims and replies the
[security specification](/docs/02-specs/security.md) bounds as unauthenticated
first contact. It leaves the store one replacement, its compare-and-swap,
and gathers every change to a stored link into one writer inside the
measured provider, whose transitions land on the link as the table holds it,
each with its rule stated where it is decided — a rendezvous reply and a
link's observed flow, which no one authenticates, aim a link that stands
unproven alone.
Before, twelve unconditional writes in the measured provider and two in the
static provider replaced a link with a copy read earlier, ten of them across
a network round trip; each link transition was re-implemented in several
places, and none of them stated its rule. No wire format or stored format
changes; the module contract loses its unconditional update and names its
conditional one.

## Motivation

Only the topology module writes the neighbor table; the rest of the node
reads it. Inside the measured provider, seven components wrote it: the
rendezvous acceptor, the in-band link service, its punch handler, the dial
and confirm loops, the selection, the mode handling, and the upkeep. Each
read a copy, assigned fields on it, and wrote the whole link back. A
transition was therefore assembled wherever it landed: among the writes
that replaced a link, established in three places, retired in three, the
remote address in ten, the mode in five. The rules joining them lived
nowhere: the store checks that no two live links name one neighbor or share
an address, and nothing checks that a link goes only where a link may go.

Writing a copy read earlier has two costs. The first is the lost update. At
ten of the twelve unconditional writes a network round trip may stand between
the read and the write — at nine of them it always does — as long as the
five-second establishment bound, and whatever another writer made of the
link meanwhile is overwritten: a link the peer's request just established
turned back into a candidate by a rendezvous reply's stale copy, a mode
turned back by a change read before its request. The second is that a stale
copy carries a stale state: a seed's reply landing on a link retired
meanwhile brought it back, a rendezvous reply no one authenticates included,
and a mode change did the same. And the rules living nowhere, nothing asked
what a link had to be for a teaching to land on it: a rendezvous reply
arriving after the peer's authenticated request established its seed
re-aimed that link, which the
[security specification](/docs/02-specs/security.md) forbids an
unauthenticated rendezvous message to do.

### Goals

*   Leave the link store one replacement, its compare-and-swap, named as
    what it is.
*   Gather every change to a stored link into one writer, whose changes land
    on the link as the table holds it or only while it is as read.
*   Name the link's transitions — established, seeded, held, retired — in
    the writer, each with its rule stated where it is decided, and the facts
    of the peer standing behind the link and of the link withdrawn each
    stated once. An unauthenticated teaching aims a link that stands
    unproven alone; a writer whose change depends on the link as it stands
    names that change to the writer instead of assigning the link's fields
    itself.
*   Have every write of the measured provider go through that writer, and
    the static provider's writes land as its pass read.

### Non-goals

*   How callers read: the selection still decides on a window's snapshot, and
    a component still hands a copy to a reader, as the liveness monitor's
    session lookup takes the link it is given.
*   The node's other stores.
*   What a rendezvous claim may do to a candidate.
*   A version stamp on the link or a change to the stored format.
*   A retirement stamp that an earlier write left on a live entry: nothing
    reads it on a live entry, and the table writes no change a timestamp
    alone makes.

## Design

*   **The store's one replacement**
    ([links.go](/pkg/modules/links/links.go),
    [memory](/pkg/modules/links/impl/memory/db.go),
    [bbolt](/pkg/modules/links/impl/bbolt/db.go),
    [dbtest](/pkg/modules/links/impl/dbtest/dbtest.go)): the unconditional
    `Update` is gone, and the conditional update is `CompareAndSwap(ctx, read,
    l)`, refused with `ErrChanged` once the link changed since the caller read
    it. The contract suite's one replacement case covers it for the memory
    store, the bbolt store, and the notifying wrapper, and the suite arranges
    its state through the same replacement.
*   **The writer** ([linktable.go](/pkg/modules/topology/impl/measured/linktable.go)):
    `linkTable` holds the store and nothing writes the neighbor table in the
    measured provider outside it. One change stands beneath the transitions, a
    read and the store's replacement:
    *   `change` applies a change to the link as the table holds it, the
        change deciding on that link whether it applies. A fact learned of the
        link holds whatever else the link does, and a writer landing between
        the read and the write only has the change read the link again. A
        change that leaves the link as it stands writes nothing.
    *   `changeIf` is that change for a caller that decides on the whole link
        as it read it: it applies only while nothing of the link changed since
        the read, answering `ErrChanged` otherwise.

    Two facts of the lifecycle are stated once, as changes the transitions
    and the landings compose: `establishing`, the peer standing behind the
    link — established, any retirement ended, by an exchange the channel
    authenticated alone — and `retiring`, the link withdrawn.
*   **The transitions**, each on the link as the table holds it:
    *   `establish` — the peer's confirmation that it stands behind the
        link: `establishing`, with the peer's interface, mode, and address.
    *   `seed` — a punch taught where the peer's link is: the address and the
        peer's interface, the state standing.
    *   `rendezvous` — a rendezvous reply, which no one authenticates, taught
        the link's neighbor, where its link is, and the peer's interface. It
        aims a link that stands unproven: a candidate, or one retired
        meanwhile, which takes the facts and stays retired. A link the table
        holds established refuses it.
    *   `follow` — the source the link's own flow observes the peer at stands
        a candidate's locator. A link the table holds established or retired
        refuses it: an established link's locator moves by its confirm and
        its punch alone.
    *   `hold` — the mode. A retired link stands as it is.
    *   `retire` — `retiring`: a live link turns retired; a retired one
        stands as it is.

    Each component that writes the table reaches it through one table, and
    `TestLinkTableOwnsTheWrites` reads the provider's production files and fails
    on a use of either of the store's writes outside the table's file. It
    takes the writes from the store contract itself, its methods beside its
    reads and its `Close`, and matches them by name whatever the store is
    called at the use — a package-qualified function of a write's name
    aside, for a store's write is a method.
*   **The callers**, each naming its change instead of writing a link
    ([rendezvous.go](/pkg/modules/topology/impl/measured/rendezvous.go),
    [linkservice.go](/pkg/modules/topology/impl/measured/linkservice.go),
    [punch.go](/pkg/modules/topology/impl/measured/punch.go),
    [provider.go](/pkg/modules/topology/impl/measured/provider.go),
    [selection.go](/pkg/modules/topology/impl/measured/selection.go),
    [modes.go](/pkg/modules/topology/impl/measured/modes.go),
    [upkeep.go](/pkg/modules/topology/impl/measured/upkeep.go),
    [provider.go](/pkg/modules/topology/impl/file/provider.go)):
    *   The acceptor names an unnamed candidate, moves a candidate, and
        stands an unnamed one aside by `changeIf` with `retiring`: a claim's
        change is decided on the candidate as it was read.
    *   An in-band link request lands by `change`: its facts — the peer's
        interface, `establishing`, the address when the request rode the
        link, the mode under the cap — beside whatever another writer made of
        the link since the lookup. An in-band punch lands the side it chose
        and the peer's reflexive address the same way.
    *   The joiner's dial lands a reply on a seeded link by `rendezvous`: the
        reply's facts land, the state standing, so a seed retired while the
        dial was in flight stays retired and waits on no confirm, and a seed
        the table holds established meanwhile keeps the side its
        authenticated exchange recorded. A revival lands by `changeIf`, only
        on the retired link as it was read, and one another loop brought
        back or moved meanwhile keeps that change. A reply naming a neighbor
        the table holds live retires the seed, its name landed and then
        `retiring`, so it is not revived beside the neighbor's live entry.
        Each landing stands in the pass's own snapshot from then on, as a
        landing written over the snapshot element once stood: the pass's later
        checks — the passive bound, a held address, a live neighbor — read
        the table as its earlier landings left it.
    *   A confirmation's reply — the confirm loops' and the selection's —
        lands by `establish`, on the link as the table holds it, whatever the
        entry was when the request left: a link retired under the request
        stands established again, and an entry whose side already matches
        writes nothing.
    *   A re-punch lands by `change`, refusing once the link is no longer as
        the punch read it in what the punch depended on: its state and its
        two addresses. That is the comparison the loop made by hand before,
        now decided in the step that writes; a mode another loop turned
        meanwhile stands beside the side the punch learned.
    *   The selection retires, seeds, and holds by the transitions; a
        retirement or a seed hands the link back as the table holds it, and a
        mode change its mode. A window's retirement thereby reaches the
        window's own snapshot, so its later steps find the link retired and
        weigh it no further. Its rendezvous establishment lands by
        `rendezvous` and yields to a link the table holds established
        meanwhile; its mode change reports a retired link as holding no mode.
        The upkeep's candidate follows its link's flow by `follow`.
    *   The static provider's pass replaces each link as it read, so a link
        changed under the pass refuses it and the pass answers the refusal.

## Alternatives

*   **Converting each writer to the conditional update alone:** it closes the
    lost update and leaves every transition re-implemented and its rule
    unstated. It is the step this change builds on.
*   **The transitions inside the store:** the store is a table with
    uniqueness rules; established, seeded, and held are the topology's
    vocabulary, and the other users of the store have no use for them.
*   **A change applied under the store's lock:** a second write primitive in
    a contract that should carry one, and a callback inside the lock. The
    compare-and-swap carries the round trips as it is, and a single step
    reads the link again.
*   **One lock over every writer:** the round-trip flows would hold it for
    seconds, and a lock a writer can forget is no rule.
*   **An unconditional write kept for tests:** the memory store the tests use
    is a package of the module, no test file, and an unconditional write
    anywhere in it is the trap this change removes.

## Verification

### Test plan

*   **The store (`links`):** the contract suite's "compare and swap" case,
    against the memory store, the bbolt store, and the notifying wrapper —
    it lands while the link is unchanged, counted unchanged after a write
    that stamped it, is refused with `ErrChanged` after another writer's
    change, and is refused by the table's rules as an insert is;
    `TestNotifyingSignalsWrites` checks a landed replacement signals once and
    a refused one never.
*   **The writer (`measured`):** `TestLinkTableChangeLandsOnTheHeldLink`
    checks `change` landing, writing nothing when it changes nothing, reading
    again under another writer, answering its refusal with the link left as it
    stands, and answering an error for an unknown link;
    `TestLinkTableChangeIfLandsOnlyAsRead` checks `changeIf` landing as read
    and refused once the link changed; `TestLinkTableTransitions` checks each
    transition, what it sets, what it leaves, and how it treats a retired
    link — and that `rendezvous` and `follow` answer `ErrChanged` on a link
    the table holds established, its side kept; `TestLinkTableOwnsTheWrites`
    checks that no production file but the table's writes the store, through
    a local alias of the store or a helper's parameter included, and that a
    package-qualified function of a write's name trips it not.
*   **The callers, another writer landing while a request is in flight:**
    `TestLinkServiceRequestLandsOnTheHeldLink` — an in-band request's facts
    land beside a locator moved under it;
    `TestLinkServiceRequestEndsARetirementUnderIt` — the request establishes
    a link retired under it, the retirement ended;
    `TestConfirmLandsOnTheHeldLink` — a confirmation's reply lands on a link
    retired or moved under it, the move standing, and a link retired under a
    reply naming its side as read is established again;
    `TestRepunchDropsAMovedLink` and `TestRepunchDropsARetiredLink` — a
    re-punch drops on a link another loop moved or retired;
    `TestRepunchKeepsAModeTurnedUnderIt` — it lands beside a mode turned
    under it; `TestJoinDialLeavesARetiredSeed` — a dial reply's facts land on
    a seed retired under the dial, which stays retired and waits on no
    confirm; `TestJoinDialSparesAnEstablishedSeed`,
    `TestSelectionRendezvousSparesAnEstablishedLink`, and
    `TestFollowLeavesALinkEstablishedUnderIt` — a reply no one authenticates
    and a flow's observation land nothing on a link an authenticated exchange
    established under them, and the selection's establishment yields;
    `TestJoinDialRetiresRedundantEntry` — a seed whose rendezvous answers for
    a neighbor the table holds live retires named for the neighbor, so it is
    not revivable beside the neighbor's live entry;
    `TestStrandedRevivalDropsAMovedLink` — a revival drops on a link another
    loop brought back; `TestStrandedRevivalConfirms` — a revival ends the
    link's retirement; `TestHoldLeavesARetiredLink` — a mode change leaves a
    link retired under it and reports it holds no mode, the mode it held
    included; `TestSelectionRetiresADownLinkOnce` — a window that withdraws a
    link on its verdict does not take it again at its span's end, the
    retirement reaching the window's own snapshot;
    `TestStrandedRevivalsSeeEachOther` and `TestStrandedRedialRespectsTable` —
    a dial pass's later checks read its earlier landings: a second retired
    entry on an address the first revival of the pass took revives on a fresh
    one, and a slot a redundant seed's retirement freed is a later revival's
    to take. The acceptor's three tests from the conditional write's change
    run through the table.
*   **Targeted mutation testing:** thirty-four mutations, each caught. In the
    writer, four: `change` giving up instead of reading the link again,
    writing a link it leaves as it stands, and ignoring what its change
    refuses; `changeIf` landing whatever became of the link. In the
    transitions, nine: `retiring` leaving a live link live; `hold` standing
    a retired link in the mode; `seed` turning the link into a candidate;
    `establishing` leaving a retired link retired, leaving the state alone,
    and keeping the retirement — the in-band request's test catches each
    beside the confirmations'; `rendezvous` re-aiming an established link,
    and bringing a retired one back; `follow` landing on a link that is no
    candidate. In the callers, eighteen: a re-punch landing on a link another
    loop moved, on one another loop retired, and dropping on a link a drain
    turned under it; a confirm whose reply names the side as read skipping
    the table; the joiner's dial landing its reply by the bare change,
    leaving its snapshot as it read it, and a redundant seed retiring
    unnamed, its retirement leaving the pass's snapshot un-stamped; a
    retirement leaving the window's snapshot un-stamped; a revival landing on
    a link another loop brought back, and a revival keeping the retirement; a
    dial counting a retired seed as landed; the selection's rendezvous
    establishment seeding by the punch's seed, and the upkeep's follow
    landing by the bare change; an in-band request landing only on the link
    as it was read, and an in-band request establishing its link by hand, the
    retirement kept; a mode change standing a retired link in the mode, and
    a mode change reporting a retired link holds its mode. Outside the
    table, one: a seed written to the store through a helper's parameter,
    flagged beside a package-qualified function of a write's name that flags
    nothing. In each store, one: the comparison with the read ignored. One
    mutation survived an earlier revision of the writer — a guard that
    skipped a retired link in `retire` — for a change touching a timestamp
    alone is never written, so the guard made no difference the tests could
    see; it is gone.
*   **Regression suites:** `go test -race -count=2 ./...` and the behavior
    labs, which boot the join flow end to end.
