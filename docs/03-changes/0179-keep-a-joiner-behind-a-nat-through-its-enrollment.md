# Keep a joiner behind a NAT through its enrollment

*   Status: implemented
*   Date: 2026-12-06
*   Specs: [architecture](/docs/02-specs/architecture.md), [security](/docs/02-specs/security.md)
*   ADRs: [ADR-0056](/docs/01-adrs/0056-form-topology-and-adapt-paths-from-active-measurements-and-replicated-directory.md)

[TOC]

## Summary

The selection sweep retired an unconfirmed candidate one candidate window
after its creation unless a binding request to the candidate's rendezvous
socket answered. A joiner behind a NAT could not answer that request, so its
candidate was retired within the minute unless its enrollment was decided and
its link confirmed in time; the joiner then held a live candidate whose link
was silent and never dialed again. The sweep now also keeps a candidate while
the verdict of its link is up — the joiner speaks on the link, which crosses
its NAT because the joiner dials — and the dial loop dials a live candidate
again once its link's verdict has stood down a window. No wire format, stored
schema, or run argument changes.

## Motivation

The acceptor records a rendezvous claim as a candidate at the source it
observed. Its sweep retires an unconfirmed candidate one candidate window
later unless a binding request to the rendezvous port of that source
answers — the grace meant for a joiner whose confirm is still in flight. A
joiner behind a NAT cannot answer: its rendezvous socket only ever answers,
so no mapping carries the request in, while the link's own flow is mapped
because the joiner dials it.

A candidate is confirmed by the authenticated link request alone, which
needs the joiner's chain, which needs its enrollment decision. Where an
operator decides the enrollment, the decision races the minute.

Once the acceptor retired its side, the joiner did not recover. Its own
probe of the acceptor's rendezvous socket answers, so it kept its candidate,
and the dial loop dialed again only a retired entry of a stranded node. With
no route to the core, the chain never arrived once the decision came.

Reproduced in a virtual-time lab on 2026-12-06, after a live join showed the
same course: the acceptor's journal recorded the candidate retired as its
window elapsed, and only a restart with the link table cleared brought the
joiner through.

### Goals

*   Keep an unconfirmed candidate while its joiner speaks on its link,
    behind a NAT or not, until the link confirms or the joiner falls silent.
*   Let a joiner whose peer retired its side of a candidate dial again and
    confirm, without a restart.
*   Keep the candidate bounds: a silent candidate still retires, and the
    rate and candidate bounds the security specification requires stand.

### Non-goals

*   Lengthening the candidate window, or making a joiner's rendezvous port
    reachable behind its NAT.
*   Deciding an enrollment before a link stands, or authenticating
    rendezvous claims.

## Design

Both halves read the link's verdict, which the
[health monitor](/pkg/core/liveness/monitor.go) derives from each link's BFD
session and the node publishes on
[its link state](/internal/services/linkstate.go): the liveness the selection
already reads for its floor and its demotions, so no reading crosses the
topology provider's environment.

*   **The sweep keeps a candidate whose link is up**
    ([selection.go](/pkg/modules/topology/impl/measured/selection.go)): a
    candidate past its window stands when the verdict of its serving link is
    up, or when its rendezvous probe answers, as before. The grace rests on
    the same unauthenticated BFD that link liveness rests on, and lasts no
    longer than the verdict: when a joiner stops, its link's verdict falls
    within the detection time, and the sweep after that retires the
    candidate. An outage that spans a sweep retires it the same way.
*   **The dial loop dials again**
    ([provider.go](/pkg/modules/topology/impl/measured/provider.go)): a live
    candidate is silent when its entry is older than the candidate window
    and its link's verdict has stood down a candidate window. The verdict
    says up or down and never since when, so the dial loop counts the window
    from its own passes, and starts the count over when the link is up or a
    dial of the candidate answered, landed or refused by the store. It dials
    a silent candidate again whatever the node's standing, from a fresh link
    address, for the serving generation holds the entry's own until the move
    lands. It lands as a revival does, under the bounds that hold every
    claim, and the confirm follows; an unanswered dial waits on its
    backoff. An established link is not dialed again: its recovery stays the
    confirm's and the floor's.

## Alternatives

*   **Lengthen the candidate window:** a timer a human decision still
    races, and it leaves a joiner whose peer retired its side stranded.
*   **Read the link's last control packet:** tried and dropped. The BFD
    session's last arrival, handed to the topology provider through its
    environment, kept a candidate while the packet was recent and timed the
    re-dial from it. The verdict is the liveness the selection already
    takes, and the reading made the topology contract depend on how
    liveness is implemented. The verdict is also the stricter evidence: a
    session reaches Up by a three-way handshake, where one-way packets kept
    a candidate.
*   **Count only packets naming the session's discriminator:** tried and
    dropped with that reading. A sender learns the discriminator only by
    taking one of the session's packets, so it would have been as hard to
    fake as the rendezvous probe; but link liveness already rests on
    unauthenticated BFD, and it cost a field in every session.
*   **Bound the silence by the node's start:** tried and dropped with that
    reading. It spared a node restarting with an unconfirmed candidate one
    needless dial, at the cost of a field and a third input to the rule;
    that dial is harmless, and behind a NAT it is usually what is needed.
*   **Keep a mapping open from the joiner's rendezvous socket:** the probe
    leaves from an ephemeral port, a flow the mapping does not cover.
*   **Decide the enrollment before a link stands:** the joiner fetches its
    chain over its first link.
*   **Leave it:** an operator who decides within the minute, or restarts
    the joiner with a cleared link table, brings it through.

## Verification

### Test results

*   **Integration labs** (`internal/testnetwork`, virtual time), each
    booting a joiner behind a NAT that admits only what its inside sockets
    dialed for, dialing the core's own rendezvous address, its enrollment
    withheld by the core's admission policy:
    *   `TestNATJoinerKeepsItsCandidateWhileEnrollmentPends`: the core keeps
        the joiner's candidate on the same interface through three candidate
        windows, the joiner's link up and no chain issued; once the
        enrollment is admitted, the chain lands and both ends confirm the
        link, with no restart.
    *   `TestNATJoinerSilenceBoundsItsCandidate`: a joiner that outlives its
        window on its link and then stops has its candidate retired within
        a bound of its silence — the detection time with its tick, a
        selection window with its jitter, and ten seconds — the sweep's
        reason in the core's journal.
    *   `TestNATJoinerRedialsItsSilentCandidate`: a joiner that stops, its
        name already persisted, its candidate retired at the core and its
        NAT mapping expired, starts again on its stored table with no
        neighbor argument: within the detection time with its tick, a
        candidate window, and thirty seconds it dials the core again on its
        stored interface, from a fresh link address, and confirms once the
        enrollment is admitted.
*   **Unit tests:** `TestSelectionSweepGraceReadsTheLink` — the sweep stands
    a candidate whose link's verdict is up, and retires one whose verdict
    fell, whose link does not serve, or that is unnamed whatever its
    verdict; `TestSilentCandidateReadsTheVerdict` — the dial loop's eight
    cases, the window's edge among them; `TestJoinDialRedialsASilentCandidate`
    — the re-dial a window after the verdict falls, from a fresh address,
    landing as a revival, the landing starting the count over;
    `TestJoinDialRestartsTheCountOnARefusedRedial` — a reply naming a
    neighbor already linked lands nothing and starts the count over, so the
    next dial waits a window.
*   **Targeted mutation testing:** eleven mutations, each failing a test. A
    sweep that keeps no link fails its test and the first lab; one that
    keeps a link whatever its verdict fails its test and the second and
    third labs; one that keeps a link that does not serve, or an unnamed
    candidate, fails its test. A dial loop that dials as soon as the link is
    down, forgets no link that came back up, no entry that stopped being a
    candidate, or the candidate's age, fails its table's test. A count that
    starts over only at a landing, a dial loop that never dials again, and
    an answered dial that starts no count over fail the dial loop's tests,
    the third lab too for the second.
*   **Regression suites:** `go test -race -count=2 ./...` and the behavior
    labs.
