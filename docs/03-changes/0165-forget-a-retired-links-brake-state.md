# Forget a retired link's brake state

*   Status: implemented
*   Date: 2026-11-24
*   Specs: [architecture](/docs/02-specs/architecture.md)
*   ADRs: [ADR-0060](/docs/01-adrs/0060-regulate-link-load-and-grow-capacity-via-braking-and-ecn.md)

[TOC]

## Summary

This change grounds on
[ADR-0060](/docs/01-adrs/0060-regulate-link-load-and-grow-capacity-via-braking-and-ecn.md)
and the `congestion` module the
[architecture specification](/docs/02-specs/architecture.md) declares, which
tracks each link's one-hop echoes, paces its egress, and publishes its
throttle on the bus. The brake keeps that state by interface ID, and today
for good: a link replacement takes a fresh interface ID at both ends, and
each retired link end's state stays behind. The running brake now forgets a
link once the node's link table no longer holds it. No wire format, stored
state, or run argument changes.

Today:

*   **The policy keeps every link it measured.** Its links gain an entry at a
    link's first write, rate, echo outcome, or neighbor request, and nothing
    removes one; nor does anything remove a link's owed marks or its
    throttle on the topic.
*   **A retired link end costs about 0.9 KiB:** its record, its samples, and
    its minima. After the churn lab's 12 replacements its four nodes hold 24
    of each, 1.9 KiB per replacement.
*   **The rest of the brake's growth between the lab's readings is not
    churn.**
    [Proposal 0162](/docs/03-changes/0162-forget-a-retired-interfaces-metric-series.md)
    put a retired link end at about 4 KiB, from the brake's whole growth.
    Most of that growth is the ten live link ends' samples filling, from 64
    to the 256 a link keeps, between the lab's first reading and its last.

This change:

*   **Forgets a link the link table no longer holds,** at each link state the
    node publishes: its echoes, either way, its brake, what it owes in marks,
    and its throttle, which leaves the topic.
*   **Keeps a link the table holds,** down or passive among them, as it is.

## Motivation

### Goals

*   **A retired link end's brake state goes** with the first link state that
    leaves the link out, and the brake's state stops growing with link churn.
*   **A live link keeps its brake state,** a down one included.

### Non-goals

*   **The live links' samples.** Each link keeps at most 256; the lab's
    readings catch them filling.
*   **The churn lab's other growth,** the RPC and control parts', which
    changes of their own take.

## Design

`LinkThrottles` in the `bus` package gains `Without`, which returns the
throttles holding none of the given links'. The policy's `forget` takes a
predicate over interface IDs and drops each link it refuses from the links,
from the owed marks, replacing that map only when it holds such a link, and,
in one update, from the throttle topic. The `Brake`'s echo loop subscribes to
the node's link state and, at each state, forgets every link the state's
table does not hold, serialized on that loop with settling echoes. The table
holds every link that is not retired, so a link the data plane serves keeps
its state. The echoes hand the policy an outcome only while the latest
state's table holds the echo's link, so an echo in flight as its link leaves
brings nothing back. A link that a later touch brings back starts from
nothing; the link store holds a retired interface's ID back from reuse for
its holdback.

| Package                             | Change                        |
| :---------------------------------- | :---------------------------- |
| `pkg/libs/bus`                      | `LinkThrottles.Without`       |
| `pkg/modules/congestion/impl/brake` | `forget` and the brake's loop |

## Alternatives

*   **Forget at the data plane's generation swap.** The swap knows the links
    it serves, but the brake is a module behind the `congestion` contract
    and sees no generation, while the link state already reaches it on the
    bus.
*   **Forget a link idle past a timeout.** A down link the table holds may
    stay silent long and come back up; a timeout would drop its brake, and
    would hold a retired link's state for the timeout where the table tells
    at once.
*   **Forget what the serving set leaves out.** A live link without both
    addresses leaves the serving set and returns to it; the table is the set
    the beaconer and the selection read.

## Verification

### Test plan

*   **The throttles:** a link the event goes without is not throttled, the
    others' throttles stand, and the event it was made from keeps its
    throttles.
*   **The policy's forgetting:** a link the predicate refuses loses its
    echoes, its brake, its owed marks, and its throttle; a link it admits
    keeps all of them.
*   **The running brake:** once a link state leaves a measured link out, the
    policy drops its record, and an echo of the link's still in flight —
    answered or lost — brings nothing of it back, while a down link the
    state holds keeps its record and takes its echo's loss.
*   **The churn lab:** a local, uncommitted variant of
    `TestBenchMemoryLoads`'s churn load with `runtime.MemProfileRate = 1`
    and a five-minute sleep before the final `ReadMemory`, before and
    after.
*   **Mutations** of each clause the tests name.
*   **The pipeline.**

### Implementation history

*   **The code:** `Without` in
    [throttles.go](/pkg/libs/bus/throttles.go); `forget` in
    [brake.go](/pkg/modules/congestion/impl/brake/brake.go) and the
    brake's loop in
    [echoes.go](/pkg/modules/congestion/impl/brake/echoes.go);
    `TestLinkThrottles` in
    [throttles_test.go](/pkg/libs/bus/throttles_test.go),
    `TestForgetDropsWhatTheLinkHeld` in
    [brake_test.go](/pkg/modules/congestion/impl/brake/brake_test.go), and
    `TestBrakeForgetsRetiredLinks` in
    [echoes_test.go](/pkg/modules/congestion/impl/brake/echoes_test.go).
*   **The churn lab** under that local, uncommitted variant, once before the
    change and once with it, in KiB per replacement:

    | Reading   | Before | After |
    | :-------- | :----- | :---- |
    | Heap      | 83.4   | 121.1 |
    | Dataplane | 9.9    | 8.1   |
    | RPC       | 51.1   | 61.5  |
    | Control   | 15.9   | 20.4  |

    *   Before, the nodes ended holding 34 brake links, 10 live and 24
        retired, whose retired records, samples, and minima came to 23 KB;
        after, the 10 live alone.
    *   The heap and the parts the change leaves vary from run to run by
        more than it moves them, the RPC part's closed connections most:
        `df3144b`, which allocates as the tree before the change does, read
        101.1 KiB for the heap, 54.4 for RPC, and 18.2 for control under
        the same variant.
    *   Of the data plane part left, 7.5 KiB is the live link ends' samples,
        which grew from 3 to 12 KB each between the readings in both runs.
*   **Mutations:** 11 of 11 killed: a refused link kept, its throttle left
    on the topic, its owed marks kept or an admitted link's dropped, the
    link-state subscription omitted or its predicate inverted, an echo's
    outcome — or its answer alone — handed over whatever the table holds,
    `settle` checking usable links rather than the table, and `Without`
    deleting nothing or changing the event it was made from.
*   **The pipeline passed.**
