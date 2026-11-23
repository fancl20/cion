# Probe back ejected paths while the path in use gives way

*   Status: implemented
*   Date: 2026-11-20
*   ADRs: [ADR-0035](/docs/01-adrs/0035-choose-paths-by-measured-health.md), [ADR-0047](/docs/01-adrs/0047-move-leases-on-the-traffic-their-sources-hold-back.md)

[TOC]

## Summary

This proposal grounds on decision 3 of
[ADR-0035](/docs/01-adrs/0035-choose-paths-by-measured-health.md), under which an
ejected path is probed again after a backoff and returns when the probes
answer, and narrows the requests of
[proposal 0105](/docs/03-changes/0105-pick-paths-by-measured-health.md): while
the path in use runs hot or is ejected, a pick or a lease asks for the
half-open probe of the best ejected path, and the verification of the best
suspect one, whatever their rank against the path in use. The prober sends a
requested half-open probe whatever role another requester gives the same path.
No wire message, stored field, run argument, or constant changes.

Today ([health.go](/pkg/libs/scion/health.go)):

*   **A pick or a lease asks for the half-open probe** of the best ejected
    candidate whose prior order beats the path in use: fresher, or shorter
    by its declared delays. It asks for the verification of a suspect
    candidate on the same condition, unless that candidate stands by or is
    weighed.
*   **An ejected path that ranks under the path in use is never probed
    again.** Nothing requests it, and its record and the interface-down
    signal that ejected it stand for `RequestLapse`, ten minutes after it was
    last requested.
*   **Two moves wait on such a path.** A lease leaves a path its source holds
    the traffic back on for any healthy path that is not hot
    ([ADR-0047](/docs/01-adrs/0047-move-leases-on-the-traffic-their-sources-hold-back.md)),
    a slower one included, and it leaves an ejected path for any path that is
    not ejected. A pick ranks the paths likewise. While the only alternatives
    are ejected and slower, neither move can happen, for up to ten minutes.
*   **The prober keeps one role per path**
    ([prober.go](/pkg/apps/ping/prober.go)). Of the entries naming a path, it
    keeps the most demanding role, and sends a half-open burst only when that
    role is half-open. Another requester's entry in a more demanding role
    hides the half-open probe, even an entry whose destination's pick went
    cold and draws no probe of its own.

On the elastic labs' two branches, C's link to D was cut while a flow twice
B's uplink started, and the cut lifted a minute later. C's path stayed
ejected, its half-open probe overdue by up to 2 min 26 s, while A's rate held
the traffic back throughout; the lease never left B. With the lease asking
for C's half-open probe, it still did not: the picks' standby entry for C's
path, from the lab's start, hid it.

## Motivation

### Goals

*   **A path in use that gives way gets its alternatives measured.** While
    the path in use runs hot or is ejected, the best ejected candidate is
    requested half-open at its backoff, and the best suspect candidate
    verified, whatever their rank.
*   **A lease whose source holds its traffic back leaves for a slower path
    that comes back,** within `LeaseHotHold` of that path's half-open probe
    answering.
*   **Nothing else changes.** A path in use that serves and is not hot asks
    for no probe of a path its prior order beats, as today.

### Non-goals

*   **The ten-minute lapse** of records and signals.
*   **The probe budget.** A destination keeps one half-open entry and one
    suspect entry at most, as today.

## Design

### The requests

`request` reads the path in use as giving way while it runs hot or is
ejected: any path that serves would take its place, however it ranks.

*   **Half-open:** the best ejected candidate by prior order, among those
    whose prior order beats the path in use, or among all of them while the
    path in use gives way.
*   **Suspect:** the best suspect candidate besides the standby and the
    weighed one, among those whose prior order beats the path in use, or
    among all of them while the path in use gives way.

A lease reads its own path hot by its source's held traffic, so its half-open
entry follows the held traffic; a pick reads its path hot by the marks.

### The prober

`take` keeps, beside the most demanding entry naming a path, the earliest due
time of the path's half-open entries, and `dispatch` sends the half-open
burst at that time, whatever role the path's other entries take.

### Cost

While the path in use gives way, a destination's half-open entry may go to a
path today's rule skips: a burst of five probes at each backoff, 10 seconds
doubling to a minute. Today's rule sends the same burst when an ejected path
ranks above the path in use.

### Packages touched

| Package          | Change                                                   |
| :--------------- | :------------------------------------------------------- |
| `pkg/libs/scion` | `request`'s half-open and suspect candidates             |
| `pkg/apps/ping`  | `take` and `dispatch`: a path's half-open due beside its role |

## Alternatives

No separate alternatives section was recorded prior to the Change 0163 schema migration.

## Verification

### Test plan

*   **The picks' requests:** an ejected path the pick outranks gets no entry
    while the pick serves, and a half-open entry at its backoff while the
    pick runs hot or is ejected; a suspect path the pick outranks is verified
    while every path that serves runs hot.
*   **The lease:** a lease whose source holds its traffic back, beside a
    slower ejected path, requests that path half-open at its backoff, and
    leaves for it within `LeaseHotHold` once it answers.
*   **The prober:** a half-open entry beside another requester's standby
    entry for the same path, whose pick went cold, draws its burst at its due
    time.
*   **The fabric, once:** the cut and the lift above. With both changes, the
    lease leaves B for C once C's half-open probe answers; with either alone,
    it does not. Not in CI: the testnetwork package takes 18.3 of its 20
    minutes under the race detector.
*   **Mutations.**
*   **The pipeline.**

### Implementation history

*   **The code:** `request` in [health.go](/pkg/libs/scion/health.go); `take`
    and `dispatch` in [prober.go](/pkg/apps/ping/prober.go). The tests are in
    [health_test.go](/pkg/libs/scion/health_test.go),
    [lease_test.go](/pkg/libs/scion/lease_test.go), and
    [prober_test.go](/pkg/apps/ping/prober_test.go).
*   **Mutations:** 7 of 7 killed: either half of giving way left out, each of
    the two request rules reverted, a half-open entry for an ejected path
    whatever the path in use, and the prober's half-open due read from the
    path's role.
*   **The fabric:** with both changes, the lease left B for C for running hot
    in 4 runs of 4, 9 to 47 seconds after C's link came back up. It stayed on
    B for five minutes with the request change alone in 3 runs of 3, with the
    prober change alone in 2 of 2, and with neither in 1 of 1.
*   **The pipeline passed.**
