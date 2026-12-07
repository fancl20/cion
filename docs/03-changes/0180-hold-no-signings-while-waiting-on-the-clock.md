# Hold no signings while waiting on the clock

*   Status: implemented
*   Date: 2026-12-07
*   Specs: [architecture](/docs/02-specs/architecture.md), [engineering](/docs/02-specs/engineering.md)

[TOC]

## Summary

This change grounds on the node directory the
[architecture specification](/docs/02-specs/architecture.md) has nodes
running measured topology replicate, and on the virtual time the
[engineering specification](/docs/02-specs/engineering.md) has its labs run
on. A node signs its entry in a directory once its clock passed the signing
time of its entry held there, so its entries grow by their signing time.
That wait, under a second, was taken with the node's signings held: the
lock a sync takes to report an entry of the node's own it merged. The wait
now stands outside the signings. The signing loop returns, and its timer
brings the signing back once the clock passed; a withdrawal waits with the
signings free and signs again. No wire format, stored state, or run argument
changes.

## Motivation

A goroutine waiting on a mutex is not durably blocked in a `synctest`
bubble, so the fake clock cannot advance past it. When a sync merged an
entry of a node's own while that node's signing waited for the clock, the
sync waited on the signings for a timer only the clock could fire: the
bubble stood still, no deadlock was reported, and the lab ended at the
package's timeout. `TestJoinByDomainFallback` hung this way in a small
share of runs. In real time such a sync stood behind the rest of that
wait, and a stop's withdrawal behind it too.

### Goals

*   A sync that merges an entry of the node's own answers while a signing
    waits for the clock.
*   A withdrawal waiting for the clock holds the signings no longer than
    its own signatures.
*   An entry signs at the first instant its clock passed the one it
    replaces, as before.

### Non-goals

*   The wait itself: its slack, and the order it keeps.

## Design

*   **A signing reports its wait**
    ([directory.go](/pkg/modules/topology/impl/measured/directory.go)):
    `signIn` no longer sleeps. It returns how long a signing in the
    directory waits for the node's clock to pass the node's entry held
    there, and signs at once when the clock passed.
*   **The loop's timer brings a waiting signing back.** `signScopes` counts
    a signing that waits due when the clock passes the entry, among the
    times it returns to `runSign`, whose timer holds no lock.
*   **A withdrawal waits in rounds.** `withdrawals` has `withdrawIn` sign
    with the signings held, mark the node withdrawn in the first round, and
    name the directories whose withdrawal waits for the clock. It sleeps
    that long with the signings free, and has the waiting ones signed again.
*   **What stays.** The signings are still held across the chain lookup,
    the body's callbacks, and the signature, none of which waits on the
    clock.

## Alternatives

*   **Read the flag `hasSigned` reports with no lock:** a withdrawal would
    still take the signings behind a signing's wait, at a stop.
*   **Wait once before the signings, and nowhere else:** a stop in the
    instant a re-signing waits for the clock races that signing for the
    signings. On a clock that stands still while goroutines run, as a lab's
    does, the loser signs its withdrawal in the instant of the entry it
    replaces, and by the order of the signed bytes loses to it every time:
    the node's last entry stays unwithdrawn.
*   **A channel in place of the mutex:** a bubble counts a channel's wait
    durable, but a sync would still stand behind a signing's wait.
*   **Release the signings inside `signIn` and take them again:** every
    caller would then re-check what changed meanwhile, a withdrawal first.

## Verification

### Test results

*   **Unit test (`measured`):** `TestDirectoryClockWaitHoldsNoSignings`
    runs the signing loop on virtual time. A change in a directory at the
    instant of that directory's signing leaves the next signing waiting for
    the clock, with the node's signings free; the node's entry of a second
    directory, signed at that instant, merges into the first as a sync
    delivers it. A nanosecond on, the waiting signing lands and outranks
    the entry it replaces. A withdrawal at the instant of those signings
    holds the signings free while it waits, and reaches both directories a
    nanosecond on.
*   **Targeted mutation testing:** the test fails at once with the wait
    back under the signings, in the signing alone or in the withdrawal
    alone; it fails on what did not land with a waiting signing's return a
    refresh interval late, or with a pending withdrawal dropped.
*   **The lab:** `TestJoinByDomainFallback`, looped in four processes, hung
    twice in 526 runs without the change, each time on the signings — the
    catch-up in `hasSigned`, the signing in `signIn` — and in none of 1,220
    with it.
*   **Regression suites:** `go test -race -count=2 ./...` and
    `go test -count=2 ./internal/testnetwork/behavior/`.

