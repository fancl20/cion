# Take a packet onto a lab line only where it fits

*   Status: implemented
*   Date: 2026-11-19

[TOC]

## Summary

This proposal grounds on the uplinks of
[proposal 0136](/docs/03-changes/0136-give-the-labs-uplinks-a-bandwidth.md),
which
[proposal 0137](/docs/03-changes/0137-brake-each-link-mark-what-returns-and-move-off-hot-paths.md)
made lines: a rate and a queue bounded in time, as a modem's buffer holds a
time's worth of its line. A line takes a packet only where the whole packet
fits within the bound, as a buffer bounded in bytes does. No production code,
wire message, stored field, or run argument changes.

Today a line drops a packet whose wait would pass its queue's bound and takes
any other, whatever its size
([lines.go](/internal/testnetwork/fabric/lines.go)). A packet taken just
inside the bound leaves the line up to its own size past it. On the flow
lab's 2 Mbit/s line, a 1108-byte data packet taken at a 99 ms wait pushes the
queue to 103.4 ms. A 104-byte echo right behind it is then dropped, though
it would have fit had the data packet not been taken.

A buffer bounded in bytes does the opposite: it takes a packet only where
the packet fits. Linux's `bfifo`, for one, takes a packet while its backlog
and the packet stay within the limit. Such a buffer drops that data packet
and keeps the echo.

The flow lab met the difference. The brake sends each echo right after the
write that called for it, so the echo reaches the line right behind that
write's last data packet. Over 100 instrumented runs of 160 seconds beside a
flow twice the line:

*   **Today's line** dropped 91% of the echoes right behind a data packet it
    took. The thin uplink's link went down 147 times, in 78 of the runs.
*   **A line that takes what fits** dropped 12% of those echoes, and the link
    went down in none of the runs.

This proposal:

*   **Takes a packet only where it fits.** A line drops a packet whose wait
    and own size at the rate would pass the bound. The room it leaves stays
    open to the packets after it, a smaller one among them.

## Motivation

### Goals

*   A line holds a packet for at most its queue's bound, wait and
    serialization together, as its comment and proposal 0136's modem buffer
    have it.
*   A packet the line drops leaves its room to the packets after it.
*   The labs that load lines pass as today.

### Non-goals

*   **Buffers bounded in packets.** A buffer that counts packets, such as
    Linux's `pfifo` or a driver's ring, drops the echo behind the data packet
    that took its last slot. No lab draws one.
*   **The brake behind a buffer bounded in bytes.** Small echoes fit where
    data does not, so the brake reads less loss than such a line drops.
    Under a flow twice the line, the line drops 13.6% of the data offered,
    against 6.9% today.

## Design

*   **A packet fits or drops.** A line takes a packet whose wait and
    serialization at the line's rate lie within the queue's bound. It drops
    any other and counts it in the window, as today.
*   **The queue bounds the hold.** `Uplink` and `Downlink` keep their queue
    argument, the longest the line holds a packet: a packet of size s waits
    at most the queue less s at the rate.

### Packages touched

| Package                       | Change                                          |
| :---------------------------- | :---------------------------------------------- |
| `internal/testnetwork/fabric` | A line takes a packet only where it fits        |
| `internal/testnetwork`        | The flow lab's account of what its line drops   |

## Alternatives

No separate alternatives section was recorded prior to the Change 0163 schema migration.

## Verification

### Test plan

*   **The fit.** On an uplink whose bound holds two and a half full-size
    packets, a burst of full-size packets: the line takes two and drops the
    rest. A half-size packet after them takes the room left and leaves the
    line at the bound.
*   **The downlink** drops what does not fit, as the uplink does.
*   **The labs that load lines pass, repeated:**
    *   the flow lab and its declared-delay lab;
    *   the full-line lab;
    *   the brake labs.
*   **The thin uplink.** Over 100 instrumented runs beside a flow twice the
    line, the link's downs, today and with the change.
*   **The hub benchmarks** run before and after the change, and the history
    records the shift.

### Implementation history

*   **The code:** `depart` and the line's account of its bound, in
    [lines.go](/internal/testnetwork/fabric/lines.go); the proofs, in
    [lines_test.go](/internal/testnetwork/fabric/lines_test.go), the
    uplink's now with a half-size packet that takes the room the full-size
    ones leave; the flow lab's and the full-line lab's accounts of what the
    line drops, in [flow_test.go](/internal/testnetwork/flow_test.go).
*   **The thin uplink,** instrumented: 100 runs of each line, each watched
    for 160 seconds beside a flow twice the line. Today's line dropped 91% of
    the echoes right behind a data packet it took, and the link went down 147
    times, in 78 runs. The line that takes what fits dropped 12% of them, and
    the link went down in no run. From 5 seconds after the first brake, it
    carried 222.2 data packets a second, against 196.8, and dropped 13.6% of
    the data offered, against 6.9%.
*   **The labs,** repeated: the flow lab passed 50 runs of 50, its
    declared-delay lab 40 of 40, the full-line lab 30 of 30, and each brake
    lab 30 of 30.
*   **The hub benchmarks,** before and after the change, 14 runs of the
    steady load and 6 of the falling rate each:
    *   **Steady load.** The hub's uplink dropped 0.51% of its packets,
        against 0.79%, and no run lost or retired a link, against 0.29 of
        each a run. The hub's own flow delivered 0.911 of its datagrams,
        against 0.919. The transit flows delivered a median 0.867, against
        0.887. In two runs of the fourteen, against one before, they fell to
        about 0.54, a mode both builds show.
    *   **The falling rate.** The uplink dropped 0.99% of its packets,
        against 1.44%. The hub's own flow delivered 0.962, against 0.958, and
        the transit flows 0.969, against 0.956. Neither build lost a link.
