# Carry core beacons across cores

*   Status: implemented
*   Date: 2026-11-18
*   ADRs: [ADR-0045](/docs/01-adrs/0045-send-each-route-once-and-refresh-it-every-minute.md), [ADR-0046](/docs/01-adrs/0046-carry-core-beacons-across-cores.md)

[TOC]

## Summary

This proposal implements
[ADR-0046](/docs/01-adrs/0046-carry-core-beacons-across-cores.md): a core sends
the routes it holds to the cores it links to, refuses a route that crosses a
non-core, and composes its paths from its core segments as a non-core
composes from its up segments. No wire message, stored field, run argument,
or constant changes.

Today:

*   **Propagation skips every core neighbor**, on every tier
    ([beacon.go](/pkg/core/controlplane/beacon.go)): a core hears only the
    cores it links to, and its core segments cross one link.
*   **A core composes no path from its core segments.** The path provider
    composes from up segments
    ([provider.go](/pkg/libs/scion/provider.go)), and a core keeps none: its
    route to another core is that core's freshest beacon reversed, its
    bootstrap route.
*   **The routes to the founder and the issuers read up segments**
    ([controlplane.go](/internal/services/controlplane.go)): a core reaches
    either over a link to it, or over its bootstrap route.

This proposal changes:

*   **A core propagates to the cores it links to**, the routes of each core
    neighbor's set as for any neighbor; a node the TRC does not name a core
    still sends nothing toward a core.
*   **A core refuses a route across a non-core** at reception.
*   **A core composes from its core segments**, and the founder and issuer
    routes read the segments that end at the node.
*   **A lab** of three cores in a line, whose ends reach each other, and the
    nodes under each other, through the middle alone.

## Motivation

### Goals

*   A core reaches every core a chain of core links connects it to, over the
    cores between, with no link to it: in the core line, the founder and the
    far core reach each other, the founder holds a core segment of the far
    core's that crosses the middle one, and the far core one of the
    founder's.
*   A node under a core reaches a core it does not link to, and that core
    reaches the node, across the cores between: in the core line, the node
    under the far core and the founder reach each other.
*   Every path stays valley-free: no core holds, forwards, or terminates a
    route that crosses a non-core.
*   A network with one core beacons and composes as today: no beacon, set,
    segment, or path changes for want of core neighbors.

### Non-goals

*   **Core legs.** The provider composes no up, core, and down segment
    triple; a core's core segments serve as its up segments alone (ADR-0046,
    decision 4), and non-cores compose as today.
*   **Core beaconing's own pace and set size.** Core routes travel at the
    propagation interval and refresh every minute, as every route does
    ([ADR-0045](/docs/01-adrs/0045-send-each-route-once-and-refresh-it-every-minute.md)),
    and the beacon policy picks a core neighbor's set as any neighbor's.
*   **The topology's core links.** The link policy judges a core link as any
    link; nothing keeps the cores connected by a chain of core links.
*   **The bootstrap slots.** A core keeps opening a slot for every core it
    hears, now the cores beyond its neighbors among them; the route stands in
    until a core segment composes one.

## Design

### Propagation toward the cores

`propagateOnce` skips a neighbor the TRC names a core only where the TRC does
not name the node itself a core. A core neighbor's set is the policy's answer
among the qualifying routes that do not cross it, the founder's alone while
it has not enrolled, as for every neighbor; the loop filter keeps a route
from returning to a core it crosses. A core configured to join counts as a
non-core until the TRC names it, so it forwards nothing toward the cores
before its onboarding, as today.

The routes a core holds came from core neighbors alone, so every route it
forwards to a core is a chain of cores, and every route it forwards down
carries the cores before it: a non-core's up segment to a far core crosses
the cores between.

### A core's routes cross cores alone

`checkBeacon` gains a core's own check, beside the origin check and before
signature verification spends work on the beacon: a pinned node the TRC
names a core refuses a beacon an entry of which names an AS the TRC does not
name a core, the AS named in the error. The check enforces what the
propagation rule makes true, at the one place a route enters a core.

### A core composes from its core segments

`registerCoreOnce` terminates the core's own set into core segments as
today; a route across several cores becomes a core segment across them.

The path provider's `upSegments` reads every stored segment that ends at the
node, whatever its type: a non-core's up segments, and a core's core
segments, the two stores' only segments that end at their node. Every
composition the provider runs from up segments then runs from a core's core
segments: the containing branches to a core on one, and the meetings with
the down segments registered with the core, which start at the core and meet
no core segment but at the core itself, so the down segment alone composes
the path. The bootstrap route stays the last resort.

### The routes to the founder and the issuers

`founderRoute` already resolves through the provider's local path, which
reads the core segments now. `freshestUpCores`, which orders the issuers a
renewal asks, reads the segments that end at the node in place of the up
segments alone, so a core orders the issuers its core segments reach.

### The lab

`TestCoresReachAcrossALineOfCores`, in CI, on the fabric: the founder A, the
core B onboarded through it, the core C onboarded through B, and the plain
node D under C, the fabric carrying nothing between A and C, nor between D
and A or B. Once every core names C a core, C holds a core segment [A, B, C]
originated since, and A one [C, B, A]; A and C reach each other, and A and D
reach each other.

### Packages touched

| Package                 | Change                                                              |
| :---------------------- | :------------------------------------------------------------------ |
| `pkg/core/controlplane` | A core propagates to the cores it links to, and refuses a route across a non-core |
| `pkg/libs/scion`        | The provider composes from the segments that end at the node        |
| `internal/services`     | The issuers' order reads the segments that end at the node          |
| `internal/testnetwork`  | The core line                                                       |

## Alternatives

No separate alternatives section was recorded prior to the Change 0163 schema migration.

## Verification

### Test plan

*   **Propagation.** A core holding a route from each of two core
    neighbors sends each the other's, and a non-core neighbor both; neither
    core receives a route back that crosses it. A node configured a core that
    the TRC does not name sends a route to its non-core neighbor alone. The
    existing propagation tests pass unchanged: a non-core sends nothing toward
    a core.
*   **Reception.** A core refuses a route across a non-core with the
    non-core named, before the store sees it, and a non-core takes the same
    route. A core stores a route across cores and terminates it into a core
    segment across them.
*   **Composition.** A core whose database holds the core segment [A, B,
    local] beside a down segment registered with it reaches A over the
    segment reversed and B over its truncation, locally and enumerated, and
    the node below over the down segment alone.
*   **The core line,** in CI. Against today's build, A holds no core segment
    of C's and does not reach C.
*   **The labs with two cores** pass unchanged: the path layer's, the core
    joins, the renewals, the rotations, and the membership labs.
*   **The benchmarks** with one core: the regions and metros settled
    benchmarks, three runs against today's build.

### Implementation history

*   **The code:** the propagation rule, and the reception check beside the
    origin check, in [beacon.go](/pkg/core/controlplane/beacon.go);
    `upSegments` in [provider.go](/pkg/libs/scion/provider.go);
    `freshestUpCores` in
    [controlplane.go](/internal/services/controlplane.go), and the founder
    route's account of itself there and in the locator the WebPKI channel
    dials by ([remote.go](/pkg/core/webpki/remote.go)).
*   **The test doubles.** The provider asks the path database for the
    segments that end at the node, so two doubles that served up segments
    whatever the query's destination now honor it, and the mesh socket's
    tests in [bind_test.go](/pkg/apps/wireguard/bind_test.go) serve up
    segments that end at the socket's node, as a node's own up segments do.
*   **The core line** also checks that each end composes its path to the
    other across B: once the far core's beacons reach a core, its bootstrap
    slot for that core carries the pings alone. It passed 20 runs of 20, and
    two under the race detector. Against `4db592b` it fails waiting for C's
    core segment of A's.
*   **The benchmarks,** three runs each against `7fa6a02`. The regions settled
    in 8.6 minutes against 9.2, with 20.3 link changes as today, and the
    metros in 5.6 against 9.6, with 8.7 against 10.0, one of today's runs
    settling in 14.7; every run reached every pair at today's ratios.
*   **Mutations:** 10 of 10 killed, the core line killing a provider that
    reads up segments alone.
