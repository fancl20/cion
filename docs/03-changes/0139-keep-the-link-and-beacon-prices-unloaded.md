# Keep the link and beacon prices unloaded

*   Status: implemented
*   Date: 2026-11-15
*   ADRs: [ADR-0043](/docs/01-adrs/0043-grow-capacity-between-nodes-under-load.md)

[TOC]

## Summary

This proposal implements decision 5 of
[ADR-0043](/docs/01-adrs/0043-grow-capacity-between-nodes-under-load.md): prices
stay unloaded. The readings the link policy decides by, and the delays the
node's beacons declare from them, take only the samples taken while cool. A
sample counts for nothing when its answer came back marked, or when it left by
one of the node's links while that link's rate held data back. Where the
decision keeps the last value of a reading with no cool sample, this proposal
keeps it while the reading's span holds any loaded sample: otherwise the few
samples taken as a line filled, before its brake held data back, come to make
up the reading once the samples from before the load leave its span. The
picks, the leases, and the paths' health still read every sample. No wire
message, stored field, or run argument is added.

Today:

*   **Every sample prices.** A reading is the 80th percentile of the answered
    samples of its last five minutes, and its bounds that percentile over the
    last thirty within fifteen. The selection reads each neighbor's direct
    side from three echoes a window across the link, and each route's price
    from its probes
    ([selection.go](/pkg/modules/topology/impl/measured/selection.go),
    [health.go](/pkg/libs/scion/health.go)), whatever queues the samples met.
    The delay a node's beacons declare for a link is half the link's direct
    reading, and the beacon policy ranks routes by the delays declared
    ([coverage.go](/pkg/modules/beaconing/impl/coverage/coverage.go)).
*   **The readings ignore what the node knows of load.** A probe's sample
    records whether its answer came back marked
    ([evidence.go](/pkg/libs/evidence/evidence.go)); the selection's echoes
    drop their replies' marks. The congestion module learns at each write
    whether a link's rate held data back
    ([brake.go](/pkg/modules/congestion/impl/brake/brake.go)), and tells no
    other component.
*   **Load raises what the link policy and the beacons read.** At `55a530f`,
    once a flow twice the line braked the flow lab's link, the delay the
    joiner declared for it rose from 10 to 12ms to 41 to 68ms within a
    reading span and a half, in three runs of three. A link whose readings
    rise so is one the useless test and the cap's eviction can take, and
    whose routes the beacon policy can rank behind others. In the hub lab,
    five runs of each benchmark, no link retired under load: the link policy
    bought 9 to 11 links a run on the prices the load raised, adding
    capacity, and retired some links once the load had gone.

This proposal adds:

*   **Each link's last held write.** The congestion module tells when each
    link's rate last held data back.
*   **Cool samples.** A sample records whether it left by a link of the
    node's while that link held data back, beside whether its answer came
    back marked; it is cool when neither. The probes and the selection's
    echoes record both.
*   **Readings from cool samples.** The readings and bounds the link policy
    decides by read cool samples alone, and a reading whose span holds a
    loaded sample keeps its last value.
*   **A lab** that checks a braked link keeps declaring its unloaded delay,
    and **hub benchmarks** that count the links promoted beside those retired.

## Motivation

ADR-0043 grows the capacity between two nodes under load in stages. The
brakes and the marks of
[proposal 0137](/docs/03-changes/0137-brake-each-link-mark-what-returns-and-move-off-hot-paths.md)
hold each line and tell the sources, and the leases leave the paths that run
hot. Decision 5 keeps load out of what the slower policies read: the link
policy and the beacon policy decide by readings that leave out what the marks
and the brakes report, so load moves leases, the path policy's work, and never
retires a link or withdraws a route.

### Goals

*   No reading the link policy decides by, and no delay a beacon declares,
    rests on a sample whose answer came back marked, or that left by a link
    of the node's while that link's rate held data back.
*   A link whose rate holds data back declares its unloaded delay throughout:
    in the flow lab, within the band of what it declared before the load.
*   Load retires no link: in the hub lab, none retires under load, as at
    `55a530f`.
*   A reading whose span holds a loaded sample keeps its last value, and
    reads its cool samples again once its span holds none.
*   The picks, the leases, the paths' health, and their hot marks read every
    sample, as today.
*   Nodes without this proposal keep working beside those with it.

### Non-goals

*   **The links bought under load, and their retirement after it.** They add
    capacity while the load lasts, as ADR-0043 seeks, and how a link bought
    for load leaves is the slow stage's drain.
*   **The queues the marks miss.** A sample that crossed another node's
    uplink beyond its brakes, on a link whose queue in that node holds
    nothing, comes back unmarked and counts as cool; so does one that waited
    in a held queue whose fill left it unmarked. In a prototype of this plan,
    two runs of each hub benchmark, the hub's uplink stood at 39 to 51ms on
    average under load, and the prices read from cool samples alone at 75 to
    664ms: the link policy still bought 8 to 10 links on them, and retired
    none under load.
*   The slow stage, which buys links where traffic stays hot and retires a
    link that carried traffic only after a drain; the destination rates'
    reading of all returning traffic; a breaker for a node that does not
    slow.
*   Other nodes' brakes: a node knows only its own links' holds, and the
    marks report the rest.
*   The candidates' binding requests and punch probes, which cross no link
    and carry no mark: they read as today.

## Design

### The lines and their reasons

| Line | Value | Reason |
| :-- | :-- | :-- |
| A loaded sample | its answer came back marked, or the node's link it left by held data back between its sending and its settling | the marks report the queues the path met; the node's own queue marks the answers that come back over its link only at the share it is full, while its brake knows each write that held data back |
| A reading's last value | kept while its span holds a loaded sample: the last reading and bounds its cool samples gave while none lay within its span, on `ReadingSamples` answered or more | a reading that took the cool samples left in its span would come to read the few its echoes took while the line queued and the brake held nothing back, once the samples from before the load left the span: in a prototype, the flow lab's braked link then declared 22 to 34ms against 11 to 12ms unloaded, in three runs of three, and held its unloaded delay in three of three with the reading kept |

### Each link's last held write

The congestion module's `Policy` gains `Held(ifID)`: when the link's rate last
held data back as it wrote, the `held` its `Wrote` reports, zero when it never
did. The brake keeps it beside the link's other state, under its mutex, and
`congestiontest` checks it.

### Cool samples

`evidence.Sample` gains `Held`: whether the sample left by a link of the
node's while that link's rate held data back. `Sample.Cool` reports a sample
neither marked nor held.

*   **The probes.** The prober stamps each probe as it settles, answered, lost
    at its wait, or refused at its send: held when its path's first link held
    data back at or after the probe went, `Held` not before the probe's `At`.
    The first of the record's links is the node's own interface the path
    leaves by. The resident prober takes `Held` from the applications'
    environment.
*   **The neighbors' echoes.** The selection's echoes keep the mark each reply
    carries and stamp each outcome held the same way, across the link they
    probe.

### Readings from cool samples

*   **Routes.** A candidate's reading and its bounds read its record's cool
    samples. Its cost, its hot mark, and its health read every sample, so the
    picks and the leases see load as today.
*   **Neighbors.** The direct side's reading and its bounds read the
    instrument's cool samples. The declared delays, the tiers, the promotion
    and useless tests, the cap's eviction, and the directory reports take them
    as today.

### The last value

A reading whose span holds a loaded sample keeps its last value: the last
reading and bounds its cool samples gave while none lay within its span,
resting on `ReadingSamples` answered or more. A reading with no last value
reads its cool samples. A kept estimate carries the samples it rested on and
its newest answered sample, so a hold that waits for a fresh sample on its
side waits until the reading cools: ADR-0043's route that stays hot and gives
the link policy no fresh reading.

*   **Routes.** The path provider keeps each path's last value while the
    measurements hold the path's record.
*   **Neighbors.** The selection keeps each instrument's last value with its
    history, and forgets both together.

### The labs

*   **A braked link's declared delay**
    (`TestLoadedLinkDeclaresItsUnloadedDelay`), in CI: on the flow lab, once
    the joiner's link has carried the flow that fits for two reading spans, a
    flow twice the line brakes it, and through a reading span and a half the
    delay the joiner declares for the link stays within the band of what it
    declared before.
*   **The hub benchmarks** count the links promoted in each phase, beside
    those retired.

### Packages touched

| Package                              | Change                                                                       |
| :----------------------------------- | :--------------------------------------------------------------------------- |
| `pkg/modules/congestion`             | `Held`: each link's last write that held data back                           |
| `pkg/libs/evidence`                  | A sample records whether it left by a held link; `Cool`                      |
| `pkg/apps`                           | The environment carries the congestion module's `Held`                       |
| `pkg/apps/ping`                      | Each probe stamped held by its first link                                    |
| `pkg/libs/scion`                     | Readings and bounds from cool samples; each path's last value                |
| `pkg/modules/topology/impl/measured` | The echoes' marks and holds; direct readings from cool samples; last values  |
| `internal/services`                  | The prober and the selection read the module's `Held`                        |
| `internal/testnetwork`               | The braked link's declared delay; the hub benchmarks count promotions        |

`docs/design/architecture.md` adds that the link policy and the beacons read
cool samples, and that the congestion module tells when each link last held
data back.

### Compatibility

No wire message or stored field changes. A node without this proposal reads
every sample as today, so its readings, and the delays its beacons declare,
carry load; this node's beacon policy ranks its routes by those delays as
declared.

## Alternatives

No separate alternatives section was recorded prior to the Change 0163 schema migration.

## Verification

### Test plan

*   **The brake:** `Held` is zero until a write holds data back, then that
    write's time; a write that holds nothing back leaves it.
*   **The prober:** a probe settles held when its first link held data back
    at or after it went, answered, lost, or refused, and not when the link
    held data back only before; its mark as today.
*   **The selection's echoes:** each outcome records its reply's mark, and
    held when its link held data back at or after the echo went.
*   **The readings:** a route's reading and bounds skip marked and held
    samples while its cost, its hot mark, and its health read them; a reading
    whose span holds a loaded sample keeps its last value and bounds, with the
    samples they rest on; a reading with none kept reads its cool samples;
    once its span holds no loaded sample, it reads its cool samples again, and
    keeps them as its last value once they rest on `ReadingSamples`; the last
    value goes with the record. The direct side likewise, per instrument, its
    last value forgotten with its history, and the declared delay holds
    through a held link.
*   **The labs:** the braked link's declared delay in CI; the hub benchmarks
    against `55a530f`: no link retires under load, and the links promoted and
    retired in each phase, delivery, and the leases' moves are recorded.

### Implementation history

*   **The throttles ride the node bus.** The proposal gave the congestion
    module's `Policy` a `Held(ifID)` for the probes and the selection to call.
    The node builds the measured provider before it assembles the congestion
    module, so the first cut handed the function through the applications'
    environment, the prober's configurations, and the topology module's
    environment. The brake instead publishes each link's throttle on a bus
    topic, `Throttles`, which the prober and the selection read from the bus
    they already hold: `pkg/libs/bus` gains the topic, `Policy` no method,
    and the sample's flag is named `Throttled`. A link is throttled from a
    write its rate holds data back until a second passes without one, ending
    at the last such write, so the topic changes at most once a second a
    link, unlike the echoes
    [proposal 0138](/docs/03-changes/0138-keep-a-loaded-link-up-in-demand-mode.md)
    kept off the bus. The brake publishes under its mutex, so a link's changes
    arrive in order, and publishes the end at the link's next write, rate, or
    echo outcome: a probe settled within a second of its link's last held
    write reads throttled.
*   **The flow lab.** `TestLoadedLinkDeclaresItsUnloadedDelay` passed in three
    runs of three, and in both counts of the race suite; it also checks that
    the joiner's bus reads the braked link throttled. With the selection
    reading marks alone, the joiner declared up to 14.5ms and 60.6ms against
    about 11ms unloaded, in two runs of two: the joiner's queue marks the
    replies that come back over its link only at the share it is full.
*   **The hub lab,** five runs of each benchmark against `55a530f`. The link
    policy bought links later: under steady load 9 to 10 a run, as before,
    but 22 of 47 after the load's first five minutes, against 5 of 49; after
    the fall 9 to 10, against 10 to 11, the last at 6 to 8 minutes, against
    4 at most. The prices that bought them still rose, to 84 to 967ms, from
    the hub's uplink, which waits beyond its brakes and comes back unmarked;
    the routes' marked samples no longer raised them. With the capacity
    bought later, the uplink waited 54.9ms on average under steady load,
    against 40.5, and 46.2ms after the fall, against 31.0. Under steady load
    90.5% of the hub's own traffic and 87.9% of the transit arrived, against
    94.8% and 92.4%; after the fall 93.6% and 93.5%, against 97.2% and 96.6%.
    Leases moved 11.6 and 7.6 times, against 13.2 and 9.4. Fewer links
    retired once the load had gone: 2 to 4 a run after steady load, against
    1 to 9, and 3 to 4 after the restore, against 3 to 5.
*   **One link retired under load, against the goal.** In one run of five
    after the fall, a node retired its link to the hub as useless: the link's
    direct reading stood at 123ms, raised by the uplink the marks miss,
    against 59ms for the routes avoiding it, whose readings left their marked
    samples out. At `55a530f` both sides read the load. The first cut, with
    the function, measured the hub lab the same within the runs' spread, and
    also retired one link after the fall: a node's link to the founder, its
    direct reading 40ms against 33ms for the routes avoiding it. Both weighed
    a link against routes whose readings left their load out; ADR-0043's slow
    stage, which keeps a hot node's links, takes them up.
*   Mutations: 34 of 35 killed across the topic, the brake's throttle, the
    samples' stamps, the echoes' tally, and the readings, one by the flow lab
    alone. The survivor hands the resident prober the topic, which no test
    reads.
*   The pipeline passed: two counts of the race suite and of the behavior
    labs, golangci-lint, goimports, `go fix`, and `go vet`.
