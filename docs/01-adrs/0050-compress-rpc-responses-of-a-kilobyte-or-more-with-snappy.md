# Compress RPC Responses of a Kilobyte or More with Snappy

*   Status: superseded by [ADR-0054](/docs/01-adrs/0054-partition-node-into-core-libraries-modules-and-applications.md), [ADR-0059](/docs/01-adrs/0059-adopt-fail-fast-go-contracts-and-deterministic-verification-toolchain.md)
*   Date: 2026-11-22
*   Intents: [product](/docs/00-intent/product.md), [engineering](/docs/00-intent/engineering.md)

[TOC]

## Context and problem statement

Nodes call each other's services over the SCION-native channel
([ADR-0020](/docs/01-adrs/0020-file-the-scion-native-channel-as-a-library.md)):
Connect over HTTP/3, as the control plane draft has it (Section 1.7), for
the drafts' services and the applications' own alike. Connect lets the two
sides of a call agree on a message's encoding: a client lists the encodings
it accepts, and the server answers in the first of them it supports. Today
every server and client of the channel offers gzip alone, at its default
level, and compresses every message, however small, for a peer that accepts
gzip.

That costs memory more than it saves bytes. A gzip writer holds about 1 MiB,
and the pools that recycle writers keep the idle ones until the collector
clears them. The collector sets the next heap goal from the live heap it
marks, so the idle writers count twice toward the heap a node needs.
[Proposal 0156](/docs/03-changes/0156-benchmark-a-nodes-memory.md)'s
benchmark reads the live heap between collections, at rest, at about twice
what two collections leave: in stranded, 8 MiB per node on average and 11
at the peak, against 4.3; in ring, 17 and 27 to 29, against 8. A scratch
heap profile at those peaks found gzip writers holding 4.3 MiB per node in
stranded and 10.8 in ring, about half the heap, and creating them took 48
of the 152 GB the ring run allocated.

Most of that compression saves nothing. A settled ring served 39,303
responses in ten minutes. 34,734 of them answered beacons, directory
pushes, and segment registrations, and nearly all of those were empty:
gzip wrapped each in about 20 bytes of framing. Segment lookups carried 99%
of the bytes: 2,803 responses with a median of 13 KB, which gzip sent at
49% of their size.

How should the channel's RPCs compress, so that segment lookups keep their
saving without a megabyte of compressor behind every response?

## Decision drivers

*   **The heap a node needs:** what the channel keeps between collections
    counts twice toward it.
*   **The bytes that count still shrink:** segment lookups carry nearly
    every byte the RPCs send.
*   **Every peer still understood:** a node and a peer without the change,
    a node not yet upgraded or another implementation of the drafts, keep
    talking, with no day on which every node must switch.
*   **Little to depend on:** the channel takes a small, stable codec.

## Considered options

*   **gzip on every message,** as today.
*   **No compression.**
*   **gzip from a kilobyte.**
*   **zstd from a kilobyte.**
*   **Snappy streams from a kilobyte, through `github.com/golang/snappy`.**
*   **Snappy streams from a kilobyte, through
    `github.com/klauspost/compress`.**
*   **Snappy blocks from a kilobyte,** one block per message.

Each codec compressed the ring's recorded responses of 512 bytes or more
through a pooled writer:

| Codec | Held per writer | Size after | Speed |
| :--- | ---: | ---: | ---: |
| gzip, default level | 1051 KiB | 0.543 | 45–47 MB/s |
| zstd, fastest, low memory | 379 KiB | 0.542 | 114–122 MB/s |
| Snappy stream, `golang/snappy` | 144 KiB | 0.595 | 944 MB/s |
| Snappy stream, `klauspost/compress` snappy | 64 KiB | 0.576 | 236–330 MB/s |
| Snappy stream, `klauspost/compress` s2, snappy-compatible | 64 KiB | 0.574 | 623–1010 MB/s |
| Snappy block, `golang/snappy` | 24 KiB | 0.588 | 674 MB/s |

## Decision outcome

Chosen option: **snappy streams from a kilobyte, through
`github.com/golang/snappy`**, realized as follows:

1.  **A message of 1 KiB or more is compressed; a smaller one goes as it
    is.** Under a kilobyte, a message takes about one of the channel's
    1200-byte packets compressed or not. Requests stay uncompressed, as
    today.
2.  **Snappy first, gzip kept.** Every server and client of the channel
    offers snappy, then gzip. Two nodes that both offer snappy use it, and
    a peer that offers gzip alone still answers and is answered in gzip.
3.  **Snappy's stream format,** under the token `snappy`: the framing
    format `golang/snappy`'s stream writer and reader use, chunks of at
    most 64 KiB, each with a checksum of its data.

### Positive consequences

*   **Only a message worth compressing holds a compressor,** and a pooled
    snappy writer holds 144 KiB against gzip's 1051 KiB.
*   **Compressing costs less CPU:** on the recorded responses, the snappy
    stream ran 20 times as fast as gzip.
*   **No small message grows:** gzip sends link requests, at a median of 40
    bytes, larger than they are.

### Negative consequences

*   **Segment lookups take about a tenth more bytes** than gzip sends:
    0.55 and 0.57 of their size against 0.50 and 0.51, the same responses
    compressed both ways in two ten-minute captures of a settled ring.
*   **A pooled snappy reader holds 144 KiB,** against gzip's 41 KiB, on the
    client of each response of a kilobyte or more.
*   **Trust chains go uncompressed:** their responses come just under a
    kilobyte, where gzip sends them at three quarters of their size.
*   **A new dependency,** small and with none of its own.
*   **Two codecs to keep:** gzip stays for the peers that offer nothing
    else, and `snappy` is a token Connect leaves to its implementations, so
    a peer of another implementation uses it only if it registers it.

## Pros and cons of the options

### gzip on every message, as today

*   Good, because nothing changes, and every Connect peer offers gzip.
*   Bad, because every response holds a gzip writer, an empty one too, and
    the idle writers double the heap a node needs.

### No compression

*   Good, because no message holds a compressor, and the channel depends
    on no codec.
*   Bad, because segment lookups double: the ring's responses would take
    33.5 MiB per ten minutes against 17.2.

### gzip from a kilobyte

*   Good, because segment lookups keep gzip's saving, and the empty
    responses hold no writer.
*   Bad, because each segment lookup still holds a 1 MiB writer.

### zstd from a kilobyte

*   Good, because it compresses as well as gzip, and Connect names it
    among its encodings.
*   Bad, because its leanest writer still holds 379 KiB, and it runs at an
    eighth of snappy's speed.

### Snappy streams from a kilobyte, through `github.com/golang/snappy`

*   Good, because a pooled writer holds 144 KiB, the stream runs at
    944 MB/s, and the module implements snappy alone, with no
    dependencies.
*   Bad, because its streams come out about 10% larger than gzip's, and its
    reader holds 144 KiB.

### Snappy streams from a kilobyte, through `github.com/klauspost/compress`

*   Good, because a pooled writer holds 64 KiB, its s2 writer in
    snappy-compatible mode runs about as fast as `golang/snappy`'s with
    streams 3.5% smaller, and the node already links the module through
    the coordination application's Tailscale code.
*   Bad, because the channel would depend on a module of many codecs for
    one, and its snappy package's own stream writer runs at a quarter to a
    third of the speed.

### Snappy blocks from a kilobyte

*   Good, because a pooled writer holds 24 KiB.
*   Bad, because a block is not snappy's stream format, so a peer's snappy
    stream reader cannot read it, and a block carries no checksum.
