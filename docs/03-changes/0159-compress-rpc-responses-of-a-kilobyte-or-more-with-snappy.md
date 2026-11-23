# Compress RPC responses of a kilobyte or more with snappy

*   Status: implemented
*   Date: 2026-11-22
*   ADRs: [ADR-0050](/docs/01-adrs/0050-compress-rpc-responses-of-a-kilobyte-or-more-with-snappy.md)

[TOC]
## Summary

This proposal implements
[ADR-0050](/docs/01-adrs/0050-compress-rpc-responses-of-a-kilobyte-or-more-with-snappy.md),
which compresses the SCION-native channel's messages of a kilobyte or more
in snappy's stream format, offered ahead of gzip, which stays for the peers
that offer nothing else. The codec and the options that offer it go in the
channel's library, and every server and client of the channel takes them.
No stored state or run argument changes.

Today:

*   **gzip alone, on every message.** Connect registers gzip by default and
    compresses every message for a peer that accepts it, and no server or
    client of the channel sets an option on that: the drafts' five services
    and the control plane's client of them, in connect v1, and the
    directory, link, voting, and WireGuard directory services and their
    clients, in connect v2.
*   **Pools per server and client.** Connect v1 keeps its gzip pools per
    service handler and per service client, and connect v2 per mount and
    per transport.

This proposal:

*   **Adds a snappy codec** to the channel's library for both connect
    versions, over `github.com/golang/snappy`'s stream writer and reader.
*   **Has every server and client offer snappy, then gzip,** and compress a
    message only from 1 KiB.

## Motivation

### Goals

*   **No compressor behind a message under 1 KiB,** the empty
    acknowledgements above all.
*   **A snappy writer, not a gzip one, behind each larger response**
    between two nodes with the change.
*   **Nodes with and without the change keep talking,** in gzip.
*   **The live heap between collections falls** in
    [proposal 0156](/docs/03-changes/0156-benchmark-a-nodes-memory.md)'s
    benchmark, toward what two collections leave.

### Non-goals

*   **Compressed requests.** A server without snappy refuses a request it
    cannot decode, and a client learns what a server supports only from its
    answers, so requests stay uncompressed, as today.
*   **Dropping gzip,** which nodes without the change and other
    implementations of the drafts still need.
*   **The bootstrap channel.** Its client serves a joiner until it holds a
    chain, and keeps connect's gzip, which the channel's servers answer as
    they answer any peer that offers gzip alone.
*   **One codec for the process.** Each server and client builds its own
    pools, as connect builds its gzip's.

## Design

### The codec

[compression.go](/pkg/libs/scionrpc/compression.go) holds the codec, under
the token `snappy`, and three functions that build the options offering it,
each with pools of its own:

*   **`HandlerCompressionV1()`,** a connect v1 handler option: snappy
    registered beside the default gzip, and `compressMinBytes`, 1 KiB, as
    the handler's minimum for compressing. A handler answers in the first
    encoding the client lists that it supports.
*   **`ClientCompressionV1()`,** a connect v1 client option: snappy accepted
    beside the default gzip, with the same minimum. Connect v1 lists the
    codec registered last first, so the client's `Accept-Encoding` reads
    `snappy,gzip`.
*   **`CompressionV2()`,** the connect v2 options for `connecthttp.Mount`
    and `connecthttp.NewTransport`: the compressors snappy and gzip, in that
    order of preference, and the same minimum.

In connect v1, the writer `snappy.NewBufferedWriter` returns is the
compressor as it is, and a wrapper gives the stream reader the `Close` and
the error-returning `Reset` a decompressor needs; connect pools both. In
connect v2, the codec pools its writers and readers itself, as
`connectgzip` does: `Compress` and `Decompress` take one from the pool, or
make one, and point it at the message, and its `Close` puts it back.

### The servers and clients

| Site | Connect | Takes |
| :--- | :--- | :--- |
| `controlplane.NewServer`'s five service handlers | v1 | One `HandlerCompressionV1()` |
| `controlplane.NewClient`'s five service clients | v1 | One `ClientCompressionV1()`, ahead of the caller's options |
| The mounts of `measured`, `voting`, and `wireguard` | v2 | `CompressionV2()` on `connecthttp.Mount` |
| `measured`'s directory, link, and punch clients; `voting`'s submitter; `wireguard`'s directory client | v2 | `CompressionV2()` on `connecthttp.NewTransport` |

### Dependencies

`github.com/golang/snappy` v1.0.0 joins `go.mod` as a direct dependency.
It requires no module of its own.

### Packages touched

| Package                              | Change                               |
| :----------------------------------- | :----------------------------------- |
| `pkg/libs/scionrpc`                  | The codec and its options            |
| `pkg/core/controlplane`              | The server's handlers and the client |
| `pkg/modules/topology/impl/measured` | Its mount and its clients            |
| `pkg/apps/voting`                    | Its mount and its submitter          |
| `pkg/apps/wireguard`                 | Its mount and its directory client   |

## Alternatives

No separate alternatives section was recorded prior to the Change 0163 schema migration.

## Verification

### Test plan

*   **Negotiation,** for each connect version, over a handler served in
    process:
    *   a client and a handler with the options exchange a response of
        1 KiB in snappy, and one of 1023 bytes uncompressed;
    *   a handler with the options answers a default client in gzip, and a
        default handler answers a client with the options in gzip.
*   **Recycling:** messages in a row through one writer and one reader, as
    connect v1's pools reset them and through the connect v2 codec's own
    pools, each decode to their own message.
*   **Pooling:** a warmed connect v2 codec allocates less than half a
    writer's buffers per message compressed and decompressed.
*   **Release:** a closed connect v2 writer or reader holds no message: the
    collector takes the stream a writer wrote and the source a reader read,
    while the pool keeps the writer and the reader.
*   **The drafts' services:** `controlplane`'s server answers its own
    client's segment lookup of a kilobyte or more in snappy, and an empty
    answer uncompressed.
*   **The labs:** the race suite and the behavior labs pass, every node with
    the change.
*   **The traffic:** a scratch capture of every response a settled ring
    serves over ten minutes, before and after: each procedure's responses
    by encoding, the bytes they take, and the bytes the run allocates.
*   **The benchmark:** `TestBenchMemory` on `5b25374` and twice with the
    change: the live heap's mean and peak fall toward the heap two
    collections leave.
*   **Mutations:** no minimum; gzip preferred in either version; the
    controlplane server or client without the options; the connect v2
    codec not pointing a recycled writer or reader at its message, closing
    a writer without flushing it, not returning a writer or reader to its
    pool, or pooling one still pointed at its message; the connect v1
    reader's `Reset` not resetting.
*   **The pipeline.**

### Implementation history

*   **The code:** the codec and its options in
    [compression.go](/pkg/libs/scionrpc/compression.go), tested in
    [compression_test.go](/pkg/libs/scionrpc/compression_test.go); the
    drafts' services in [server.go](/pkg/core/controlplane/server.go) and
    [client.go](/pkg/core/controlplane/client.go), tested in
    [server_test.go](/pkg/core/controlplane/server_test.go); the connect v2
    mounts and transports in
    [provider.go](/pkg/modules/topology/impl/measured/provider.go),
    [directory.go](/pkg/modules/topology/impl/measured/directory.go),
    [punch.go](/pkg/modules/topology/impl/measured/punch.go),
    [voting.go](/pkg/apps/voting/voting.go),
    [submitter.go](/pkg/apps/voting/submitter.go),
    [app.go](/pkg/apps/wireguard/app.go), and
    [directoryclient.go](/pkg/apps/wireguard/directoryclient.go).
*   **What the plan left open:**
    *   The module graph held `golang/snappy` v0.0.4 through
        `tailscale.com`'s requirements, with no package of it built; v1.0.0
        replaces it.
    *   The drafts' services' test reads an empty answer of each of the five
        services, so that it checks each handler's options.
    *   The pooling test skips under the race detector, which drops a share
        of what a pool takes back.
*   **Mutations:** 25 of 25 killed: the minimum removed, one byte off
    either way, or left off the v1 handlers or v2; gzip preferred by v1
    clients or v2; snappy left off v1 handlers, v1 clients, or v2; the v1
    reader's `Reset` not resetting; the v2 codec not pointing a recycled
    writer or reader at its message, closing a writer without flushing it,
    not returning a writer or reader to its pool, or pooling one still
    pointed at its message; and the controlplane server, any one of its
    five handlers, or its client without the options.
*   **The traffic,** scratch captures of a settled ring over the ten
    minutes after it settled, each side twice:

    | Capture  | Responses | Raw      | Sent    | Allocated | GC cycles | CPU  |
    | :------- | --------: | -------: | ------: | --------: | --------: | ---: |
    | before 1 | 12,593    | 12.4 MiB | 6.5 MiB | 20.3 GB   | 110       | 85 s |
    | before 2 | 12,127    | 13.6 MiB | 6.9 MiB | 20.6 GB   | 111       | 85 s |
    | after 1  | 11,210    | 15.0 MiB | 8.3 MiB | 13.1 GB   | 116       | 78 s |
    | after 2  | 12,428    | 11.2 MiB | 6.4 MiB | 10.9 GB   | 102       | 76 s |

    *   After, the segment lookups, 1,000 and 1,008, went in snappy, and
        every other response uncompressed: the beacon, push, and
        registration answers empty, and the directory syncs at 18 bytes.
    *   Compressed both ways, the after captures' responses take 7.7 and
        6.0 MiB in gzip on every message, as before, against 8.3 and
        6.4 MiB in snappy from 1 KiB: 8% and 6% more, 55 to 90 bytes per
        second per node. Segment lookups take 11% and 10% more.
    *   The process allocated 11 and 13 GB against 20 and 21 GB, and spent
        about 9% less CPU. The heap goal fell with the live heap, so the
        collections stayed at 102 to 116.
    *   The joiners' TRCs and first chains, fetched at boot by the bootstrap
        channel's client, came back in gzip.
*   **The benchmark,** `TestBenchMemory` on `5b25374` and twice with the
    change, in MiB per node:

    | Network  | Phase   | Heap, before | Heap, after | Live mean / peak, before | Live mean / peak, after |
    | :------- | :------ | :----------- | :---------- | :----------------------- | :---------------------- |
    | stranded | settled | 4.34         | 4.17, 4.17  | 8.5 / 12.0               | 4.5 / 4.8, 4.5 / 4.8    |
    | stranded | lapsed  | 4.42         | 4.20, 4.21  | 8.0 / 10.1               | 4.6 / 4.9, 4.6 / 5.0    |
    | metros   | settled | 5.01         | 5.21, 4.87  | 9.3 / 13.2               | 5.1 / 5.9, 4.8 / 5.4    |
    | metros   | lapsed  | 5.18         | 5.41, 5.02  | 9.6 / 13.6               | 5.9 / 7.2, 5.5 / 6.5    |
    | regions  | settled | 6.22         | 6.18, 6.25  | 11.7 / 16.3              | 5.9 / 6.9, 5.9 / 7.1    |
    | regions  | lapsed  | 6.41         | 6.32, 6.56  | 11.8 / 16.5              | 7.0 / 8.5, 7.2 / 9.3    |
    | ring     | settled | 7.54         | 7.65, 7.58  | 16.5 / 24.5              | 6.8 / 8.7, 7.5 / 9.2    |
    | ring     | lapsed  | 8.25         | 8.09, 7.72  | 18.3 / 29.1              | 9.4 / 13.1, 8.7 / 11.8  |

    *   The run on `5b25374` read as proposal 0156's two runs on `fb8efa4`
        did.
    *   At rest, the live heap between collections now runs at about the
        heap two collections leave, which moved within the runs' spread.
    *   Under the mesh flows, collections already ran often: the live mean
        moved from 4.8 to 4.5 in stranded and from 12.1 to 11.9 and 10.9 in
        ring. The flows delivered 99.99% of their datagrams in every run.
*   **The pipeline passed.**
