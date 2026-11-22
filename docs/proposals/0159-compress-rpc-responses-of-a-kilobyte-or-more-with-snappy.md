# Compress RPC responses of a kilobyte or more with snappy

This proposal implements
[ADR-0050](/docs/adrs/0050-compress-rpc-responses-of-a-kilobyte-or-more-with-snappy.md),
which compresses the SCION-native channel's messages of a kilobyte or more
in snappy's stream format, offered ahead of gzip, which stays for the peers
that offer nothing else. The codec and the options that offer it go in the
channel's library, and every server and client of the channel takes them.
No stored state or run argument changes.

[TOC]

## Summary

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
    [proposal 0156](/docs/proposals/0156-benchmark-a-nodes-memory.md)'s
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

## Proposal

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

## Test plan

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
