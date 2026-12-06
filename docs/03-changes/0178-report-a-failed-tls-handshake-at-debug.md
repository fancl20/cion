# Report a failed TLS handshake at debug

*   Status: implemented
*   Date: 2026-12-06
*   Specs: [architecture](/docs/02-specs/architecture.md)

[TOC]

## Summary

This change grounds on the node's two internet-facing servers, the HTTPS
server and the HTTP-01 challenge server, which the
[architecture specification](/docs/02-specs/architecture.md) places under
`webpki`, the founding core's WebPKI identity. Neither server set an error
log, so each reported through the standard logger, beneath no level: every
TLS handshake a client failed was printed as a line `--log.level` could not
silence. Both servers now report through the node's logger. A handshake a
client failed is logged at debug, under the default log level, and
everything else a server reports of itself, an accept that failed or a panic
a handler raised, at warn. No wire format, stored schema, or run argument
changes.

## Motivation

An internet-facing HTTPS server is probed without pause: by clients offering
TLS versions the node does not speak, by clients asking for names it holds
no certificate for, and by clients that close the connection before their
first byte. `net/http` reports each as a failed handshake on the server's
error log, and a server without one reports through the standard logger,
which the node's log level does not govern. On 2026-12-06 a founding core's
journal carried such a line every few seconds, the internet's scanners and
one client network alike, each an unlevelled line beside the node's own.

### Goals

*   Keep a failed handshake out of the node's log at the default level, and
    readable at debug.
*   Keep what a server reports of itself, a failed accept or a panicking
    handler, a warning at the default level.
*   Give both servers the core's identity serves one error log.

### Non-goals

*   Changing what a server reports, or the node's log format.
*   The servers that face no internet handshake: the coordination's
    conversations and the mihomo provider's listener.

## Design

*   **One error log for the two servers**
    ([tls.go](/pkg/core/webpki/tls.go)): `serverLog` returns the logger each
    server hands `http.Server`: the HTTPS server in `ServeHTTPS`, and the
    HTTP-01 challenge server `http01Server` builds, which `serveHTTP01`
    serves. Its writer drops the newline the logger appends and hands the
    line to the node's logger as a record's `err` attribute: at debug where
    the line names a TLS handshake a client failed, at warn otherwise. The
    server reports a failed handshake under one prefix,
    `http: TLS handshake error from`, whatever the failure — an `EOF`, an
    unsupported version, an unknown name — so the classification reads that
    prefix alone and no error text.
*   **What the change adds, and what it leaves.** A server reports what it
    always reported; the change moves the report under the node's log level.
    An operator looking for a client that cannot complete a handshake raises
    the level to debug. A failed accept and a handler's panic stay in the log
    at the default level.

## Alternatives

*   **Drop the handshake errors that end in `EOF` alone:** the scanners'
    failures, most of an internet-facing server's lines, would stay at the
    default level, and the classification would read an error's text.
*   **Discard the servers' error log:** a failed accept and a panicking
    handler would go unlogged.
*   **Leave it:** an operator's journal fills with lines no level governs.

## Verification

### Test results

*   **Unit test (`webpki`):** `TestServerLogRoutesHandshakesToDebug` has the
    logger print a handshake that ended in `EOF`, one a scanner caused, and a
    failed accept, and checks the records kept: the two handshakes at debug,
    the accept at warn, none carrying a newline.
*   **End to end (`webpki`):** `TestServeHTTPSLogsAnAbandonedHandshakeAtDebug`
    serves the node's HTTPS server on a static-file identity, has three
    clients close before their first byte, serves a request past them, and
    checks that each abandoned handshake is logged at debug and that no
    record at warn or above names an abandoned client.
*   **Unit test (`webpki`):** `TestHTTP01ServerReportsThroughTheNodeLog`
    checks the challenge server's error log: a line it reports reaches the
    node's logger, a failed accept at warn.
*   **Targeted mutation testing:** with the classification inverted, the
    three tests fail; with either server left without its error log, the
    test that covers it fails; with a warning added per handshake, the
    end-to-end test fails.
*   **Regression suites:** `go test -race -count=2 ./...`, whose integration
    labs boot founding cores with their HTTPS server.
