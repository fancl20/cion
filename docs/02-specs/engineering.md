# Software engineering specification

This document is the normative **Declaration** of CION's Go coding, external
dependency, boundary validation, failure-handling, comment, and verification
contracts, grounded in the [engineering intent](/docs/00-intent/engineering.md),
the [governance intent](/docs/00-intent/governance.md), and the
[product intent](/docs/00-intent/product.md).

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD",
"SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be
interpreted as described in [RFC 2119](https://www.ietf.org/rfc/rfc2119.txt)
and [RFC 8174](https://www.ietf.org/rfc/rfc8174.txt).

[TOC]

## Language, dependency, style, and comment contracts

*   Production and test code MUST be written in Go and SHOULD follow the
    [Google Go Style Guide](/docs/99-external/styleguide/go) (repository-wide
    departures MUST be declared in this specification via an `accepted` ADR;
    local single-component style judgment is evaluated in code review).
*   Code SHOULD use the Go standard library wherever it covers the required
    capability; introducing or replacing any direct external module requirement
    in `go.mod` (unlike patch or minor updates to an already-accepted direct
    module, or transitive `// indirect` updates) MUST be approved via an
    `accepted` ADR under the
    [governance specification](/docs/02-specs/governance.md) before Layer 3
    adopts it.
*   Code comments in Layer 3 MUST obey the historical-record and bridge-path
    prohibitions in the [governance specification](/docs/02-specs/governance.md),
    SHOULD describe current behavior and non-obvious invariants in place, and
    SHOULD NOT recount historical evolution or restate facts obvious from the
    code itself.

## Boundary validation and failure contracts

*   External inputs (CLI arguments, environment variables, persisted state
    files, and network or RPC messages) MUST be validated at the process or
    component boundary where they enter before mutating persistent state or
    establishing peer authority; internal helpers SHOULD NOT redundantly
    re-validate invariants already established by their callers.
*   Production code MUST NOT `panic` on external input, remote peer, or network
    I/O failures (`panic` is reserved for unreachable internal invariant
    violations or fatal startup entropy preconditions on code paths with no
    `error` return signature). Callers MUST NOT ignore errors that leave
    downstream preconditions unestablished; operational failures SHOULD
    propagate through explicit `error` return values unless governed by an
    explicit best-effort drop, retry, or log/metric policy.
*   In `internal/supervise`, tasks registered as `Fatal` MUST cancel the
    supervision group context immediately upon returning a non-nil error prior
    to shutdown (allowing panics to crash the process), whereas tasks registered
    as `Degrade` MUST recover panics, log failures, and leave the supervision
    group running.

## Deterministic verification and network labs

*   Tests MUST use the standard `testing` package and MUST NOT introduce
    third-party assertion or mock frameworks; structural comparisons of complex
    values SHOULD use `github.com/google/go-cmp` rather than `reflect` unless
    low-level type introspection requires `reflect`.
*   Tests MUST be deterministic and MUST NOT rely on fixed wall-clock
    `time.Sleep` delays for synchronization; asynchronous and time-dependent
    behavior MUST use `testing/synctest` virtual time, explicit readiness
    signals, deterministic lab harnesses, or bounded condition polling across OS
    kernel socket boundaries that cannot execute inside `testing/synctest`.
*   Multi-node integration harnesses MUST live in `internal/testnetwork`, and
    whole-network closed-loop behavior labs and benchmarks MUST live in
    `internal/testnetwork/behavior`.
*   Whole-network behavior labs MUST verify networks by end-to-end outcomes
    served to endpoints: topology settling (non-oscillation), chosen-path
    reachability, and partition or node-loss recovery MUST run as pass/fail CI
    assertions (alongside multi-node failover suites in `internal/testnetwork`),
    while grading served paths against the external underlay-delay shortest-path
    oracle (path stretch, single-link-cut stretch, churn, probe volume,
    throughput, and memory) MAY run as on-demand benchmark scenarios
    (`CION_BENCH=1`).

## Pre-commit verification pipeline

*   Before committing repository changes, contributors and agents MUST execute
    formatting, static analysis, and sequential test suites in order and confirm
    zero diffs, issues, or test failures (test suites MUST NOT run concurrently;
    continuous integration enforces `golangci-lint` and both sequential test
    suites):
    1.  `goimports -w -local github.com/fancl20/cion` across non-`/proto/`
        tracked Go files (`git ls-files '*.go' ':!:proto/'`)
    2.  `go fmt ./...`, `go fix ./...`, and `go vet ./...`
    3.  `golangci-lint run ./...`
    4.  `go test -race -count=2 -timeout 20m ./...`
    5.  `go test -count=2 -timeout 20m ./internal/testnetwork/behavior/`
