# Hold the agent entrypoint to routing every document

*   Status: implemented
*   Date: 2026-12-03
*   Specs: [governance](/docs/02-specs/governance.md)
*   ADRs: [ADR-0066](/docs/01-adrs/0066-separate-intention-declaration-and-imperative.md), [ADR-0067](/docs/01-adrs/0067-enforce-continuous-governance-through-cold-start-review.md)

[TOC]

## Summary

This change gives the compliance test the one rule
[ADR-0067](/docs/01-adrs/0067-enforce-continuous-governance-through-cold-start-review.md)
adds to the [governance specification](/docs/02-specs/governance.md) that a
test can decide: `AGENTS.md` routes to every intent and specification
document, by link or by directory. Cold-start review takes its read set from
the diff and the agent entrypoint, so an intent or specification the entrypoint
does not name is one no reviewer is routed to. `checkAgentRouting` in
[walk_test.go](/docs/walk_test.go) reports each entry under `/docs/00-intent/`
and `/docs/02-specs/` that no link in `AGENTS.md` names, directly or through
its directory, and four fixtures hold it to that. The agent entrypoint also
routes review tasks to the [engineering
intent](/docs/00-intent/engineering.md), whose assurance axioms the review
rules draw on.

## Motivation

### Goals

*   Hold `AGENTS.md` to routing every intent and specification document, so
    that adding one without a route fails the compliance test.
*   Fail on either of the rule's two permissions being misread: a route by
    directory covers every entry in it, and a link that carries a fragment
    routes to its document.

### Non-goals

*   Checking `README.md`: the specification places the rule on the agent
    entrypoint alone.

## Design

`checkAgentRouting` runs from the entrypoint step of `walkRepo`:

*   **What routes:** every link `AGENTS.md` holds outside fenced code, its
    fragment dropped and a trailing slash trimmed. A target equal to
    `/docs/00-intent` or `/docs/02-specs` routes to every entry of that
    directory; any other target routes to the one path it names.
*   **What is checked:** each entry of the two directories. One that is
    neither inside a routed directory nor named itself is reported as
    `AGENTS.md: does not route to <path> by link or by directory`.
*   **What is left alone:** a missing entrypoint or directory is reported by
    the checks around it.

### Packages touched

| Package | Change                       |
| :------ | :--------------------------- |
| `docs`  | The routing check and four fixtures |

## Alternatives

*   **List the documents in the test:** a table of the intents and
    specifications, beside the directories that already list them. It would
    need an edit in a second place for every document added, and it is the
    listing the check exists to verify. Rejected: the directory is the list.
*   **Check `README.md` as well:** the human orientation names the intents and
    specifications too. Rejected: review reads the diff and the agent
    entrypoint, and the specification binds that one.

## Verification

### Test plan

*   **The tree:** `TestWalk` passes with an entrypoint that routes to three
    intents and four specifications by link.
*   **The fixtures:** an entrypoint naming the governance specification alone
    fails on the governance intent; one that omits a specification the tree
    holds fails on it; a route by directory with a trailing slash beside a
    fragment link passes with an unrouted intent beside them; a route to the
    directory without the slash passes with an unrouted specification beside
    it.
*   **Mutations:** eight, each through a build overlay — the directory clause
    dropped, the document clause dropped, the conjunction as a disjunction,
    the trailing slash left on a directory link, the fragment left on a link,
    either directory dropped from the check, and the check never called. Each
    fails at least one test.
*   **The pipeline:** formatting, static analysis, and the two test suites, in
    order.
