# Multi-operator path-aware network product intent

CION connects independent operators and their endhosts across a small-scale
inter-domain network.

[TOC]

## Domain model

*   **Autonomous Systems, nodes, and client endhosts:** Independent operators
    deploy network nodes on ordinary hosts to run Autonomous Systems (ASes),
    while client endhosts attach to an operator's node so communicating
    endpoints (nodes and client endhosts) reach peers and external networks.
*   **Untrusted underlay, neighbor links, transit paths, and external egress:**
    Nodes communicate over an unreliable, unauthenticated underlay across
    pairwise neighbor links, forwarding packets along multi-hop inter-AS transit
    paths and breaking out to external networks at exit nodes.
*   **Bootstrap trust, admission credentials, core forwarding, and optional
    services:** Nodes establish shared cryptographic trust from a bootstrap
    anchor, admit participants through operator-controlled cryptographic
    credentials and policies, and run both inter-AS packet forwarding and
    optional host or operator services.
*   **Bounded dynamic environment:** Deployments span a bounded set of ASes
    across heterogeneous reachability (including NATs and variable link
    capacity) whose latency, loss, and load shift continuously at runtime, while
    transit operators observe the packets they carry.

## Reasoning axioms

*   **Operator sovereignty:** An AS's transit participation and admission of
    participants and endhosts follow exclusively from cryptographic
    authorizations and explicit policies controlled by that operator.
*   **Endpoint-only payload trust:** Confidentiality and integrity of carried
    communications reside exclusively at the communicating endpoints across
    transit nodes.
*   **Endpoint path agency:** Multi-hop transit path and exit selection belong
    to the communicating endpoints across discovered paths.
*   **Minimal operational footprint:** Deploying and operating an AS favors
    self-contained operation on ordinary hosts at bounded scale.
*   **Automatic convergence after admission:** Once admission is authorized from
    minimal bootstrap facts, path discovery, neighbor link formation, and
    compatible node services converge automatically, with explicit operator
    configuration restricting defaults when chosen.
*   **Empirical runtime adaptation:** Neighbor link selection, transit path
    selection, and link capacity allocation adapt continuously from runtime
    measurements of reachability, latency, loss, and load.
