# Simplify AS Roles and Types

*   Status: superseded by [ADR-0053](/docs/01-adrs/0053-adopt-single-node-per-as-scion-architecture.md)
*   Date: 2025-12-12
*   Intents: [product](/docs/00-intent/product.md)

[TOC]

## Context and problem statement

The SCION architecture defines a flexible and granular set of roles and
attributes for Autonomous Systems (ASes) within an Isolation Domain (ISD). An AS
can be a **Core AS** or a **Non-Core AS**. Beyond that split, distinctions are
made based on:

1.  **Voting Rights**: An AS can be a "Voting AS" capable of signing Trust Root
    Configurations (TRCs). Voting rights are split into **Sensitive** and
    **Regular** types (PKI draft, Section 2.4).
2.  **Authoritative Status**: An "Authoritative AS" is responsible for
    distributing TRCs and knowing the latest version; every authoritative
    AS must be a core AS (PKI draft, Section 3.2.9).

Implementing this full matrix of capabilities requires complex configuration
structures and logic in the PKI and Control Plane subsystems. For CION's goal of
a simplified, easy-to-deploy node, this level of granularity adds unnecessary
overhead.

## Decision drivers

*   **Simplicity**: We want to minimize configuration complexity for the
    end-user.
*   **Code Maintainability**: We want to avoid combinatorial logic in
    certificate generation and validation.
*   **"One Node per AS"**: CION's topology implies a flatter, simpler hierarchy
    than global internet-scale deployments.

## Considered options

*   Independent SCION capability matrix (separate Core, Voting, and Authoritative flags)
*   Single tiered `ASType` enumeration (`ASTypeCore`, `ASTypeAuthoritative`, `ASTypeNormal`)

## Decision outcome

We will simplify the AS roles into a single `ASType` enumeration, effectively
creating a tiered model rather than a capability-matrix model.

The defined types are:

1.  **`ASTypeCore`**: Represents a "Super" Core AS.
2.  **`ASTypeAuthoritative`**: Represents a "Standard" Core AS.
3.  **`ASTypeNormal`**: Represents a Non-Core AS.

### Detailed definitions

| CION Role | Standard SCION Equivalent | Capabilities / Certificates |
| :--- | :--- | :--- |
| `ASTypeCore` | Core AS, Voting (Sensitive, Regular), Authoritative | Generates **Sensitive** and **Regular** voting certificates. Can sign all TRC updates. |
| `ASTypeAuthoritative` | Core AS, Voting (Regular only), Authoritative | Generates **Regular** voting certificate only. Participates in regular TRC updates but not sensitive updates. |
| `ASTypeNormal` | Non-Core AS (Leaf or Transit) | No voting certificates. Standard AS certificate only. |

### Comparison with spec

*   **Spec**: The SCION specification treats "Core", "Voting", and
    "Authoritative" as largely independent properties. A Core AS might
    be non-voting. A Voting AS might hold only "Sensitive" rights but not
    "Regular". Every authoritative AS must be a core AS, but core ASes need
    hold no voting certificates at all (PKI draft, Sections 2.4 and 3.2.8-9).
*   **CION**: We couple these properties. If you are `ASTypeCore`, you are
    automatically Authoritative and hold *all* voting rights. If you are
    `ASTypeAuthoritative`, you are automatically Core and hold *Regular* voting
    rights. We do not support "Non-voting Core ASes" or other permutations.

### Positive consequences

*   **Simplified Logic**: Certificate generation can simply switch on `ASType`
    to decide which keys and certificates to create (see
    `pkg/pki/certificates.go`).
*   **Easier Configuration**: Users select a single "Role" for their node rather
    than configuring multiple boolean flags.
*   **Clear Hierarchy**: The tiers (Core > Authoritative > Normal) are intuitive
    for smaller private networks.

### Negative consequences

*   **Reduced Flexibility**: It is impossible to configure an AS that, for
    example, is Core but Non-Voting (often used for backup cores).
*   **Terminology Overload**: We repurpose "Authoritative" to mean "Core AS with
    Regular Voting Rights", which might slightly confuse experts of the strict
    SCION spec where "Authoritative" specifically refers to TRC distribution.

## Pros and cons of the options

### Independent SCION capability matrix

*   Good, because it preserves every role permutation in the SCION PKI draft.
*   Bad, because it complicates configuration and certificate validation in small deployments.

### Single tiered `ASType` enumeration

*   Good, because one enumeration selects a node's PKI and control capabilities.
*   Bad, because non-voting core permutations cannot be expressed.
