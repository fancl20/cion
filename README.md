# CION

**Non-scalable SCION**

CION is a lightweight, single-binary implementation of the SCION network
architecture for small multi-operator deployments where one node serves one
Autonomous System (AS).

## Overview

A CION node combines border routing, control-plane services, trust lifecycle,
automatic measured topology formation, and optional Tailscale/WireGuard host
and exit services into a single unprivileged process.

## Documentation

Project, engineering, and governance intent, architectural decisions,
specifications, and change history live under `/docs/`:

*   [Governance intent](/docs/00-intent/governance.md),
    [product intent](/docs/00-intent/product.md), and
    [engineering intent](/docs/00-intent/engineering.md)
*   [Governance specification](/docs/02-specs/governance.md),
    [engineering specification](/docs/02-specs/engineering.md),
    [system architecture specification](/docs/02-specs/architecture.md), and
    [security specification](/docs/02-specs/security.md)

## License

Licensed under the [Apache License, Version 2.0](/LICENSE).
