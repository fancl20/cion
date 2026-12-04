# Agent entrypoint

Automated agents and contributors working in this repository are routed by task
scope to the canonical documents under `/docs/` (and non-vendored `/proto/`
schemas), reading each applicable document or section in full:

*   **Repository workflow, triggers, commits, and review (all tasks):**
    [governance intent](/docs/00-intent/governance.md),
    [engineering intent](/docs/00-intent/engineering.md), and the
    [partition](/docs/02-specs/governance.md#repository-partition-and-roles),
    [living-state](/docs/02-specs/governance.md#living-state-editing-invariants),
    [trigger and gate](/docs/02-specs/governance.md#bridge-triggers-and-lifecycle),
    [documentation and commit](/docs/02-specs/governance.md#documentation-and-commit-contracts),
    and [review](/docs/02-specs/governance.md#continuous-review-and-convergence)
    sections of the [governance specification](/docs/02-specs/governance.md).
*   **Code, build, CI, dependencies, failure handling, tests, and labs:**
    [engineering intent](/docs/00-intent/engineering.md),
    [product intent](/docs/00-intent/product.md), and
    [engineering specification](/docs/02-specs/engineering.md).
*   **Node components, protocols, applications, trust, and security:**
    [product intent](/docs/00-intent/product.md),
    [engineering intent](/docs/00-intent/engineering.md),
    [system architecture specification](/docs/02-specs/architecture.md),
    [security specification](/docs/02-specs/security.md), and the corresponding
    non-vendored `/proto/` schemas.
*   **Intent, specification, or schema edits, decision or realization records,
    and compliance auditing:** the
    [layer purity and modality](/docs/02-specs/governance.md#layer-purity-and-modality-invariants),
    [record schema](/docs/02-specs/governance.md#record-formats-and-schemas),
    and
    [compliance auditing](/docs/02-specs/governance.md#automated-compliance-auditing)
    sections of the [governance specification](/docs/02-specs/governance.md).
