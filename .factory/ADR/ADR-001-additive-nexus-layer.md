# ADR-001: Additive NEXUS layer preserving upstream Harness²

- **Status:** Accepted
- **Date:** 2026-12-27
- **Context:** User requires evolving the cloned Harness² repo into HARNESS NEXUS without replacing it, deleting features, or breaking upstream sync. Existing core is well-tested (70 tests) and Apache-2.0.
- **Decision:** Add a new `harness2/nexus/` package and `harness-nexus` CLI with its own storage, security, evolution, memory, mesh, router, tools, observability, deployment, API and static UI. Do not rewrite upstream modules. Only minimal security/packaging edits to inherited files, documented in `.factory/UPSTREAM_COMPATIBILITY.md`.
- **Consequences:** Preserves upstream behavior/tests/provenance; upstream updates stay mergeable. Some shared concepts (harness tree validation, benchmark adapters) are reused via imports rather than duplicated.
