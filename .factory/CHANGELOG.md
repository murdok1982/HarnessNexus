# CHANGELOG — HARNESS NEXUS

All notable changes relative to upstream Harness² baseline `6868817518876de8fd170c6a8354daca273b6191`.

## [Unreleased] — 0.2.0 HARNESS NEXUS

### Added
- Additive `harness2/nexus/` platform layer (complete, verified):
  - Nexus Core: SQLite WAL store, migrations, workspaces/identity/RBAC, sessions/CSRF/API tokens, hash-chained audit ledger, event bus, DAG workflow engine, task manager, execution registry.
  - Agent Factory: templates, c1..c8 harness validation/editing, immutable versions, rollback, export/import.
  - Recursive Forge: controlled mutations, parallel/sequential/beam search, Pareto selection, ablation, holdout/spurious detection, rollback, Bayesian optimizer, full experiment evidence.
  - Memory Intelligence: 5 memory kinds, provenance, confidence, TTL, versioning, invalidation, contradictions, knowledge graph, contextual retrieval.
  - Multi-Agent Mesh: 7 roles, hierarchy, message bus, attenuated delegation, budgets, cycle/deadlock prevention.
  - Security Guardian: risk-matrix policy engine, external approvals, sandbox manager, secret manager, URL/SSRF policy, threat detection, static scanner.
  - Benchmark Lab: local deterministic/adversarial/regression suites, multiobjective metrics, comparisons, JSON/Markdown reports.
  - Model Router: Ollama, llama.cpp, OpenAI-compatible adapters, routing, fallback, circuit breakers, cache, budgets.
  - Tool Ecosystem: tool/plugin/skill registry, permissions, MCP stdio client.
  - Observability: structured redacted logs, traces/spans, metrics, timeline, cost monitor, diagnostics.
  - Hybrid deployment: local-first + authenticated/encrypted remote worker protocol with classification-based selective sync and backup/restore.
  - Control Center: HTTP API + responsive static SPA with all lifecycle views.
  - `harness-nexus` CLI.
- Legal/compliance: `THIRD_PARTY_NOTICES.md`, `docs/legal/*`, SPDX & CycloneDX SBOM generator/gates.
- Tests: Nexus unit/integration/contract/property/security/adversarial/performance/recovery/licensing/E2E/UI suites.

### Security
- Hardened inherited unsafe executor defaults behind explicit opt-in env (`HARNESS2_ALLOW_UNSANDBOXED_EXECUTION=1`); safe defaults otherwise.
- Documented inherited third-party benchmark runner flags and restricted WorkBuddy-Bench by default.
- Fixed URL policy CRLF/whitespace/control-char acceptance; strict JSON rejects non-standard `NaN`/`Infinity`; agent export requires verified `export_hash`; admin/owner role-change and session-revocation boundaries tightened; worker registration enforces admin/owner role; log keys (`api_key`, `password`, `token`, `authorization`) are redacted; API tokens reject empty scopes; expired memory reads return 404; structured workflow/task scoping migration v3 resolves task ID collisions; explicit empty `roles`/`suites` rejected.
- Security audit finalized with 0 open CRITICAL/HIGH findings (`.factory/SECURITY_AUDIT.md`).

### Fixed
- Recursive Forge now supports `beam` mode (multi-parent beam pool) in service, HTTP API and CLI, with full evidence metadata (model, tools, dataset, rubric, parameters, errors).
- Task/workflow IDs scoped per workspace+workflow via migration v3; dependency creation ordered topologically.
- Benchmark suites reject empty lists and duplicate names deterministically; Forge/benchmark reports include deterministic seed and regression deltas.
- Memory TTL expiry removes entries from reads/history lookups; contradiction resolution invalidates semantic rivals atomically.
- CLI `sbom --check` works via deterministic legal helpers; package data includes nested SPA view modules.

### Tests
- 70 upstream tests + demo + provenance checks intact.
- Nexus suites cover validation, core, identity/RBAC/IDOR, HTTP security, policy/approvals/SSRF, sandbox isolation, secrets/redaction/audit chain, harness validation/threat detection, scanner/licensing/WorkBuddy restriction, agents, memory, mesh, forge, benchmarks, model router contract stubs, tools/plugins/MCP stdio, observability, hybrid deployment, recovery, CLI, E2E HTTP, Control Center static/XSS/CSP, Hypothesis properties, performance budgets and quality gates.

### Preserved
- All upstream Harness² modules, CLIs, 70 tests, deterministic demo, third_party provenance and Apache-2.0 license headers.
