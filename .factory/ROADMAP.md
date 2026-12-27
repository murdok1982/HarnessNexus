# ROADMAP — HARNESS NEXUS

| Phase | Outcome | Key Deliverables | Gate |
|---|---|---|---|
| **PHASE 0** | Baseline audit complete | `.factory/{BASELINE_AUDIT,REPOSITORY_INVENTORY,UPSTREAM_MAP,BASELINE_TESTS,TECHNICAL_DEBT}.md`; branch `feature/harness-nexus`; baseline 70 tests/demo/provenance/ruff green. | Audit reproducible, no destructive Git ops. |
| **PHASE 1** | SDD & architecture locked | `.factory/{SPEC,ARCHITECTURE,TASKS,ROADMAP,SECURITY_AUDIT,THREAT_MODEL,LICENSE_AUDIT,UPSTREAM_COMPATIBILITY,TEST_STRATEGY,PERFORMANCE_AUDIT,ITERATION_LOG,CHANGELOG}.md`, `ADR/`. | Every AC has verification path. |
| **PHASE 2** | Hardening & safe refactors | Opt-in unsafe executor guards (`proposer.py`, `substrate/codex.py`); validation/errors/config skeleton; Nexus package entry point. | Upstream tests + new hardening tests pass. |
| **PHASE 3** | Nexus Core + Agent Factory | SQLite WAL store/migrations, identity/RBAC/sessions/tokens, audit ledger, event bus, workflow engine, task/execution registry, harness/agent templates/versioning/export-import. | Core/identity/agents/harness tests pass. |
| **PHASE 4** | Security Guardian | Policy engine/risk matrix/approvals, Sandbox Manager, Secret Manager, URL policy/SSRF, threat detection, scanner, audit verification, multiworkspace enforcement. | Sandbox/policy/secret/audit/HTTP security tests pass. |
| **PHASE 5** | Memory Intelligence + Multi-Agent Mesh | Five memory kinds/graph/TTL/versioning/contradictions; mesh roles/hierarchy/messages/attenuated permissions/budgets/deadlock prevention. | Memory/mesh tests pass. |
| **PHASE 6** | Recursive Forge + Benchmark Lab | Controlled mutation engine, independent evaluators, parallel/sequential/beam search, Pareto, ablation, holdout/spurious detection, rollback, Bayesian optimizer, benchmark suites/reports/comparisons. | Forge/benchmark tests pass, security constraint proven. |
| **PHASE 7** | Model Router + Tool Ecosystem + Observability | Ollama/llama.cpp/OpenAI-compatible adapters, routing/fallback/circuit/cache/budget; tool/plugin/skill registry, MCP stdio; structured logs/spans/metrics/timeline/costs/diagnostics. | Router/tools/observability tests pass. |
| **PHASE 8** | Control Center + Hybrid Deployment | Static SPA with all connected views; backend API routes; local bootstrap; remote worker HMAC/TLS + classified sync + backup/recovery. | E2E API, UI/static/security, hybrid/recovery tests pass; UI audit. |
| **PHASE 9** | Integration, security, licenses, performance | Legal docs, SBOM SPDX/CycloneDX, scanner clean, redteam audit, performance/recovery/property tests, README/docs. | 0 CRITICAL/0 HIGH open; all tests + ruff + provenance green. |
| **PHASE 10** | Release candidate | Final verification on Python 3.12, CLI smoke, demo, changelog/iteration log, git commit. | Exit Gate 100%. |

**Reordering note:** Security Guardian (Phase 4) was moved before Forge/Mesh/Memory implementation because all of those modules depend on sandboxing, policy, approvals, secrets, audit ledger and workspace scoping; building them first would require rework and would risk insecure defaults. Memory/Mesh precede Forge because Forge records strategic/negative memory and Mesh coordinates evaluation/security roles.
