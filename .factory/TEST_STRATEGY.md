# TEST STRATEGY — HARNESS NEXUS

## 1. Principles
- No existing upstream test is disabled, skipped, weakened or rewritten to pass.
- Every `AC-XX` in `SPEC.md` maps to executable evidence; no AC is checked without a passing test/command.
- Tests run offline with zero cloud/Docker/npm requirements; network-dependent adapters use local loopback stub servers.
- Pre-existing baseline failures and new failures are reported separately.
- Security and adversarial tests are first-class; tests cover both positive and negative behavior.
- Python 3.12 is the release test target (`/tmp/opencode/nexus-venv`), ruff lint, upstream 70-test regression, deterministic demo, provenance check.

## 2. Test Pyramid & Suites

| Layer | Location | Scope |
|---|---|---|
| Unit | `tests/nexus/test_validation.py`, `test_core.py`, `test_identity.py`, `test_agents.py`, `test_harness_security.py`, `test_memory.py`, `test_forge.py`, `test_router.py`, `test_tools.py`, `test_observability.py` | Pure logic, validators, stores, versioning, forge algorithms, optimizer, memory, router adapters, tools, logs/spans. |
| Property-based | `tests/nexus/test_properties.py` (Hypothesis) | Path normalization/traversal rejection, URL policy invariants, harness validation invariants, Pareto dominance/memory retrieval stability, JSON validation round-trips. |
| Contract | `tests/nexus/test_router.py`, `test_tools.py` | Ollama/llama.cpp/OpenAI-compatible HTTP wire contracts against local stub; MCP stdio JSON-RPC protocol against local test server. |
| Integration | `tests/nexus/test_core.py`, `test_security_policy.py`, `test_sandbox.py`, `test_secrets_audit.py`, `test_mesh.py`, `test_benchmarks.py`, `test_hybrid_deploy.py` | Workflow engine, policy/approval flow, real subprocess sandbox, audit chain, mesh DAG, benchmark suites, hybrid worker sync. |
| E2E / API | `tests/nexus/test_e2e_api.py`, `test_security_http.py`, `test_control_center.py` | Live ThreadingHTTPServer in-process: login, CSRF, RBAC/IDOR, agent→harness→forge→promote/rollback→benchmark→memory→mesh→audit/timeline/cost/export; static SPA assets and XSS-safe patterns. |
| Security & Adversarial | `tests/nexus/test_sandbox.py`, `test_security_policy.py`, `test_harness_security.py`, `test_secrets_audit.py`, `test_benchmarks.py` | Path traversal, symlink, TOCTOU attempts, command injection, network/subprocess denial, SSRF (private/metadata/DNS/redirect), prompt injection, tool poisoning, auth bypass, CSRF, XSS, IDOR, rate limit, body limit, unsafe deserialization. |
| Performance | `tests/nexus/test_performance.py` | Budgets: memory retrieval < 100ms, forge small run < 5s, server request latency < 500ms on local data, pagination bounds, no unbounded loops. |
| Recovery | `tests/nexus/test_recovery.py` | SQLite WAL restart persistence, backup/restore, audit tamper detection, forge rollback, circuit breaker cooldown recovery, process kill cleanup. |
| Licensing / Supply Chain | `tests/nexus/test_scanner_licensing.py` | License files preserved, legal registers, SBOM SPDX/CycloneDX valid/covers components, WorkBuddy EU restriction blocked, scanner no open CRITICAL/HIGH. |
| Regression | `tests/test_*.py` (upstream 70 tests) + `tests/nexus/test_upstream_regression.py`, `test_upstream_hardening.py` | Harness² workflow/demo/provenance intact; safe opt-in hardening tested. |
| CLI | `tests/nexus/test_cli.py` | `harness-nexus init/serve/agent/forge/bench/memory/audit/doctor/scan/sbom` exit codes and outputs. |
| UI Audit | `@ui-artisan` + `tests/nexus/test_control_center.py` | CSS tokens, responsive breakpoints 375/768/1440, loading/empty/error hooks, focus-visible, labels, escaped rendering, no external CDNs/mock data. |

## 3. Commands & Gates

```bash
# Upstream regression
python3.12 -m pytest -q tests/test_*.py

# Full suite (Python 3.12, temp venv with pytest+hypothesis)
PYTHONPATH=. /tmp/opencode/nexus-venv/bin/python -m pytest -q

# Lint
ruff check harness2 scripts tests

# Provenance / demo
python3 scripts/check_provenance.py
python3 -m harness2.cli.demo --output /tmp/opencode/harness2-demo-final --k 2

# SBOM check
python3 scripts/generate_sbom.py --check

# Security / quality gates
pytest tests/nexus/test_security_http.py tests/nexus/test_sandbox.py tests/nexus/test_security_policy.py
```

## 4. Coverage & Non-Goals
- Coverage target: every critical path and security control exercised; no artificial coverage reduction; optional `pytest-cov` may report but is not required offline.
- Not executed automatically: paid model/benchmark runs, downloading datasets, Docker containers, external network scans. Contract tests simulate wire protocols locally; docs provide manual verification steps.
- Visual browser audit uses available browser tooling if present; otherwise static responsive/a11y assertions plus manual checklist recorded in ITERATION_LOG.

## 5. Final Automated Verification (2026-12-27, Python 3.12.16)
- `pytest -q tests` (upstream): **70 passed, 73 subtests passed** — unmodified upstream suite.
- `pytest -q tests/nexus`: **all Nexus suites passing** (unit, integration, contract HTTP/MCP stubs, property-based Hypothesis, E2E HTTP, security/adversarial, performance budgets, recovery, licensing, CLI, SPA static/XSS/CSP).
- `python -m harness2.cli.demo --k 2`: 2/2 tasks completed offline.
- `scripts/check_provenance.py`: PASS 47 asset checksums.
- `scripts/generate_sbom.py --check`: PASS 8 legal/SBOM files current + invariants.
- `ruff check harness2/nexus tests/nexus scripts`: All checks passed.
- Repository static scanner: 0 CRITICAL / 0 HIGH open; 3 upstream legacy SHA-1 MEDIUM findings documented/accepted (see `SECURITY_AUDIT.md`).
- UI/Visual audit: Playwright smoke over all 16 routes at 1440px and mobile 375px — 0 error cards, 0 post-load skeletons, active nav correct, no horizontal overflow; screenshots in `/tmp/opencode/ui_shots/` (session artifact).
- Pre-existing baseline failures: none (upstream 70/70 passed at baseline and final). New unresolved failures: none.
