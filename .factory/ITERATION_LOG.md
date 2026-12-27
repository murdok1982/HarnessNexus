# ITERATION LOG

## 2026-12-27 — Baseline (Phase 0)
- Inspected repository; git status clean; branch `main` at `6868817518876de8fd170c6a8354daca273b6191`; remote `origin` preserved.
- Created local branch `feature/harness-nexus` (no changes discarded; no push/reset/clean).
- Baseline verification:
  - `python3 -m pytest -q`: 70 passed (1 host plugin warning), 26.26s.
  - `python3 -m harness2.cli.demo --output /tmp/opencode/harness2-demo --k 2`: 2/2 tasks ok.
  - `python3 scripts/check_provenance.py`: PASS 47 checksums.
  - `ruff check harness2 scripts tests`: All checks passed.
- Generated `.factory/BASELINE_AUDIT.md`, `REPOSITORY_INVENTORY.md`, `UPSTREAM_MAP.md`, `BASELINE_TESTS.md`, `TECHNICAL_DEBT.md`.

## 2026-12-27 — SDD Initialization (Phase 1)
- Generated `.factory/SPEC.md` (AC-01..AC-40), `ARCHITECTURE.md`, `TASKS.md` (TASK-001..022), `ROADMAP.md`, `THREAT_MODEL.md`, `SECURITY_AUDIT.md` (initial), `LICENSE_AUDIT.md`, `UPSTREAM_COMPATIBILITY.md`, `TEST_STRATEGY.md`, `PERFORMANCE_AUDIT.md`, `ITERATION_LOG.md`, `CHANGELOG.md`, ADRs.
- Architecture decisions: additive `harness2/nexus/` layer; stdlib-only runtime + SQLite WAL; static SPA; independent evaluator + mandatory security gate; WorkBuddy opt-in only.
- Next: implement Phase 2 (foundation, packaging, opt-in hardening).

## 2026-12-27 — Phases 2–4: Foundation, Packaging, Hardening & Security Guardian
- Implemented `harness2/nexus/` foundation: frozen `NexusConfig` (`HARNESS_NEXUS_*`), structured error envelopes, strict JSON/schema validation (no eval/pickle), SQLite WAL with idempotent migrations (v1..v3) and immutable triggers, hash-chained audit ledger with global secret redaction.
- Packaging: `pyproject.toml` name/version/entrypoints/package-data, `MANIFEST.in`, `.env.example` documented Nexus vars, `.gitignore`. Upstream metadata/entrypoints preserved.
- TASK-005 opt-in hardening: `harness2/core/proposer.py` and `harness2/substrate/codex.py` omit unsafe bypass flags unless `HARNESS2_ALLOW_UNSANDBOXED_EXECUTION=1`; regression tests added; upstream tests pass.
- Identity/RBAC: scrypt passwords, secure bootstrap, sessions (HttpOnly/SameSite=Strict + CSRF), hashed API tokens with scopes/expiry, workspace membership roles, IDOR-safe 404 cross-workspace behavior, rate limits, body caps, CSP/security headers.
- Security Guardian: risk matrix + PolicyEngine + external approvals (single-use, payload-bound, no self-approval, CRITICAL hard-deny), encrypted secrets (HKDF/HMAC-SHA256-CTR/EtM), temporary secrets TTL, SSRF/URL policy, sandbox (rlimits, process-group kill, env allowlist, path jail, symlink/TOCTOU safe I/O, audit hooks, no shell), static scanner with non-suppressible threat rules, Nexus harness surface validation/templates c1..c8.
- Bugs found & fixed during this phase: `validate_url` CR/LF/whitespace acceptance; admin role self-demotion/role-change boundary; `revoke_session` double-revoke semantics; empty API token scopes fallback; sensitive log key redaction; memory expired-read behavior; JSON `NaN`/`Infinity` acceptance.

## 2026-12-27 — Phases 5–7: Agent Factory, Memory, Mesh, Forge, Benchmarks, Router, Tools, Observability, Hybrid
- Agent Factory with immutable versioned harness/config snapshots, content hashes, clone/rollback/export/import (mandatory verified `export_hash`); Memory Intelligence (5 kinds, provenance/confidence/importance/tags/TTL/versioning/invalidation/contradictions/graph/contextual search); Multi-Agent Mesh (7 roles, attenuated delegation, budgets, depth limits, DAG cycle prevention, message bus, memory integration).
- Recursive Forge: deterministic mutation engine, independent `IndependentEvaluator`, mandatory security constraint, Pareto front, ablation, holdout/spurious detection, regression gating, promote/rollback audited, Bayesian optimizer; parallel/sequential/**beam** search modes; full evidence metadata. Fixed task ID collision via migration v3 composite PK + topological ordering; added beam mode to service/CLI and complete evidence/errors fields.
- Benchmark Lab: deterministic built-in suites (functional/adversarial/regression/holdout/full), persisted runs, comparisons, JSON+Markdown reports; fixed empty-suite fallback. Model Router: Ollama/llama.cpp/OpenAI-compatible adapters, scoring, fallback, circuit breaker, TTL cache, budgets, SSRF-safe allowlisted URLs, secret refs redacted. Tool ecosystem: builtins, declarative plugin manifests, skill loader, MCP stdio client with timeout/process-group cleanup, permission/approval enforcement. Observability: JSON logs, spans/traces, metrics, timeline, costs, diagnostics. Hybrid deploy: TLS/HMAC signed jobs, replay protection, classification selective sync, short-lived revocable worker creds, verified backups/restore; fixed service-level admin enforcement on worker registration.
- Bug found & fixed: memory expiry direct read; empty roles/suites fallback; log redaction.

## 2026-12-27 — Phases 8–10: HTTP API, Control Center SPA, Legal/SBOM, Tests & Final Audit
- `server.py`: ThreadingHTTPServer REST API (`/api/v1/*`) with auth/CSRF/scopes/RBAC/workpace selector, strict body cap/content-length checks, request IDs, safe error envelopes, static asset serving with traversal protection and strict CSP/security headers; `cli.py` full command surface including `--mode beam`, `sbom`, `scan`, `worker`, `doctor`.
- Control Center: 16 SPA views (`dashboard`, `agents`, `explorer`, `harness`, `evolution`, `mesh`, `memory`, `benchmarks`, `security`, `models`, `tools`, `timeline`, `costs`, `config`, `audit`, `admin`) wired to real APIs; shared skeleton/empty/error+Retry states; DOM/textContent-only rendering (zero `innerHTML`), strict CSP compatibility; design tokens, responsive 375/768/1440, focus-visible, reduced motion, skip links/aria-live.
- Legal/SBOM: deterministic `scripts/generate_sbom.py` generates `THIRD_PARTY_NOTICES.md`, six `docs/legal/*` registers, SPDX-2.3 and CycloneDX-1.5 SBOMs, 47 asset checksum verification, WorkBuddy EU restriction invariants; `--check` gate passes.
- Tests added across all modules: unit/integration/contract HTTP+MCP stubs/security/adversarial/Hypothesis property/performance/recovery/licensing/CLI/E2E/UI static quality gates. Fixed test/real issues: body cap client race, CLI sbom helper exposure, export integrity, task scoping, etc. (see `.factory/TASKS.md` SEC-FIX & circuit log).
- UI visual/E2E browser audit (Playwright 1.66.1 via Node): all 16 routes rendered at 1440px with 0 error cards, 0 post-load skeletons, active nav correct, no horizontal overflow; mobile 375px no overflow; expected unauthenticated `/auth/me` 401 only on login boot. Screenshots saved in `/tmp/opencode/ui_shots/`.

## 2026-12-27 — Final Verification Gates
- `pytest -q tests` (Python 3.12.16 venv, includes 70 upstream + 119 Nexus tests): **189 passed, 73 subtests passed** in ~102s.
- `ruff check .`: **All checks passed** (repo-wide; upstream + Nexus + tests + scripts).
- `scripts/check_provenance.py`: **PASS** 47 release asset checksums.
- `harness2 demo` (`python -m harness2.cli.demo --k 2`): **2 tasks completed, 0 failed** (offline).
- `scripts/generate_sbom.py --check`: **PASS** 8 legal/SBOM files current; WorkBuddy restricted; assets verified.
- `python -m compileall -q harness2/nexus scripts/generate_sbom.py`: OK.
- Static repo scan: 0 CRITICAL / 0 HIGH / 3 accepted MEDIUM legacy upstream SHA-1 (blocking=0).
- Pre-existing failures: none. New unresolved failures: none.
- Security audit finalized: `.factory/SECURITY_AUDIT.md` — **Ready for Production Delivery: APPROVED** (0 OPEN CRITICAL, 0 OPEN HIGH).
