# PROJECT SPECIFICATION (SINGLE SOURCE OF TRUTH)

- **Project Name:** HARNESS NEXUS — Autonomous Agent Engineering & Evolution Platform
- **Status:** `COMPLETE` — all AC-01..AC-40 verified 2026-12-27
- **Target Stack:** Python 3.12+ (stdlib-only runtime, SQLite WAL, local-first HTTP API + self-contained static SPA; optional compatibility with upstream OpenCode/Codex/benchmarks; React/Vite evaluated and rejected for zero-dependency/offline constraints — see ADR-002/ADR-003)
- **Baseline:** Harness² `6868817518876de8fd170c6a8354daca273b6191` (preserved)
- **Last Updated By:** `@architect`

---

## 1. SCOPE & BOUNDARIES

### 1.1 In-Scope (Entregables Obligatorios)
- Preserve Harness² core workflow, CLIs, tests and upstream provenance/licensing.
- NEXUS CORE: local-first config, workspaces/projects, identity/RBAC, SQLite WAL persistence, event bus, workflow engine, task manager, execution registry.
- AGENT FACTORY: agent templates, harness (c1..c8) editor/validation, versioning, export/import.
- RECURSIVE FORGE: controlled mutations, parallel & sequential search, beam search, Pareto selection, ablation, independent evaluators, security constraint, regression/spurious-improvement detection, rollback, Bayesian config optimization, complete experiment evidence.
- MEMORY INTELLIGENCE: episodic/semantic/procedural/strategic/negative memory, graph relations, contextual retrieval, provenance, confidence, TTL, versioning, invalidation, contradiction detection.
- MULTI-AGENT MESH: planner/researcher/executor/reviewer/security auditor/evaluator/supervisor roles, hierarchical coordination, messages, delegated permissions, per-agent budgets, cycle/deadlock prevention.
- SECURITY GUARDIAN: Policy Engine (LOW/MEDIUM/HIGH/CRITICAL risk matrix, external approvals, agents cannot self-authorize), Sandbox Manager, Secret Manager, Tool Permission Manager, Security Scanner, append-only Audit Ledger, runtime isolation, threat detection, supply-chain/SBOM, multi-workspace access control.
- BENCHMARK LAB: reproducible runs, benchmark manager, independent evaluators, multiobjective scoring, version comparison, adversarial & regression suites, cost/latency/robustness/coverage reports.
- MODEL ROUTER: Ollama, llama.cpp, OpenAI-compatible adapters; capability/cost/latency routing; fallback; circuit breakers; controlled cache; budgets.
- TOOL ECOSYSTEM: tools, declarative plugins, skills, MCP stdio client, capability registry, provenance validation, versioning, permissions, compatibility.
- OBSERVABILITY: structured JSON logs with redaction, traces/spans, metrics, event timeline, cost monitor, diagnostics.
- CONTROL CENTER: Dashboard, Agent Factory, Agent Explorer, Harness Editor, Evolution Lab, Multi-Agent Monitor, Memory Explorer, Benchmark Center, Security Center, Model Router, Tool Registry, Execution Timeline, Cost Monitor, Configuration, Audit Center, Users/Workspaces/Admin — all connected to real backend APIs.
- HYBRID DEPLOYMENT: local mode without cloud/Docker/credentials; optional encrypted/authenticated remote workers with classification-based selective sync, temporary credentials and backups/recovery guidance.
- LEGAL/COMPLIANCE: preserve LICENSE/copyrights/notices, third-party notices, components CSV, compatibility matrix, upstream origin register, dataset/model licenses, SPDX + CycloneDX SBOM; WorkBuddy EU territorial restriction enforced.
- TESTING: unit, integration, contract, property-based, regression, E2E, security, adversarial, performance, recovery, licensing.

### 1.2 Out-of-Scope (Exclusiones Explícitas)
- Modifying or pushing to the upstream Google remote; deleting branches/commits or destructive Git migrations.
- Requiring cloud credentials, Docker, Node/npm or paid APIs for local mode or test suite.
- Running paid benchmark rollouts / downloading benchmark datasets during tests.
- Claiming complete legal advice or that pending dataset/model licenses were verified offline; unknowns are explicitly marked.
- Enabling WorkBuddy-Bench by default (territorial restriction).

---

## 2. USER ROLES & ACCESS MATRIX

| Role | Description | Auth Required | Allowed Resources / Actions |
| :--- | :--- | :--- | :--- |
| `anonymous` | Unauthenticated client | No | Static Control Center shell, `/api/v1/health`, login. |
| `viewer` | Workspace read-only member | Yes (session cookie or API token) | Read dashboard, agents, runs, memory, benchmarks, security/audit, tools, models, config (secrets redacted). |
| `member` | Standard workspace member | Yes | Viewer + create/edit agents & harnesses, run forge/benchmarks/meshes, manage own memory entries, request HIGH-risk approvals. |
| `admin` | Workspace administrator | Yes | Member + manage members (except owner), approve/deny HIGH approvals (not own), install plugins, configure providers, run scans, workspace settings. |
| `owner` | Workspace owner | Yes | Admin + manage workspace lifecycle/classification; cannot self-approve own requests. |
| `system_admin` | Local instance administrator | Yes | Cross-workspace administration; security controls immutable via agent/API. |
| `agent` | Autonomous principal acting under a delegated token | Yes (scoped token, attenuated permissions) | Only LOW/MEDIUM actions permitted by policy; HIGH creates pending approval; CRITICAL always denied. Cannot approve anything. |

---

## 3. FUNCTIONAL REQUIREMENTS & ACCEPTANCE CRITERIA

> **Regla para `@qa-verifier`:** Ningún `AC-XX` puede marcarse `[x]` sin un test automatizado o comando de verificación ejecutado con éxito.

### Feature 1: Upstream Preservation
- **REQ-01:** Harness² original code, tests, CLIs, provenance and license remain functional.
  - [x] **AC-01:** All 70 upstream tests pass unmodified, `harness2-demo --k 2` completes 2/2 tasks, and `scripts/check_provenance.py` passes.
    - *Verification Test:* `tests/nexus/test_upstream_regression.py`

### Feature 2: NEXUS CORE
- **REQ-02:** Local-first workspace initialization persists config/identity/state in SQLite WAL; event bus, workflow DAG engine, task manager and execution registry work with workspace isolation.
  - [x] **AC-02:** `NexusConfig` resolves env/home; `Store.init()` enables WAL and creates schema; restart preserves data.
    - *Verification Test:* `tests/nexus/test_core.py::test_store_wal_and_persistence`
  - [x] **AC-03:** Event bus persists events, supports subscribers, and workflow engine executes dependency-ordered DAG with retry/cancel/cycle detection and task/execution records.
    - *Verification Test:* `tests/nexus/test_core.py::test_workflow_engine_dag_cycle_retry_cancel`
  - [x] **AC-04:** Wrong/missing config values fail with structured `NexusError`/`ValidationError` (no stack trace leakage).
    - *Verification Test:* `tests/nexus/test_validation.py`

### Feature 3: Identity, RBAC & Multi-Workspace Security
- **REQ-03:** Local bootstrap creates owner with scrypt-hashed password (never default/hardcoded); sessions use HttpOnly SameSite=Strict cookies + CSRF; API tokens hashed; workspace resource queries filter by workspace; cross-workspace IDs return 404; role matrix enforced.
  - [x] **AC-05:** Login/logout/session expiry/CSRF enforcement and token auth work; passwords never stored/returned in plaintext; rate limit returns 429 with `Retry-After`.
    - *Verification Test:* `tests/nexus/test_security_http.py`
  - [x] **AC-06:** Cross-workspace read/write (IDOR) and role escalation attempts are denied without leaking resource existence.
    - *Verification Test:* `tests/nexus/test_security_http.py::test_idor_isolation_and_no_existence_leak`

### Feature 4: Agent Factory & Harness Editing
- **REQ-04:** Agents are created from templates with config + c1..c8 harness tree; versions are immutable and content-hashed; updates create versions; export/import validates schema, paths and stats; invalid harness (over cap, bad skill, script failure, traversal) rejected.
  - [x] **AC-07:** Create/list/get/update/clone/delete agent; version history; rollback to prior version; export/import round-trip.
    - *Verification Test:* `tests/nexus/test_agents.py`
  - [x] **AC-08:** Harness validation rejects path traversal, oversize always-on, invalid skills/subagents/scripts/hooks and dangerous script patterns.
    - *Verification Test:* `tests/nexus/test_harness_security.py`

### Feature 5: Recursive Forge
- **REQ-05:** Forge evolves harness/config candidates reproducibly with independent evaluator and mandatory security constraint; supports parallel and sequential modes, beam search, controlled mutations, Pareto selection, ablation, holdout/spurious detection, regression gating, rollback, Bayesian optimization; experiment records include baseline/candidate hashes/objective/constraints/model/params/seed/tools/dataset/rubric/results/cost/latency/errors/evidence.
  - [x] **AC-09:** Experiment is deterministic per seed and produces persisted baseline/candidate records, hashes, metrics, cost/latency, evidence; proposer never evaluates its own candidate (separate evaluator component).
    - *Verification Test:* `tests/nexus/test_forge.py::test_forge_reproducible_experiment_record`
  - [x] **AC-10:** Security constraint is mandatory: candidate that improves quality but violates security is ineligible/rejected; Pareto front excludes dominated candidates.
    - *Verification Test:* `tests/nexus/test_forge.py::test_security_constraint_and_pareto`
  - [x] **AC-11:** Parallel/sequential modes, beam search, ablation and spurious/overfitting detection work; rollback restores previous version and is audited.
    - *Verification Test:* `tests/nexus/test_forge.py::test_search_ablation_overfit_rollback`
  - [x] **AC-12:** Bayesian optimizer improves on synthetic objective and respects bounds/budget.
    - *Verification Test:* `tests/nexus/test_forge.py::test_bayesian_optimizer`

### Feature 6: Memory Intelligence
- **REQ-06:** Five memory kinds stored with provenance/confidence/importance/tags/TTL; version history on update; invalidation; expiration; knowledge graph relations; contextual retrieval; contradiction detection.
  - [x] **AC-13:** Add/get/update/invalidate/forget/history/TTL expiry/contextual ranking all work and are workspace-scoped.
    - *Verification Test:* `tests/nexus/test_memory.py::test_memory_lifecycle_and_retrieval`
  - [x] **AC-14:** Contradictory semantic facts detected, recorded and resolvable; graph traversal returns related memories.
    - *Verification Test:* `tests/nexus/test_memory.py::test_contradiction_and_graph`

### Feature 7: Multi-Agent Mesh
- **REQ-07:** Mesh supports planner/researcher/executor/reviewer/security-auditor/evaluator/supervisor roles, hierarchical coordination, message bus, delegation with privilege attenuation, per-agent budgets, cycle/deadlock prevention, memory/event/audit integration.
  - [x] **AC-15:** End-to-end mesh run produces workflow/tasks/executions/messages/results; child permission is subset of parent; budget exhaustion cancels children; depth limit enforced.
    - *Verification Test:* `tests/nexus/test_mesh.py::test_mesh_hierarchy_permissions_budgets`
  - [x] **AC-16:** Cyclic dependency and deadlock/wait cycles rejected/terminated with controlled errors; no hang.
    - *Verification Test:* `tests/nexus/test_mesh.py::test_cycle_and_deadlock_prevention`

### Feature 8: Security Guardian
- **REQ-08:** Risk matrix LOW/MEDIUM/HIGH/CRITICAL; agents cannot authorize own actions; HIGH requires external human approval; CRITICAL denied; approvals single-use/expiring and audit logged; secrets encrypted at rest, redacted in logs/audit, temporary secrets with TTL; sandbox enforces rlimits, timeouts, process-group kill, env allowlist, path jail, symlink/TOCTOU-safe access, network deny-by-default for scripts, no shell; SSRF protection blocks private/metadata IPs/redirect escape; prompt injection/tool poisoning/unsafe deserialization/XSS detection; scanner produces real findings; audit ledger hash chain detects tampering.
  - [x] **AC-17:** Policy matrix and approval workflow work; agent self-approval rejected; CRITICAL denied even for agents with approvals; approval token single-use/expires; all decisions audited.
    - *Verification Test:* `tests/nexus/test_security_policy.py`
  - [x] **AC-18:** Sandbox blocks path traversal, symlink escape, out-of-workspace read/write, socket/network, subprocess spawning, command injection; enforces timeout/CPU/memory/output caps and kills process group.
    - *Verification Test:* `tests/nexus/test_sandbox.py`
  - [x] **AC-19:** SSRF protection blocks localhost/private/link-local/metadata, non-HTTP schemes, redirect-to-private and DNS-resolve-private; allows explicit allowlisted local provider only.
    - *Verification Test:* `tests/nexus/test_security_policy.py::test_ssrf_url_policy`
  - [x] **AC-20:** Secret encryption/tamper detection, temporary secret expiration, redaction in logs/audit/errors; audit ledger append-only triggers + hash-chain verification detects modification.
    - *Verification Test:* `tests/nexus/test_secrets_audit.py`
  - [x] **AC-21:** Static security scanner scans repository/Nexus code, reports severity/findings, and no CRITICAL/HIGH OPEN findings remain in final audit.
    - *Verification Test:* `tests/nexus/test_scanner_licensing.py`

### Feature 9: Benchmark Lab
- **REQ-09:** Reproducible local benchmark suites (functional, adversarial, regression), independent evaluator, multiobjective metrics (quality, security, robustness, cost, latency, coverage), version comparison and reports.
  - [x] **AC-22:** Built-in suites run deterministically with seed, produce metrics/coverage/evidence and persisted benchmark run; comparisons detect regression.
    - *Verification Test:* `tests/nexus/test_benchmarks.py`
  - [x] **AC-23:** Reports render JSON + Markdown with baseline/candidate delta and constraints.
    - *Verification Test:* `tests/nexus/test_benchmarks.py::test_benchmark_report`

### Feature 10: Model Router
- **REQ-10:** Independent adapters for Ollama, llama.cpp/OpenAI-compatible and generic OpenAI-compatible APIs; routing by capability/cost/latency; fallback; circuit breakers; controlled TTL cache; budget enforcement; SSRF-safe endpoints; secret references never logged.
  - [x] **AC-24:** Contract tests against local HTTP stub for all adapter kinds; routing chooses best eligible provider; fallback on error; circuit opens and recovers after cooldown; budget blocks overspend.
    - *Verification Test:* `tests/nexus/test_router.py`
  - [x] **AC-25:** Cache honors TTL and avoids calls; secret values redacted; private URL allowed only when explicitly configured/allowlisted.
    - *Verification Test:* `tests/nexus/test_router.py::test_cache_secret_ssrf`

### Feature 11: Tool Ecosystem
- **REQ-11:** Capability registry with provenance/version/risk/permissions; declarative plugin manifests; skills loader from harness; MCP stdio client with initialize/list/call and timeouts; tool poisoning/invalid manifests rejected.
  - [x] **AC-26:** Register/list/update/disable tools, enforce agent tool allowlist + permissions + risk approvals, builtin safe tools work, plugin manifest validation rejects untrusted/unsafe entries.
    - *Verification Test:* `tests/nexus/test_tools.py`
  - [x] **AC-27:** MCP client communicates with a local stdio test server (initialize, tools/list, tools/call) and enforces timeout/permissions.
    - *Verification Test:* `tests/nexus/test_tools.py::test_mcp_stdio_client`

### Feature 12: Observability
- **REQ-12:** Structured JSON logs with secret redaction and request/trace IDs; spans/traces persisted; metrics counters/gauges/histograms; timeline API; cost monitor; diagnostics endpoint.
  - [x] **AC-28:** Logs are valid JSON, redact registered secrets/tokens, traces form parent/child spans, metrics aggregate, timeline returns ordered events, diagnostics reports DB/WAL/audit integrity.
    - *Verification Test:* `tests/nexus/test_observability.py`

### Feature 13: Control Center
- **REQ-13:** Responsive professional SPA connected to real backend APIs with login/workspace switcher and views: Dashboard, Agent Factory/Explorer/Builder, Harness Editor, Evolution Lab, Multi-Agent Monitor, Memory Explorer, Benchmark Center, Security Center, Model Router, Tool Registry, Execution Timeline, Cost Monitor, Configuration, Audit Center, Admin (Users/Workspaces).
  - [x] **AC-29:** Every view has real API calls, loading skeleton, empty state with CTA, recoverable error state; no mocked/fake data.
    - *Verification Test:* `tests/nexus/test_control_center.py` + UI audit
  - [x] **AC-30:** Responsive 375/768/1440, WCAG AA contrast/focus-visible, no horizontal scroll; XSS-safe rendering (no unescaped user content in innerHTML); CSP compatible.
    - *Verification Test:* `tests/nexus/test_control_center.py::test_static_assets_and_xss_safety` + browser/visual verification
  - [x] **AC-31:** End-to-end flow via HTTP: login → create agent → edit harness → run forge → promote/rollback → run benchmark → add/search memory → run mesh → view security/audit/timeline/cost → export agent.
    - *Verification Test:* `tests/nexus/test_e2e_api.py`

### Feature 14: Hybrid Deployment
- **REQ-14:** Local mode operates with no cloud credentials, Docker, Node or network. Hybrid adds optional authenticated/encrypted remote worker protocol, selective sync honoring classification (`public`/`internal`/`confidential`/`secret`), temporary credentials and recovery/backup.
  - [x] **AC-32:** Local init/serve/forge/benchmark works offline with zero cloud/Docker dependencies.
    - *Verification Test:* `tests/nexus/test_e2e_api.py` + `test_cli.py`
  - [x] **AC-33:** Remote worker rejects unsigned/bad-HMAC/expired jobs, requires TLS for remote transport, never auto-syncs confidential/secret data, issues short-lived credentials, and completes a signed local-loopback job test.
    - *Verification Test:* `tests/nexus/test_hybrid_deploy.py`
  - [x] **AC-34:** Backup/restore/restart recovery preserves workspace/audit integrity and detects tampering.
    - *Verification Test:* `tests/nexus/test_recovery.py`

### Feature 15: Legal, SBOM & Supply Chain
- **REQ-15:** Preserve LICENSE/copyrights/third-party notices; generate `THIRD_PARTY_NOTICES.md`, `THIRD_PARTY_COMPONENTS.csv`, `LICENSE_COMPATIBILITY_MATRIX.md`, `UPSTREAM_ORIGIN_REGISTER.md`, `DATASET_LICENSES.md`, `MODEL_LICENSES.md`, SPDX and CycloneDX SBOM; enforce WorkBuddy restriction and block unknown/incompatible deps.
  - [x] **AC-35:** Legal files and SBOMs exist, parse as valid JSON, cover bundled components/dependencies, and licensing tests pass.
    - *Verification Test:* `tests/nexus/test_scanner_licensing.py::test_legal_documents_and_sbom_exist_and_parse`
  - [x] **AC-36:** WorkBuddy-Bench is flagged as restricted (EU territorial limitation), not enabled by default and not bootstrapped by Nexus init.
    - *Verification Test:* `tests/nexus/test_scanner_licensing.py::test_license_allowlist_and_workbuddy_restriction`

### Feature 16: Quality Gates
- **REQ-16:** Zero placeholders/TODOs in production code; ruff clean; all upstream + Nexus tests pass on Python 3.12; security audit 0 CRITICAL/0 HIGH open; README updated; `.factory` state updated.
  - [x] **AC-37:** `python3.12 -m pytest -q` passes all tests; `ruff check` clean; `python scripts/check_provenance.py` passes.
    - *Verification Test:* CI command record in `.factory/ITERATION_LOG.md`
  - [x] **AC-38:** Property-based tests, performance budget test, recovery test, adversarial security test and licensing test all pass.
    - *Verification Test:* `tests/nexus/test_properties.py`, `test_performance.py`, `test_recovery.py`, `test_security_policy.py`, `test_scanner_licensing.py`
  - [x] **AC-39:** `.factory/SECURITY_AUDIT.md` shows 0 OPEN CRITICAL and 0 OPEN HIGH; `LICENSE_AUDIT.md` and `TEST_STRATEGY.md` complete.
    - *Verification Test:* `tests/nexus/test_quality_gates.py`
  - [x] **AC-40:** README documents setup, env vars, local/hybrid run, Control Center, security defaults, upstream preservation and licensing.
    - *Verification Test:* `tests/nexus/test_quality_gates.py::test_readme_quickstart`

---

## 4. UI/UX & AESTHETIC CONTRACT (`@ui-artisan` Gate)

- **Visual Direction:** "Mission Control editorial" — deep graphite surfaces, warm amber/copper accent + cyan telemetry, crisp monospace data labels, generous whitespace, subtle elevation, no generic purple-gradient AI slop.
- **Design Tokens (CSS Variables):**
  - Background Primary / Surface / Elevated: `#0b0e13` / `#121722` / `#18202e`
  - Border Subtle / Strong: `#263043` / `#3a4861`
  - Text Primary / Secondary / Muted: `#f4f1ea` / `#b9c2d0` / `#7f8a9b`
  - Accent Primary / Hover / Foreground: `#f2a65a` / `#ffbf7d` / `#1b1206`
  - Telemetry Accent: `#5fd4c4`
  - Semantic Success / Warning / Danger: `#54d18a` / `#f2c14e` / `#ec6a6a`
  - Typography (Display / Body / Mono): `ui-sans-serif, "Avenir Next", "Segoe UI", system-ui, sans-serif` / same / `ui-monospace, "JetBrains Mono", "SFMono-Regular", Consolas, monospace`
  - Spacing scale: 4px multiples; radii 6/10/14px.
- **Mandatory UI States (100% de vistas con datos):**
  - [ ] **Loading State:** structural skeleton cards/rows with `aria-busy="true"` (no blank screens/generic spinners).
  - [ ] **Empty State:** icon/SVG + clear message + primary CTA to create the first resource.
  - [ ] **Error State:** recoverable banner/card with Retry button and safe error detail (no stack traces).
- **Responsiveness & Accessibility:**
  - [ ] Functional layout without horizontal scroll at `375px`, `768px`, `1440px`.
  - [ ] WCAG AA contrast (`>=4.5:1` body text), full keyboard navigation, visible `focus-visible`, semantic landmarks/labels, `aria-live` for async status.

---

## 5. EDGE CASES & ERROR HANDLING MATRIX

| Scenario | Trigger | Expected System Behavior | HTTP Status |
| :--- | :--- | :--- | :--- |
| Malformed JSON / wrong types | Invalid body or field types | Structured field errors, no trace | `400` / `422` |
| Unauthenticated request | No/invalid session or token | JSON error / redirect to login UI | `401` |
| Expired session/token | Time past expiry | Session rejected, cookie cleared | `401` |
| Missing/invalid CSRF | Cookie auth mutation without/with bad token | Rejected, audit logged | `403` |
| Cross-workspace IDOR | User A requests workspace B resource ID | Not found, no existence leak | `404` |
| Role escalation | viewer tries mutate/admin action | Forbidden, audit logged | `403` |
| HIGH-risk action by agent | Agent requests network/plugin/prod change | Pending approval, not executed; self-approval rejected | `202` / `403` |
| CRITICAL action | Agent tries secret escalation/audit disable | Always denied, audit logged | `403` |
| Rate limit exceeded | Over limit on login/API | `429` + `Retry-After` | `429` |
| Payload too large | Body > 1 MiB | Rejected before parse | `413` |
| Path traversal / symlink | Harness/file tool targets outside jail | Rejected strictly | `400` / tool error |
| SSRF attempt | URL targets private/metadata IP or redirect | Rejected by URL policy | `400` / tool error |
| Sandbox timeout/OOM | Script exceeds limits | Process group killed, controlled error | execution failed |
| Model provider down | Timeout/5xx/connection error | Fallback provider, circuit breaker opens; if none clear error | `502` / execution failed |
| DB locked/busy | Concurrent writes | SQLite WAL busy timeout + retry; controlled 503 if exhausted | `503` |
| Audit tampering | Row modified/deleted/chain broken | Verification fails, diagnostics reports tamper | diagnostics alarm |
| Unknown/blocked license | Plugin/dep manifest incompatible | Registration/install rejected | `400` |
| WorkBuddy opt-in absent | Request WorkBuddy benchmark | Blocked with EU license warning | `403` |
