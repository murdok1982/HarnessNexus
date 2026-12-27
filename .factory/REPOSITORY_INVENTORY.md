# REPOSITORY INVENTORY

- **Baseline commit:** `6868817518876de8fd170c6a8354daca273b6191`
- **Inventory date:** 2026-12-27
- **Classification legend:** `UPSTREAM` = inherited from Harness²; `VENDOR` = bundled derived third-party; `NEXUS` = created in this transformation.

## 1. Top Level

| Path | Class | Notes |
|---|---|---|
| `LICENSE` | UPSTREAM | Apache-2.0, Google LLC, preserved verbatim. |
| `README.md` | UPSTREAM | Updated by Nexus with a clearly marked Nexus section; upstream content kept. |
| `CONTRIBUTING.md` | UPSTREAM | Preserved. |
| `pyproject.toml` | UPSTREAM→NEXUS | Extended for `harness-nexus` entry point, package data and version; upstream scripts preserved. |
| `MANIFEST.in` | UPSTREAM→NEXUS | Extended to include Nexus web assets/legal docs if shipped. |
| `.env.example` | UPSTREAM→NEXUS | Upstream settings preserved; Nexus local-first settings appended. |
| `.gitignore` | UPSTREAM→NEXUS | Adds `.nexus/` local state; `/runs/` preserved. |
| `docs/` | UPSTREAM→NEXUS | `SETUP.md`, `BENCHMARKS.md`, `EXPERIMENTS.md` preserved; Nexus docs added. |
| `assets/` | UPSTREAM | Unchanged media. |
| `dependencies/` | UPSTREAM | Pins, README, asset hashes; downloaded checkouts ignored by git. |
| `scripts/` | UPSTREAM→NEXUS | Upstream scripts untouched; Nexus adds SBOM/license/security scripts if needed. |
| `third_party/` | VENDOR | Runner overlays, patches, license copies, provenance. Not modified unless explicitly recorded. |
| `tests/` | UPSTREAM→NEXUS | 16 upstream test modules preserved; new `tests/nexus/` added. |
| `.factory/` | NEXUS | SDD state, audits, threat model, ADRs, logs. |

## 2. `harness2/` Python Package

| File | Class | Purpose | Baseline LOC |
|---|---|---|---|
| `__init__.py` | UPSTREAM | package marker/version hooks | small |
| `config.py` | UPSTREAM | env/dotenv, pins, model config, env scrubbing | 247 |
| `demo.py` | UPSTREAM | deterministic local DemoAdapter/DemoProposer | 165 |
| `install.py` | UPSTREAM | benchmark setup (clone/patch/overlay/download) | 319 |
| `preflight.py` | UPSTREAM | offline readiness checks | 160 |
| `core/__init__.py` | UPSTREAM | package marker | — |
| `core/spec.py` | UPSTREAM | benchmark/substrate protocols & specs | 277 |
| `core/tree.py` | UPSTREAM | c1..c8 harness surface validation & I/O | 427 |
| `core/context.py` | UPSTREAM | evidence tree builder | 546 |
| `core/prompts.py` | UPSTREAM | proposer/selector/reflection prompt packs | 1163 |
| `core/proposer.py` | UPSTREAM | OpenCode/Claude CLI proposer sessions, cache, audit | 527 |
| `core/recursion.py` | UPSTREAM | parallel/sequential recursion drivers | 589 |
| `core/selection.py` | UPSTREAM | anonymized pool, selector, reflection | 505 |
| `core/schedule.py` | UPSTREAM | namespaces, stream order, tasks/domains/sweeps, resume | 918 |
| `core/library.py` | UPSTREAM | per-domain experience library | 222 |
| `core/judge.py` | UPSTREAM | post-hoc grading wrapper | 171 |
| `core/report.py` | UPSTREAM | summary rendering/warnings | 165 |
| `core/ledger.py` | UPSTREAM | R=4k/P=3k budget ledger | 132 |
| `core/runmark.py` | UPSTREAM | completion/input/harness fingerprints | 177 |
| `substrate/base.py` | UPSTREAM | substrate protocol, Install/RunRequest | 100 |
| `substrate/opencode.py` | UPSTREAM | OpenCode surface/install/trajectory | 397 |
| `substrate/codex.py` | UPSTREAM | Codex surface/install/trajectory + unsafe argv helper | 480 |
| `benchmarks/jobbench.py` | UPSTREAM | JobBench adapter | 1184 |
| `benchmarks/lab.py` | UPSTREAM | LAB adapter | 1025 |
| `benchmarks/workbuddy.py` | UPSTREAM | WorkBuddy-Bench adapter | 1029 |
| `benchmarks/jb_opencode_runner.py` | UPSTREAM | isolated OpenCode runner for JobBench | 347 |
| `benchmarks/tasks.py` | UPSTREAM | dataset task discovery | ~120 |
| `benchmarks/wb_render.py` | UPSTREAM | WorkBuddy document rendering | 577 |
| `cli/run_sweep.py` | UPSTREAM | main refinement CLI | 239 |
| `cli/judge.py` | UPSTREAM | judging CLI | 212 |
| `cli/report.py` | UPSTREAM | reporting CLI | 114 |
| `cli/setup.py` | UPSTREAM | setup CLI | 120 |
| `cli/check.py` | UPSTREAM | preflight CLI | 80 |
| `cli/demo.py` | UPSTREAM | offline demo CLI | 59 |
| `cli/bridge.py` | UPSTREAM | LiteLLM Responses bridge | 108 |
| `cli/_common.py` | UPSTREAM | shared CLI adapter/namespace helpers | 144 |

## 3. Baseline Tests (all UPSTREAM, preserved)

`tests/test_baseline_judge.py`, `test_env_example.py`, `test_jobbench_killed_rollout.py`,
`test_jobbench_rollout_isolation.py`, `test_jobbench_worker_failure.py`,
`test_lab_judge_patch.py`, `test_lab_nested_deliverables.py`,
`test_proposer_failures.py`, `test_proposer_session_errors.py`,
`test_requested_mode_resume.py`, `test_runner_seed.py`, `test_stage_retry.py`,
`test_subprocess_env.py`, `test_task_input_identity.py`, `test_workflow.py`
plus fixtures under `tests/fixtures/`.

## 4. Planned NEXUS Additions (created in later phases)

| Module | Purpose |
|---|---|
| `harness2/nexus/config.py` | Local-first Nexus configuration and safe defaults. |
| `harness2/nexus/validation.py` | Strict stdlib schema/input validation. |
| `harness2/nexus/errors.py` | Typed error hierarchy and safe error envelopes. |
| `harness2/nexus/storage.py` | SQLite WAL store, migrations, workspace scoping, transactions. |
| `harness2/nexus/audit.py` | Append-only hash-chained audit ledger + redaction. |
| `harness2/nexus/identity.py` | Users, workspaces, scrypt passwords, sessions, API tokens, RBAC. |
| `harness2/nexus/events.py` | Event bus, persisted events, subscriptions. |
| `harness2/nexus/workflows.py` | DAG workflow engine, task manager, execution registry. |
| `harness2/nexus/harness.py` | Nexus harness surface, templates, safe I/O, validation. |
| `harness2/nexus/agents.py` | Agent Factory, versioning, export/import. |
| `harness2/nexus/evaluators.py` | Independent local evaluators, adversarial & regression suites. |
| `harness2/nexus/forge.py` | Recursive Forge: mutations, beam/parallel/sequential search, Pareto, ablation, regression, rollback, Bayesian optimizer. |
| `harness2/nexus/benchmarks.py` | Benchmark Lab manager, reports, comparisons. |
| `harness2/nexus/memory.py` | Typed memory intelligence, graph, TTL, provenance, contradictions. |
| `harness2/nexus/security/` | Policy engine, sandbox, secret manager, scanner, threat detection. |
| `harness2/nexus/mesh.py` | Multi-agent mesh, delegation permissions, budgets, cycle/deadlock prevention. |
| `harness2/nexus/router.py` | Model Router adapters (Ollama, llama.cpp, OpenAI-compatible), routing/fallback/circuit/cache/budget. |
| `harness2/nexus/tools.py` | Tool/plugin/skill registry, permissions, MCP stdio client. |
| `harness2/nexus/observability.py` | Structured JSON logs, traces/spans, metrics, timeline, costs, diagnostics. |
| `harness2/nexus/deploy.py` | Hybrid local/remote deployment, classification sync, HMAC/TLS worker protocol. |
| `harness2/nexus/server.py` | HTTP Control Center API, auth/CSRF/CSP/rate limiting, static serving. |
| `harness2/nexus/web/` | Self-contained responsive Control Center SPA (HTML/CSS/JS, no npm). |
| `harness2/nexus/cli.py` | `harness-nexus` CLI. |
| `tests/nexus/` | Comprehensive Nexus test suite. |
| `docs/legal/`, `sbom/` | Legal registers, license compatibility, SPDX & CycloneDX SBOM. |
