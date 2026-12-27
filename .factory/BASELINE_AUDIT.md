# BASELINE AUDIT — Harness² clone → HARNESS NEXUS

- **Date:** 2026-12-27
- **Auditor:** Principal Orchestrator / `@architect`
- **Repository:** local clone at repository root (upstream `https://github.com/google-research/harness2`)
- **Baseline commit:** `6868817518876de8fd170c6a8354daca273b6191` (`fix(jobbench): note in the trajectory when a rollout exits non-zero (#122)`)
- **Working branch:** `feature/harness-nexus` (created from clean `main`; no local changes existed before branching)
- **License:** Apache-2.0 (`LICENSE`, 11358 bytes). No top-level `NOTICE` file exists in upstream.

## 1. Executive Summary

Harness² is a compact, well-engineered Python 3.12+ research framework for
**recursive agent harnessing**: it edits an eight-component harness tree
(`systemprompt.md`, `guardrails.md`, `LongTermMemory.md`, tool guidance, skills,
subagents, scripts, plugins) through parallel or sequential
Propose–Probe–Compose loops, selects a final output with a blind selector, judges
it post-hoc, and transfers lessons through a per-domain experience library.

It is **not** a full agent lifecycle platform. It has no database, no
authentication, no multi-workspace isolation, no API/UI, no persistent typed
memory, no multi-agent orchestration, no policy engine, no sandbox manager, no
secret manager, no model router, no SBOM/legal manifests, and no benchmark lab of
its own. Runtime dependencies are intentionally zero (`dependencies = []`), and
the existing test suite (70 tests) and deterministic demo pass offline.

The transformation to **HARNESS NEXUS** must therefore be additive: introduce a
`harness2/nexus/` layer with contracts, persistence, security, evolution, memory,
mesh, router, tools, observability, hybrid deployment and a real Control Center,
without rewriting or deleting the proven upstream core.

## 2. Git & Repository Baseline

| Check | Result |
|---|---|
| `git status --porcelain` before work | clean (no pre-existing local modifications) |
| Branch | `main` → created `feature/harness-nexus` |
| Origin remote | `https://github.com/google-research/harness2` (preserved, never pushed) |
| HEAD | `6868817518876de8fd170c6a8354daca273b6191` |
| Commits in clone | 21 (shallow-history clone, `main` only + dependabot remote branch) |
| Tags | none |
| Stashes | none |
| Upstream tracking | `main...origin/main` |

**Protection decisions:** never modify the remote, never push, never reset/clean,
never delete branches or references, preserve license headers/copyright.

## 3. Repository Inventory (summary)

Detailed inventory: `.factory/REPOSITORY_INVENTORY.md`.

| Area | Files / LOC | Purpose |
|---|---|---|
| `harness2/core/` | 12 modules / ~5.3k LOC | Spec seam, c1..c8 tree validation, evidence context builder, prompts, proposer sessions, parallel/sequential recursion, blind selection, experience library, judge, report, run identity, budget ledger. |
| `harness2/substrate/` | 3 modules / ~1.2k LOC | `OpencodeSubstrate` and `CodexSubstrate`: c1..c8 surface specs, install modes, trajectory rendering, launcher interfaces. |
| `harness2/benchmarks/` | 6 modules / ~5.5k LOC | LAB, JobBench, WorkBuddy-Bench adapters plus task discovery, rendering and OpenCode runner. |
| `harness2/cli/` | 8 modules / ~1.1k LOC | `run_sweep`, `judge`, `report`, `setup`, `check`, `demo`, `bridge`, shared CLI plumbing. |
| `harness2/{config,install,preflight,demo}.py` | 4 modules / ~0.9k LOC | Environment loading, dependency pins, benchmark setup, preflight checks, deterministic demo adapter/proposer. |
| `scripts/` | 7 scripts | Provenance check, setup checks, README rendering, benchmark wrappers, task splitting. |
| `tests/` | 16 test modules / ~2.7k LOC + fixtures | Offline regressions for workflow, isolation, resume, env scrubbing, judge patches, etc. |
| `third_party/` | vendored runners/patches/licenses | Derived benchmark runners + Apache/MIT/custom-Tencent notices. |
| `docs/` | 3 guides | Setup, benchmarks, experiments. |

## 4. Module-by-Module Audit

### 4.1 `harness2/config.py`
- **Purpose:** Load `.env`, resolve environment variables, pins, paths, model IDs, `SCRUB_ENV`, provider key selection, model validation.
- **Dependencies:** stdlib only.
- **Contracts:** `env`, `env_int`, `require`, `validate_models`, `scrub_env`, `provider_keys`, constants (`RUNS`, `DEPENDENCY_PINS`, `DEPENDENCY_ORIGINS`, `CODEX_*`, `LAB_*`, `JB_*`).
- **I/O:** reads `.env` + environment; mutates `os.environ` via `setdefault`; filesystem paths only.
- **Risks:** config evaluates at import time; tests that modify env rely on module reload/patch. No schema for env values beyond `env_int`; URLs not validated. `scrub_env` denylist can miss future secret names (Nexus adds allowlist-based sandbox env).
- **Errors:** `ConfigError` for missing values/invalid int.
- **Debt:** credentials/endpoints global rather than per-workspace; no secret redaction helper; no local-first workspace config.
- **Tests:** covered indirectly by `test_env_example.py`, `test_subprocess_env.py`.
- **Nexus plan:** keep unchanged; add `harness2/nexus/config.py` with explicit `NexusConfig` and per-workspace settings. Document env precedence.
- **Upstream compatibility:** high — no change required.

### 4.2 `harness2/core/tree.py`
- **Purpose:** Generic editable harness surface: path normalization, allowlist, read/write tree, validation (always-on cap, skill frontmatter, subagents, scripts compile, hooks schema, script refs), diff and diversity.
- **Dependencies:** stdlib; `SurfaceSpec` data from substrates.
- **Contracts:** `SurfaceSpec`, `normalize_rel`, `is_allowed`, `read_tree`, `write_tree`, `validate`, `autotrigger`, `diff_summary`, `diversity`.
- **Risks:** `write_tree` deletes allowed files in destination and writes directly without symlink/TOCTOU hardening (safe for trusted run dirs; Nexus must not reuse it on untrusted paths without its safe writer). Paths rejected with `..`/absolute via `normalize_rel`. Python compile check only — no runtime sandboxing.
- **Tests:** extensively exercised indirectly; no dedicated `tests/test_tree.py`.
- **Debt:** surface-specific logic in `tree.py` is shared; hooks allow arbitrary shell commands by design (Nexus must gate hooks/scripts).
- **Nexus plan:** reuse `tree.validate` / `diff_summary` in Agent Factory and Forge with a Nexus surface; wrap writes through `nexus.security.sandbox.safe_write_text`.
- **Upstream compatibility:** high.

### 4.3 `harness2/core/spec.py`
- **Purpose:** Benchmark seam: `BenchSpec`, `BenchPrompts`, `ChannelSpec`, `BenchmarkAdapter`/`SubstrateLike` protocols, channel/model resolution.
- **Risks:** `BenchPrompts` rejects measurement words in visible prompts (anti-leak invariant). `resolve_channel_model` validates provider prefix. Good contracts.
- **Nexus plan:** preserve; adapt Harness² adapters into Nexus Benchmark Lab via optional adapter bridge.

### 4.4 `harness2/core/context.py`
- **Purpose:** Build evidence tree for proposer; strips leak globs, delivers trajectories/deliverables/harness/library/pool, blocks grader verdicts.
- **Risks:** evidence tree written under run dir; hidden-file leak filtering depends on adapter `leak_globs`; `assert_no_grader_verdicts` heuristic. Nexus memory must enforce provenance/taint instead of relying on prompt text.
- **Tests:** covered by workflow/lab/jobbench tests.

### 4.5 `harness2/core/proposer.py`
- **Purpose:** Run model-backed proposer/selector sessions on `opencode` (Bun + local OpenCode checkout) or `claude_cli`, with caching, audit, env scrubbing, temp workspace, harvest.
- **Findings:** invokes Claude CLI with `--dangerously-skip-permissions` unconditionally (`proposer.py:207`); OpenCode env denies external directory but runs tools with model-provided permissions; tmp dirs cleaned. Cache key uses SHA1 fingerprint; audit written before returning.
- **Nexus plan:** preserve upstream benchmark path; guard the unsafe Claude flag with explicit opt-in env (default safe) and document; Nexus never uses CLI proposer for autonomous actions — Forge uses registered model router + sandboxed evaluator.

### 4.6 `harness2/core/recursion.py`, `schedule.py`, `selection.py`, `library.py`, `judge.py`, `report.py`, `ledger.py`, `runmark.py`
- **Purpose:** Parallel (`agg`) and sequential (`seq`) recursion scheduling, budget identity `R=4k`, `P=3k`, blind selection, per-domain experience library, post-hoc judging, reporting, completion/input fingerprints, atomic locked summaries, resume.
- **Risks:** run directories and summaries use filesystem with `fcntl` locks; `schedule` concurrency safe within POSIX; no DB; selection/judge separation is good but selector is a model that sees anonymized artifacts only.
- **Debt:** library is per-run files, no typed memory or TTL/contradiction; no regression gate; no rollback; no Pareto optimization (selection is model-chosen single winner); no sponsor independent security evaluator.
- **Nexus plan:** keep untouched; Nexus Forge builds richer reproducible/auditable evolution with independent evaluators, Pareto selection, regression/rollback, and optional bridge to these adapters.

### 4.7 `harness2/substrate/opencode.py`, `codex.py`, `base.py`
- **Purpose:** Install harness trees into OpenCode/Codex layouts, render trajectories, run launchers.
- **Findings:** `CodexSubstrate.exec_argv` hardcodes `--dangerously-bypass-approvals-and-sandbox` and `--dangerously-bypass-hook-trust` (`codex.py:166-167`). Docs disclose Codex sandbox disabled and network unrestricted. `exec_env` scrubs secrets correctly.
- **Nexus plan:** gate dangerous flags behind explicit `HARNESS2_ALLOW_UNSANDBOXED_EXECUTION=1` opt-in with safe default; add regression test; document benchmark risk. Nexus sandbox is independent.

### 4.8 `harness2/benchmarks/*`
- **Purpose:** Adapters for LAB, JobBench (job-bench-eval), WorkBuddy-Bench (subsets office/web/code), task discovery, grading patch application, rendering.
- **Risks:** benchmark datasets/rubrics are public; docs warn executors can retrieve answers online. Setup downloads and patches upstream repos; provenance hashes enforced. WorkBuddy license has EU territorial restriction.
- **Debt:** no offline built-in benchmark suite; depends on network/model credentials for real runs.
- **Nexus plan:** keep; add Benchmark Lab with reproducible local deterministic suite, adversarial/regression suites and reports; never auto-download WorkBuddy.

### 4.9 `harness2/cli/*`, `install.py`, `preflight.py`, `demo.py`
- **Purpose:** CLI entry points, benchmark setup/checks, local deterministic demo adapter.
- **Findings:** `DemoAdapter.execute` runs harness-provided Python script with `subprocess.run` (argv list, `env=config.scrub_env()`, timeout 10s) — no filesystem/network sandbox. Acceptable for local demo but not a security boundary. `harness2-setup` downloads pinned checkouts / datasets; setup validates SHA256SUMS for WorkBuddy.
- **Nexus plan:** add `harness-nexus` CLI alongside preserved `harness2*` entry points.

### 4.10 `third_party/`
- **Purpose:** Vendored derived runners for JobBench/LAB/WorkBuddy + compatibility patches + license notices; hashes in `dependencies/ASSETS.json` verified by `scripts/check_provenance.py`.
- **Findings:** Codex/OpenCode runner scripts hardcode sandbox/permission bypass flags for benchmark runs (`jb_runner/run_benchmark_codex_cli_adapt.sh:336-337`, `lab_runner/adapt_runs_cx/run_codex_lab.py:298-300`, `wb_runner/agents/codex_agent.py:179-181`, `wb_runner/agents/oc_agent.py:226-232`).
- **License:** JobBench Apache-2.0; Harvey LAB MIT; OpenCode MIT; WorkBuddy-Bench custom Tencent license **not intended for use within the European Union** — blocks bundling derived WorkBuddy code as a default Nexus capability; must stay opt-in/install-time and clearly flagged.
- **Nexus plan:** do not bundle WorkBuddy assets into Nexus default flows; harden defaults in first-party paths and document vendor opt-in; generate SBOM and legal files; preserve provenance (update hashes only if a vendored file is intentionally changed and documented in `UPSTREAM_ORIGIN_REGISTER.md`).

## 5. Baseline Verification Evidence

Run on 2026-12-27 in the local clone (system Python 3.14.11 with pytest 8.3.4; package targets 3.12–3.13, a Python 3.12.16 venv in `/tmp/opencode/nexus-venv` was also validated for Nexus tests):

| Command | Result |
|---|---|
| `python3 -m pytest -q` | **70 passed**, 1 warning, 26.3s |
| `python3 -m harness2.cli.demo --output /tmp/opencode/harness2-demo --k 2` | **2/2 tasks ok**, 0 failed |
| `python3 scripts/check_provenance.py` | **PASS: 47 release asset checksums** |
| `ruff check harness2 scripts tests` | **All checks passed** |

Preexisting warnings: `pytest_asyncio` deprecation about unset `asyncio_default_fixture_loop_scope` (test-environment plugin, not repository code).

## 6. Real Issues Identified

1. **Unsafe executor defaults (security):** Claude CLI proposer uses `--dangerously-skip-permissions`; Codex substrate and vendored runners bypass approvals/sandbox/hook trust by default. Upstream docs disclose this. Nexus must never inherit these defaults.
2. **Unrestricted network in benchmark execution (documented upstream risk):** public rubrics are accessible; docs require external egress restrictions. Nexus Security Guardian must provide deny-by-default tools/HTTP allowlist and explicit approvals.
3. **No local application/API/UI:** there is no Control Center, no auth, no multi-workspace, no RBAC, no persistence beyond JSON/files, no audit ledger.
4. **No typed memory:** per-domain harness library exists, but no episodic/semantic/procedural/strategic/negative memory, confidence, TTL, contradiction detection, provenance graph.
5. **No model router:** model access is scattered across OpenCode/Claude/LiteLLM/Vertex configs; no Ollama/llama.cpp/OpenAI-compatible independent adapters, routing/fallback/circuit breakers/budgets/cache.
6. **No tool/plugin/MCP ecosystem:** skills/scripts exist in harness trees but no capability registry, provenance validation, permission manager or MCP client.
7. **No security policy engine/sandbox manager/secret manager/audit ledger:** `scrub_env` is a denylist, run dirs are trusted paths, no approvals, no encrypted secrets, no tamper-evident audit.
8. **No observability:** print-based logs; no structured logs, traces, metrics, cost monitor, diagnostics endpoints.
9. **No SBOM or complete third-party legal register:** only `dependencies/ASSETS.json` hashes and third-party license copies; no SPDX/CycloneDX SBOM, no license compatibility matrix, no dataset/model license register; no top-level `NOTICE` despite Apache-2.0 best practice.
10. **Python version mismatch in environment:** project declares `>=3.12,<3.14` while host default is 3.14; tests still pass but release CI should use 3.12/3.13.
11. **No hybrid deployment:** local benchmark execution only; no encrypted worker protocol, selective sync, classification, temporary credentials.
12. **Test gaps:** no dedicated tests for `tree.py`, config env parsing, static security, licensing, recovery/performance/property-based testing.

## 7. Compatibility & Non-Destructive Plan

- Keep all upstream modules, tests, CLIs and third-party provenance intact.
- Add new functionality under `harness2/nexus/`, with a new `harness-nexus` console entry point and static web assets.
- Any change to inherited files must be minimal, justified, recorded in `UPSTREAM_COMPATIBILITY.md` and `UPSTREAM_ORIGIN_REGISTER.md`, and covered by regression tests.
- Git operations limited to local commits on `feature/harness-nexus`; no push, no remote changes, no reset/clean.
