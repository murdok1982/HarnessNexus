# UPSTREAM MAP — Harness² → HARNESS NEXUS

## 1. Identity

| Field | Value |
|---|---|
| Upstream project | Harness² — Recursive Agent Harnessing for an Open World (Google Research) |
| Upstream repository | `https://github.com/google-research/harness2` |
| Upstream remote name | `origin` (preserved, never pushed/modified) |
| Baseline commit | `6868817518876de8fd170c6a8354daca273b6191` |
| Baseline date | 2026-11-01 |
| Upstream license | Apache-2.0 (plus third-party licenses in `third_party/` and benchmark/data licenses) |
| Local product | HARNESS NEXUS — Autonomous Agent Engineering & Evolution Platform |
| Local branch | `feature/harness-nexus` |
| Product strategy | Independent product evolved additively from the clone |

## 2. File Ownership Map

### 2.1 Files intentionally preserved unchanged (UPSTREAM)

- `LICENSE`, `CONTRIBUTING.md`, `assets/*`
- `harness2/core/*` (except security-opt-in hardening in `proposer.py`, documented)
- `harness2/benchmarks/*`, `harness2/cli/*`, `harness2/install.py`, `harness2/preflight.py`, `harness2/demo.py`, `harness2/config.py`
- `harness2/substrate/opencode.py`, `harness2/substrate/base.py`
- `third_party/**` (vendor; unless a documented security patch is applied and provenance updated)
- `dependencies/{PINNED.md,README.md,ASSETS.json}`
- `docs/{SETUP,BENCHMARKS,EXPERIMENTS}.md`
- all existing tests under `tests/*.py` and fixtures

### 2.2 Files minimally extended (UPSTREAM→NEXUS)

| File | Change | Justification | Upstream conflict risk |
|---|---|---|---|
| `pyproject.toml` | Version `0.2.0`, description, new `harness-nexus` script, package data, test extras; existing scripts/deps/ruff config kept. | Expose Nexus CLI and package web/legal assets. | Low (merge conflict only in metadata lines). |
| `MANIFEST.in` | Include Nexus web assets and legal files. | Source/wheel completeness. | Low. |
| `.env.example` | Append commented Nexus local-first settings. | Discoverability without changing upstream behavior. | Low. |
| `.gitignore` | Add `.nexus/`, `sbom` output caches only if generated locally. | Avoid committing local state/secrets. | Low. |
| `README.md` | Add HARNESS NEXUS overview + quickstart above/below preserved upstream docs. | Product documentation. | Medium (README edits); keep upstream sections intact. |
| `harness2/core/proposer.py` | Guard `--dangerously-skip-permissions` behind explicit opt-in env; safe default. | Security hardening: never disable approvals by default. | Medium; behavior change documented, regression tests added. |
| `harness2/substrate/codex.py` | Guard sandbox/hook bypass flags behind explicit opt-in env; safe default. | Security hardening. | Medium; `exec_argv` reference helper only. |
| `harness2/__init__.py` | Add `__version__`/Nexus version metadata only if needed. | Packaging/identity. | Low. |

### 2.3 New NEXUS-owned files

Everything under `harness2/nexus/`, `tests/nexus/`, `.factory/`, `docs/legal/`, `docs/nexus/`, `sbom/`, `THIRD_PARTY_NOTICES.md`, `scripts/generate_sbom.py` (new), new test/legal scripts. These have no upstream counterpart and never conflict semantically with upstream.

## 3. Dependency & License Register

| Component | Origin | Pin / Version | License | Integration |
|---|---|---|---|---|
| Harness² core | google-research/harness2 | `6868817…` | Apache-2.0 | Base platform (this clone). |
| job-bench-eval | Job-Bench/job-bench-eval | `fa03a17f…` | Apache-2.0 | Vendored derived runners + setup clone. |
| harvey-labs | harveyai/harvey-labs | `b58a28ae…` | MIT | Vendored derived runners + setup clone. |
| workbuddy-bench | Tencent/workbuddy-bench | `b516950b…` | Custom Tencent (EU territorial restriction) | Vendored derived runners/configs; **not** enabled by Nexus defaults; opt-in benchmark only. |
| opencode | anomalyco/opencode | `23fb5e05…` | MIT | Runtime dependency for upstream benchmark executor. |
| Python runtime | CPython | >=3.12,<3.14 | PSF-2.0 | Runtime. |
| Optional `[render]` | openpyxl, python-pptx | >=3.1,<4 / >=1,<2 | MIT / MIT | Upstream WorkBuddy rendering only. |
| Optional `[bridge]` | litellm, fastapi, google-auth | 1.95.0 / 0.139.2 / 2.56.3 | MIT / MIT / Apache-2.0 | Upstream Codex bridge only. |
| Nexus runtime | Python stdlib only | 3.12+ | PSF-2.0 | Zero-dependency local-first platform. |
| Test extras | pytest, hypothesis | dev | MIT / MPL-2.0 | CI/test only. |

## 4. Upstream Synchronization Strategy

1. **Remote preserved:** `origin` stays `https://github.com/google-research/harness2`; upstream changes can be fetched locally (`git fetch origin`) without merging in this task.
2. **Additive namespacing:** Nexus code lives in `harness2/nexus/`, new tests in `tests/nexus/`, new docs in `docs/nexus/` + `.factory/`. Upstream modules are not rewritten.
3. **Minimal-touch list:** only the files in §2.2 diverge; each has a documented rationale and regression tests.
4. **Sync procedure (future):** create a maintenance branch from `origin/main`, rebase/merge into `feature/harness-nexus` (never force push), resolve the small metadata conflicts, run upstream test suite + Nexus suite, verify `scripts/check_provenance.py`, refresh SBOM/legal registers if dependency pins changed.
5. **Divergence log:** `.factory/UPSTREAM_COMPATIBILITY.md` and `UPSTREAM_ORIGIN_REGISTER.md` list every modified inherited file.
6. **No destructive sync:** never reset/clean/delete branches; downloaded dependencies stay untracked under `dependencies/`.

## 5. Benchmarks / Datasets / Models

- Benchmarks and datasets are **not redistributed**; setup downloads them from upstream at pinned revisions. Dataset licenses remain with their upstream owners (see `docs/legal/DATASET_LICENSES.md`).
- Model providers are user-configured; no model weights are redistributed. See `docs/legal/MODEL_LICENSES.md`.
- WorkBuddy-Bench license contains `WorkBuddy Bench IS NOT INTENDED FOR USE WITHIN THE EUROPEAN UNION`; Nexus does not bundle or auto-enable it and displays the restriction in legal docs and scanner policy.
