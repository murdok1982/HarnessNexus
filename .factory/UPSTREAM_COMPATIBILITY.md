# UPSTREAM COMPATIBILITY PLAN

- **Upstream remote:** `origin = https://github.com/google-research/harness2` (never pushed/modified)
- **Baseline commit:** `6868817518876de8fd170c6a8354daca273b6191`
- **Working branch:** `feature/harness-nexus`
- **Strategy:** additive layer first; minimal documented changes to inherited files only where security/packaging requires it.

## 1. Inherited File Change Protocol

Before modifying any inherited file, record:
1. Function and origin.
2. License/copyright (preserve headers).
3. Current behavior.
4. Planned modification.
5. Impact on future upstream updates.
6. Regression tests.

Every inherited-file modification must be listed in the table below and in `docs/legal/UPSTREAM_ORIGIN_REGISTER.md`.

## 2. Planned Inherited-File Modifications

| File | Origin | Current behavior | Planned change | Upstream impact | Regression tests |
|---|---|---|---|---|---|
| `pyproject.toml` | Harness² | `name=harness2`, version 0.1.0, upstream scripts/deps/ruff | Rename dist to `harness-nexus`, version 0.2.0, add `harness-nexus` script, package data, optional test extra; keep upstream scripts/deps/ruff. | Low: metadata merge conflict only. | `test_upstream_regression.py`, `test_env_example.py` |
| `MANIFEST.in` | Harness² | Includes upstream files | Add Nexus web assets/legal docs if needed for sdist/wheel. | Low. | `test_upstream_regression.py` |
| `.env.example` | Harness² | Vertex/benchmark settings | Append commented Nexus local-first settings section; existing lines untouched. | Low. | `test_env_example.py` |
| `.gitignore` | Harness² | Ignores .env, runs, deps | Add `.nexus/` local state dir. | Low. | `test_upstream_regression.py` |
| `README.md` | Harness² | Harness² documentation | Prepend HARNESS NEXUS product/quickstart/security/hybrid/licensing section; preserve upstream documentation verbatim below a separator. | Low/Medium (doc merge), product intent requires. | `test_quality_gates.py`, `tests/test_env_example.py` |
| `harness2/core/proposer.py` | Harness² | `_claude_cli` always passes `--dangerously-skip-permissions` | Omit the flag by default; include it only when `HARNESS2_ALLOW_UNSANDBOXED_EXECUTION=1` is explicitly set. OpenCode path unchanged. | Medium behavior change (secure default); documented. | `test_upstream_hardening.py`, `test_subprocess_env.py`, `test_proposer_session_errors.py` |
| `harness2/substrate/codex.py` | Harness² | `exec_argv` always includes `--dangerously-bypass-approvals-and-sandbox` and `--dangerously-bypass-hook-trust` | Omit bypass flags by default; restore both only when `HARNESS2_ALLOW_UNSANDBOXED_EXECUTION=1` is explicitly set; remaining flags/order preserved. | Medium behavior change in reference helper; documented. | `test_upstream_hardening.py`, upstream env/subprocess tests |

No other upstream source/test file is modified. `third_party/**` remains byte-identical so `scripts/check_provenance.py` continues to pass (47 checksums). Vendored benchmark runners are documented as upstream opt-in components, not used by Nexus default flows. `.env.example` upstream lines remain byte-identical; only a commented `HARNESS_NEXUS_*` section was appended (variable names aligned with `NexusConfig.from_env`). The inherited unsafe-default bypass flags are additionally documented as upstream opt-in components requiring external isolation when explicitly enabled.

## 3. Preserved Functionality Checklist
- `harness2` CLI (`run_sweep`), `harness2-judge`, `harness2-report`, `harness2-setup`, `harness2-check`, `harness2-demo`, `harness2-bridge` entry points remain.
- Upstream package imports remain `harness2.*`.
- 70 upstream tests pass unchanged.
- `python3 -m harness2.cli.demo --output ... --k 2` succeeds.
- `scripts/check_provenance.py` passes.
- Existing `.env` semantics preserved (shell wins over `.env`); Nexus uses distinct `HARNESS_NEXUS_*` env vars.

## 4. Sync Procedure (Future)
1. `git fetch origin` (read-only).
2. `git switch -c sync/upstream-<date> feature/harness-nexus` then `git merge origin/main` (no force push, no reset/clean).
3. Resolve metadata conflicts in the five inherited files using this register.
4. Run upstream 70 tests, Nexus suite, ruff, provenance check.
5. Regenerate SBOM/legal docs if pins/deps changed.
6. Record divergence updates in `UPSTREAM_ORIGIN_REGISTER.md` and `.factory/ITERATION_LOG.md`.
