# BASELINE TESTS REPORT

- **Baseline commit:** `6868817518876de8fd170c6a8354daca273b6191`
- **Execution date:** 2026-12-27
- **Host:** Linux, default `python3` = CPython 3.14.11 (project metadata targets 3.12–3.13)
- **Test runner:** pytest 8.3.4 (system environment)
- **Python 3.12.16** also available; isolated test venv created at `/tmp/opencode/nexus-venv` (pytest 9.2.0 + hypothesis 6.179.0) for Nexus verification.

## 1. Commands & Results

| # | Command | Exit | Result |
|---|---|---|---|
| 1 | `python3 -m pytest -q` | 0 | **70 passed**, 1 warning (pytest-asyncio loop-scope deprecation from host plugin), 26.26s |
| 2 | `python3 -m harness2.cli.demo --output /tmp/opencode/harness2-demo --k 2` | 0 | **2 tasks ok, 0 failed**; deterministic parallel+sequential recursion produced `demo.json` |
| 3 | `python3 scripts/check_provenance.py` | 0 | **PASS: 47 release asset checksums** |
| 4 | `ruff check harness2 scripts tests` | 0 | **All checks passed!** |
| 5 | `git status --porcelain` before work | 0 | clean (no local modifications) |

## 2. Test Coverage Map (baseline)

| Test module | Scope | Status |
|---|---|---|
| `test_workflow.py` | End-to-end local recursion, isolation, resume, failure handling, library | PASS |
| `test_proposer_failures.py` | Outage → partial → healthy resume, stage scoping | PASS |
| `test_proposer_session_errors.py` | Proposer session parsing/errors | PASS |
| `test_stage_retry.py` | Stage retry/fallback semantics | PASS |
| `test_requested_mode_resume.py` | Requested-mode resume validity | PASS |
| `test_runner_seed.py` | Seeded stream order | PASS |
| `test_task_input_identity.py` | Task input fingerprints / cache invalidation | PASS |
| `test_subprocess_env.py` | Secret env scrubbing across launchers; demo env | PASS |
| `test_jobbench_killed_rollout.py`, `test_jobbench_rollout_isolation.py`, `test_jobbench_worker_failure.py` | JobBench rollout isolation/failure | PASS |
| `test_baseline_judge.py` | Judge grading rules | PASS |
| `test_lab_judge_patch.py`, `test_lab_nested_deliverables.py` | LAB judge patch/deliverables | PASS |
| `test_env_example.py` | `.env.example` consistency | PASS |

## 3. Preexisting Issues / Warnings

- Pytest warning from third-party `pytest_asyncio` plugin in host Python 3.14 environment (not part of repository).
- No preexisting failing tests. No tests were disabled, skipped or modified to make baseline pass.
- No dedicated tests existed for `tree.py`, config parsing, security/static analysis, licensing, SBOM, property-based behavior, performance, recovery of Nexus components (none existed yet).

## 4. Baseline Gaps to Address in NEXUS

- Unit/integration/contract tests for all new Nexus modules.
- Security & adversarial tests: path traversal, symlink, TOCTOU, command injection, SSRF, prompt injection, XSS/CSRF, auth/RBAC/IDOR, rate limits, secret redaction/encryption, audit tamper detection.
- Property-based tests (Hypothesis) for tree validation, URL/path validation, Pareto/optimizer invariants, memory retrieval.
- Contract tests for Model Router adapters (Ollama/llama.cpp/OpenAI-compatible against local fake HTTP server), MCP stdio client.
- Performance tests (memory/forge/server latency budgets) and recovery tests (SQLite WAL crash/reopen, audit chain, rollback, circuit breaker).
- Licensing tests (license files, notices, SBOM schema, WorkBuddy EU restriction flag, no incompatible dependencies).
- Regression test proving all 70 upstream tests still pass at the end and `harness2-demo` still works.
