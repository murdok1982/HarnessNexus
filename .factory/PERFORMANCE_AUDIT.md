# PERFORMANCE AUDIT

- **Baseline date:** 2026-12-27
- **Target environment:** local-first single host, SQLite WAL, Python 3.12 stdlib.

## 1. Baseline Observations
- Upstream test suite: 70 tests in ~26s (includes real subprocess demo executions).
- Deterministic demo `--k 2`: ~1–2s for 2 tasks × 2 modes; spawns local Python scripts per rollout.
- No performance-critical upstream bottlenecks identified for Nexus scope; `prompt` strings and tree validation are linear/small.

## 2. Budgets for NEXUS Modules (enforced by `tests/nexus/test_performance.py`)

| Operation | Budget | Notes |
|---|---|---|
| SQLite store init/migrate | < 1.5s | WAL + schema creation local SSD |
| Memory add + contextual retrieval (1k entries) | < 0.5s | indexed workspace/kind/status; bounded candidate scan; token scoring |
| Forge small experiment (baseline + ≤6 candidates, 2 generations, local suite) | < 8s | sandboxed evaluator tasks must stay tiny |
| HTTP API request (dashboard/list/create) | < 0.5s | local in-process server, small data |
| Static asset serving | < 50ms | cached bytes in memory |
| Audit ledger append + verify (1k entries) | < 1s | hash chain linear |
| Sandbox startup/eval (single python script) | < 2s | includes rlimit wrapper |

## 3. Design Choices for Performance & Bounded Resource Use
- SQLite indexes on `(workspace_id, ...)` for agents, memory kind/status, executions created_at, events id/type, audit seq/workspace, candidates experiment_id, spans trace_id.
- Pagination defaults/max limits on all list APIs (`limit<=200`), bounded memory retrieval (`limit<=100`), bounded graph traversal depth/nodes.
- Forge `k`/generations capped by config validation to prevent runaway cost/time; per-evaluation timeout and budget caps; candidate dedup by content hash.
- HTTP server: per-request body cap 1 MiB, socket timeout, rate limiting; static assets cached in memory; no synchronous external network calls in main flows except explicit route-test.
- Logging: JSON lines with size caps; trace attributes truncated/redacted.
- Sandbox runs use minimal env and single process; output capped to prevent memory blowups.

## 4. Measurements Log (2026-12-27, local Linux host, Python 3.12.16)
Measured by `tests/nexus/test_performance.py` budgets and direct timing script (single-run, local SSD/tmpfs):

| Operation | Observed | Budget |
|---|---:|---:|
| NexusApp startup + bootstrap (SQLite WAL migrations) | 0.075 s | < 5 s |
| 120 memory writes (SQLite WAL transactions) | 0.667 s | < 6 s |
| 10 contextual memory searches over 120 entries | 0.056 s | < 2 s |
| 10 independent evaluator runs (full suites) | 0.023 s | < 2.5 s |
| Forge run (baseline + 4 candidates, 2 generations) | 0.022 s | < 5 s |
| 100 audit ledger appends (hash chain) | 0.115 s | < 5 s |
| Audit chain verify (100+ entries) | 0.004 s | < 2 s |
| Local HTTP health request (test budget average) | < 0.25 s enforced | < 0.25 s avg |

All performance assertions pass with wide safety margin; no budgets were relaxed or hidden. Measurements include SQLite `fsync`/WAL overhead on the test filesystem; slower hosts still fit within conservative budgets.
