# HARNESS NEXUS — Autonomous Agent Engineering & Evolution Platform

HARNESS NEXUS is an **additive, local-first platform** evolved on top of the preserved
[Harness²](https://github.com/google-research/harness2) research codebase. It turns
agent harness design into a measurable engineering loop: build agents, edit their
c1–c8 harness surface, evolve them with the Recursive Forge under an independent
evaluator and a mandatory security constraint, inspect memory/mesh/benchmarks,
route local or OpenAI-compatible models, and execute untrusted helpers inside a
sandbox — all from a zero-dependency Python runtime and a Mission Control web UI.

- **Zero mandatory runtime dependencies:** Python 3.12–3.13 standard library only
  (SQLite WAL + `ThreadingHTTPServer` + static ES-module SPA).
- **Local-first and offline-capable:** no cloud credentials, Docker, Node/npm,
  external CDN or network access are required for local mode or the test suite.
- **Security by default:** risk matrix LOW/MEDIUM/HIGH/CRITICAL, agents cannot
  self-authorize, HIGH requires external human approval, CRITICAL is hard-denied,
  encrypted secrets, SSRF-safe networking, sandboxed execution and a tamper-evident
  hash-chained audit ledger.
- **Upstream preserved:** Harness² modules, CLIs, 70 upstream tests, provenance
  checksums and Apache-2.0 licensing remain intact (see the upstream section below).

## Quickstart (local mode)

Requirements: Python 3.12+ and SQLite (bundled with CPython). No Node, Docker or
cloud account is needed. Optional test extras are `pytest`, `hypothesis`, `ruff`.

```bash
python -m venv .venv
. .venv/bin/activate
pip install -e .                 # optional; `python -m harness2.nexus.cli` works from source too

cp .env.example .env             # optional documented defaults (all HARNESS_NEXUS_* values optional)

harness-nexus init --workspace-name "My Workspace" --username admin
# Prints a one-time generated owner password (min 12 chars if provided explicitly).
# Store it in a password manager; it is never persisted in plaintext.

harness-nexus serve --host 127.0.0.1 --port 8765
# Open http://127.0.0.1:8765 for the Control Center.
```

From a source checkout without installing: replace `harness-nexus` with
`python -m harness2.nexus.cli` (for example `python -m harness2.nexus.cli init`).
Use `harness-nexus --version`, `harness-nexus doctor` and `harness-nexus audit --verify`.

### CLI overview

| Command | Purpose |
| :--- | :--- |
| `harness-nexus init` | Create the local home, SQLite WAL database, first workspace and owner; generates a random password unless `--password`/`--password-env` is supplied. |
| `harness-nexus serve` | Run the local API + Control Center (`ThreadingHTTPServer`, strict security headers). |
| `harness-nexus agent ...` | `list/get/create/update/clone/delete/versions/rollback/export/import/validate`. |
| `harness-nexus forge` | Run a Recursive Forge experiment (`--mode parallel|sequential|beam`, `--k`, `--generations`, `--seed`, `--promote`). |
| `harness-nexus bench ...` | `list/run/runs/report/compare`; `workbuddy` is blocked unless explicitly opted in. |
| `harness-nexus memory ...` | Five memory kinds CRUD, search, graph, links, history, contradictions, neighbors. |
| `harness-nexus audit` | List entries or `--verify` the hash chain. |
| `harness-nexus scan` | Static security/threat scanner over the repository (`--persist`, `--fail-on-blocking`). |
| `harness-nexus doctor` | Diagnostics: DB/WAL, audit integrity, deployment mode, WorkBuddy restriction, runtime limits. |
| `harness-nexus sbom` | Generate legal/SBOM artifacts or `--check` they are current. |
| `harness-nexus worker ...` | Hybrid remote workers, signed jobs, selective sync plan and backup/restore. |

## Configuration (environment variables)

Shell values override `.env` values; invalid values fail fast with structured
`ValidationError` messages. All settings use the `HARNESS_NEXUS_*` prefix so
upstream Harness² settings remain untouched.

| Variable | Default | Description |
| :--- | :--- | :--- |
| `HARNESS_NEXUS_HOME` | `<repo>/.nexus` | Local home for SQLite DB, logs, artifacts, backups, master key. Created with `0700`. |
| `HARNESS_NEXUS_HOST` | `127.0.0.1` | Bind address (keep loopback unless behind your own TLS reverse proxy). |
| `HARNESS_NEXUS_PORT` | `8765` | HTTP port (1–65535). |
| `HARNESS_NEXUS_LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING` or `ERROR`; JSON-lines logs redact secrets. |
| `HARNESS_NEXUS_SECURE_COOKIES` | `0` | Set `1` when serving over HTTPS; marks session cookie `Secure` and sends HSTS. |
| `HARNESS_NEXUS_SESSION_TTL` | `28800` | Session lifetime in seconds (60–2592000). |
| `HARNESS_NEXUS_API_TOKEN_TTL` | `2592000` | Default API token lifetime in seconds. |
| `HARNESS_NEXUS_MAX_BODY_BYTES` | `1048576` | Maximum request body size (1024–16 MiB); larger requests get `413`. |
| `HARNESS_NEXUS_REQUEST_TIMEOUT` | `30` | Outbound provider/tool HTTP timeout in seconds (1–600). |
| `HARNESS_NEXUS_RATE_LIMIT` | `300` | API requests per minute per client IP. |
| `HARNESS_NEXUS_LOGIN_RATE_LIMIT` | `10` | Login attempts per minute per client IP. |
| `HARNESS_NEXUS_MAX_PAGINATION` | `200` | Maximum page size (1–1000). |
| `HARNESS_NEXUS_CLASSIFICATION` | `internal` | Initial workspace classification: `public`, `internal`, `confidential`, `secret`. |
| `HARNESS_NEXUS_ALLOW_WORKBUDDY` | `0` | **Restricted**: WorkBuddy-Bench has an EU territorial restriction. Leave `0`; setting `1` is an explicit opt-in acknowledgement and still never downloads/bundles assets. |
| `HARNESS_NEXUS_ALLOW_INSECURE_LOOPBACK` | `0` | Test/local-only opt-in for `http://127.0.0.1` remote workers; never for non-loopback hosts. |
| `HARNESS_NEXUS_MASTER_KEY` | unset | Optional master key material for secret encryption; otherwise a random 32-byte key is stored at `master.key` (`0600`). |
| `HARNESS_NEXUS_FORGE_MAX_K` | `8` | Maximum Forge candidates per generation (`1..32`). |
| `HARNESS_NEXUS_FORGE_MAX_GENERATIONS` | `6` | Maximum Forge generations (`1..20`). |
| `HARNESS_NEXUS_SANDBOX_TIMEOUT` | `20` | Default sandbox script timeout in seconds (`1..300`). |
| `HARNESS2_ALLOW_UNSANDBOXED_EXECUTION` | unset | Opt-in escape hatch for inherited upstream Codex/Claude CLI sandbox flags; leave unset for secure defaults. |

## Control Center

`harness-nexus serve` hosts a self-contained, CSP-compatible ES-module SPA with
16 views connected to the real `/api/v1` backend (no mocked data): Dashboard,
Agent Factory, Agent Explorer, Harness Editor, Evolution Lab, Multi-Agent Monitor,
Memory Explorer, Benchmark Center, Security Center, Model Router, Tool Registry,
Execution Timeline, Cost Monitor, Configuration, Audit Center and Admin
(users/workspaces/members/API tokens). Every data view has structural skeletons,
empty states with a primary CTA, and recoverable error states with Retry.

Authentication uses a `HttpOnly; SameSite=Strict` session cookie plus a per-session
double-submit CSRF token (`X-CSRF-Token`) and workspace selector (`X-Workspace-ID`);
passwords and tokens are never stored in browser web storage. The UI is responsive
at 375px, 768px and 1440px, uses `:focus-visible`, semantic landmarks, `aria-live`
status regions and WCAG AA contrast tokens (deep graphite surfaces, warm amber accent,
cyan telemetry; no external CDNs or inline scripts/styles).

## Security defaults

- **Risk matrix:** `LOW`/`MEDIUM` agent actions require matching permission scope;
  `HIGH` creates a pending approval that only a different human admin/owner can
  approve (single-use, payload-bound, expiring token); `CRITICAL` actions and
  self-approval are hard-denied and audited. Agents can never self-authorize.
- **HTTP boundary:** strict JSON-only validation, structured error envelopes without
  stack traces, body caps, rate limits with `Retry-After`, `actor` audit trails,
  RBAC (`viewer`/`member`/`admin`/`owner`/`system_admin`), scoped hashed API tokens,
  cross-workspace IDOR returns `404` without existence leaks.
- **Headers/CSP:** `Content-Security-Policy` self-only without `unsafe-inline`,
  `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`,
  `Permissions-Policy`, `Cross-Origin-Opener-Policy`, request IDs, `Cache-Control: no-store`.
- **Secrets:** authenticated encryption at rest (HKDF-SHA256 + HMAC-SHA256-CTR +
  Encrypt-then-MAC), master key `0600`, temporary secrets with TTL, global redaction
  of logs/audit metadata/errors.
- **Sandbox & SSRF:** rlimits, timeout with process-group kill, environment allowlist,
  path jail with symlink/TOCTOU protection, Python audit hooks denying sockets,
  subprocesses and out-of-jail file access, no shell invocation; URL policy blocks
  non-HTTP schemes, credentials, control/whitespace characters, loopback/private/
  link-local/metadata IPs and redirect-to-private unless explicitly allowlisted.
- **Audit ledger:** append-only SQLite triggers forbid UPDATE/DELETE; SHA-256 hash
  chain verification detects tampering and surfaces alarms in `/api/v1/diagnostics`.
- **Harness & threats:** prompt-injection and tool-poisoning detection, static
  scanner for dangerous code/secrets/licenses, immutable versioned harnesses with
  content hashes, strict validation enforced at every boundary.

## Hybrid deployment (optional)

Local mode is the default and needs no infrastructure. Hybrid mode is strictly
opt-in for remote workers:

- Worker endpoints must use **TLS** (`https://`); loopback HTTP requires an explicit
  test opt-in. Endpoints with embedded credentials, query strings or fragments are rejected.
- Workers receive short-lived revocable credentials (`nxw_` token stored hashed)
  and an HMAC-SHA256 job-signing key encrypted at rest with the Nexus master key.
- Jobs are **HMAC-signed envelopes** bound to worker/workspace with issue/expiry
  timestamps and nonces; unsigned, bad-HMAC, expired, overlong, future-dated,
  mismatched or replayed jobs are rejected.
- **Classification-based selective sync:** only `public`/`internal` items from
  `public`/`internal` workspaces can be selected; `confidential`/`secret` data is
  never auto-synced or dispatched to remote workers.
- **Backup/recovery:** online SQLite backup, integrity + audit verification before
  restore, and tamper detection; `POST /api/v1/backups/{verify,restore}` are admin-only
  and paths are confined to the backups directory.

## Architecture & local data

- `harness2/nexus/` — additive platform package: `config`, `validation`, `storage`
  (SQLite WAL migrations), `identity`, `events`, `workflows`, `agents`, `harness`,
  `evaluators`, `forge`, `benchmarks`, `memory`, `mesh`, `router`, `tools`,
  `security/{policy,secrets,sandbox,scanner}`, `observability`, `deploy`, `server`,
  `cli` and `web/` (Control Center SPA).
- State lives in `HARNESS_NEXUS_HOME` (`nexus.sqlite3`, `master.key`, `logs/`,
  `artifacts/`, `backups/`). Nothing is sent off-machine unless you explicitly
  configure an allowlisted model provider or remote worker.
- Specification and design records live in `.factory/` (`SPEC.md`, `ARCHITECTURE.md`,
  `TASKS.md`, `SECURITY_AUDIT.md`, `THREAT_MODEL.md`, `TEST_STRATEGY.md`, ADRs and audits);
  legal registers live in `docs/legal/` and `sbom/`.

## Upstream Harness² preservation

The original Harness² research codebase is preserved in this repository: all upstream
modules, CLIs (`harness2`, `harness2-demo`, `harness2-judge`, …), documentation, vendored
`third_party/` runners/licenses and their provenance stay intact. The only inherited-code
change is an opt-in security hardening of unsafe sandbox-bypass flags in
`harness2/core/proposer.py` and `harness2/substrate/codex.py`: the bypass flags are omitted
by default and only restored when `HARNESS2_ALLOW_UNSANDBOXED_EXECUTION=1` is explicitly set
(tests in `tests/nexus/test_upstream_hardening.py`, rationale in `.factory/UPSTREAM_COMPATIBILITY.md`).
All 70 upstream tests, `harness2-demo --k 2` and `scripts/check_provenance.py` (47 asset
checksums) continue to pass.

## Licensing, legal notices & SBOM

- Code license: **Apache-2.0** (`LICENSE`, Copyright Google LLC for upstream Harness²;
  added Nexus files retain Apache-2.0 compatibility). Upstream copyrights/notices are preserved.
- Third-party notices and compatibility registers: `THIRD_PARTY_NOTICES.md`,
  `docs/legal/THIRD_PARTY_COMPONENTS.csv`, `docs/legal/LICENSE_COMPATIBILITY_MATRIX.md`,
  `docs/legal/UPSTREAM_ORIGIN_REGISTER.md`, `docs/legal/DATASET_LICENSES.md`,
  `docs/legal/MODEL_LICENSES.md`.
- Machine-readable SBOMs: `sbom/harness-nexus.spdx.json` (SPDX-2.3) and
  `sbom/harness-nexus.cdx.json` (CycloneDX 1.5), generated deterministically by
  `scripts/generate_sbom.py` (`--check` verifies freshness and asset checksums).
- **WorkBuddy-Bench restriction:** its Tencent license states it is **not intended for
  use within the European Union**. It is flagged as restricted in notices/SBOM/scanner,
  never bundled or enabled by default, and blocked unless the operator explicitly sets
  `HARNESS_NEXUS_ALLOW_WORKBUDDY=1` acknowledging the territorial restriction. Even then
  Nexus never downloads assets automatically.
- Dataset/model licenses that could not be verified offline are marked **PENDING**; this
  repository makes no claim of complete legal clearance and is not legal advice.

## Testing & verification

```bash
# Full suite (Python 3.12 with pytest + hypothesis; offline, no cloud/Docker/Node)
python -m pytest -q

# Individual gates
python -m pytest -q tests/test_*.py                 # preserved upstream 70 tests
python -m pytest -q tests/nexus                     # Nexus unit/integration/E2E/security/property tests
python scripts/check_provenance.py                  # 47 vendored asset checksums
python -m harness2.cli.demo --k 2                   # upstream offline demo
python scripts/generate_sbom.py --check             # legal/SBOM freshness + WorkBuddy/EU invariants
ruff check harness2 scripts tests
harness-nexus doctor                                # runtime diagnostics
```

Test suites follow `.factory/TEST_STRATEGY.md` and include unit, integration,
contract (local HTTP/MCP stubs), property-based (Hypothesis), E2E HTTP,
security/adversarial, performance budgets, recovery/backup, licensing and
upstream regression tests. See `.factory/ITERATION_LOG.md` for gate evidence.

---

# Upstream Documentation — Harness² (preserved)

<h3 align="center">
  <img src="assets/Harness2-wordmark.png" alt="Harness²" width="360"><br>
  Recursive Agent Harnessing for an Open World
</h3>

<p align="center">
  <a href="https://arxiv.org/pdf/2610.14224"><img src="https://img.shields.io/badge/Paper-arXiv-EA4335?logo=arxiv&logoColor=white" alt="Paper"></a>
  <a href="https://harness2.github.io"><img src="https://img.shields.io/badge/Website-harness2.github.io-4285F4?logo=googlechrome&logoColor=white" alt="Website"></a>
  <a href="docs/BENCHMARKS.md"><img src="https://img.shields.io/badge/Docs-Benchmark%20guides-FBBC04" alt="Benchmark guides"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache%202.0-34A853" alt="License"></a>
</p>

<p align="center">
  <a href="docs/BENCHMARKS.md#jobbench">
    <img src="assets/harness2-setup.gif" alt="Install, set up, and run JobBench: uv pip install -e '.[render]', harness2-setup jb, then harness2 --bench jb --k 1 --mode parallel. Click for prerequisites and commands." width="640">
  </a>
</p>

A **harness** is the system around a model that enables it to act as an agent:
prompts, tools, memory, skills, orchestration, and more. **Harnessing** is the
process of optimizing that system.

Harness² is a plug-and-play framework for **recursive agent harnessing** in an
open world, where agents encounter tasks unseen during harness design. It
connects two levels of recursion while keeping model weights fixed:

* **Task-level recursion** refines the execution harness for the current task
  through a contrastive **Propose–Probe–Compose** step: propose edits, probe
  their effects on the same task, and compose a refined harness from behavioral
  contrasts between executions, without ground-truth feedback.
* **Harnessing-level recursion** updates a persistent *improvement harness*
  with adopted harnesses and evidence-supported lessons from each task to guide
  future refinement.

<p align="center">
  <a href="assets/harness2_pipeline.png">
    <img src="assets/harness2_pipeline.png" alt="Harness² pipeline. Task-level recursion: an agent executor runs the initial harness, a harness editor proposes invariant and domain edits, candidate probes execute them, and a harness composer combines them into the final harness. Harnessing-level recursion: an experience reflector reflects on the step and updates the improvement harness used for the next task." width="100%">
  </a>
</p>

Across three professional benchmarks and four model–harness configurations, a
single Harness² step improves GLM-5 and Gemini 3.5 Flash over their base
harnesses, with gains of up to 11.5 points on WorkBuddy-Bench, 4.5 points on
JobBench, and 11.8 percentage points on LAB's partial pass rate. Increasing the
task-level recursion budget brings further gains.

The release supports **parallel and sequential recursion**, **OpenCode and
Codex executors**, and **JobBench, LAB, and WorkBuddy-Bench**.

## Video overview

https://github.com/user-attachments/assets/76b10548-b14b-4c8f-9aa5-a93662df4d56

## Contents

- [Video overview](#video-overview)
- [Harness components](#harness-components)
- [Install](#install)
- [Run a benchmark](#run-a-benchmark)
- [Experiments](#experiments)
- [Web access](#web-access)
- [Results and resume](#results-and-resume)
- [Citation](#citation)
- [Contributing](#contributing)
- [License](#license)
- [Disclaimer](#disclaimer)

## Harness components

Harness² exposes eight editable components around the model: **system prompt,
guardrails, memory, tool guidance, subagents, skills, scripts, and plugins**.
They control context construction, the tool interface, delegation, and behavior
inside the tool loop.

<p align="center">
  <a href="assets/components.png">
    <img src="assets/components.png" alt="Eight harness components grouped by runtime role: system prompt, guardrails, memory, and skills construct context; tool guidance and scripts define the tool interface; subagents orchestrate delegated work; plugins control middleware." width="100%">
  </a>
</p>

## Install

Use **Linux, Python 3.12, and [uv](https://docs.astral.sh/uv/getting-started/installation/)**.
From the repository root:

```bash
uv venv --python 3.12 .venv
source .venv/bin/activate
uv pip install -e '.[render]'
harness2-demo --output runs/demo --k 2
```

The local demo runs both recursion modes with deterministic editors and real
Python executions. It requires no model credentials.

For model-backed benchmarks, install **Node.js 20+, the Google Cloud CLI**, and
the [benchmark dependencies](docs/SETUP.md#requirements). LAB needs Pandoc and
Poppler; WorkBuddy-Bench needs Docker. Then configure your models:

```bash
cp .env.example .env
# Edit .env with your Vertex AI project and model IDs.
gcloud auth application-default login
```

See the [setup guide](docs/SETUP.md) for model settings, authentication
alternatives, and the [Codex executor](docs/SETUP.md#codex-executor).

## Run a benchmark

The following example installs LAB and runs one task, then evaluates and reports
its result. Model-backed runs incur API costs; start with a small task selection.

```bash
harness2-setup lab
harness2-check --bench lab
harness2 --bench lab --k 1 --mode parallel \
  --only-domains antitrust-competition --max-tasks 1
harness2-judge --bench lab --k 1 --mode parallel
harness2-report --bench lab --k 1 --mode parallel
```

Sequential recursion runs the same commands with `--mode sequential`. `--k` is
the task-level recursion budget; see [Experiments](#experiments). Judging and
reporting must use the same benchmark, executor, subset, `--k`, `--mode`, and
seed as the refinement run. Add `--dry-run` to `harness2` to preview task
selection without model calls.

| Benchmark | Tasks | Install | Guide |
|---|---|---|---|
| JobBench | Professional work | `harness2-setup jb` | [JobBench](docs/BENCHMARKS.md#jobbench) |
| LAB | Legal work | `harness2-setup lab` | [LAB](docs/BENCHMARKS.md#lab) |
| WorkBuddy-Bench | Office, web, and code | `harness2-setup wb` | [WorkBuddy](docs/BENCHMARKS.md#workbuddy-bench) |

Choose one benchmark per command. WorkBuddy also takes `--subset office`,
`--subset web`, or `--subset code` on every command after setup. The
[benchmark guides](docs/BENCHMARKS.md) cover each one's data, domains, and
grading.

## Experiments

Scale task-level recursion in two ways: **parallel recursion** explores multiple
candidate harnesses and composes refinements from their execution evidence;
**sequential recursion** carries the refined harness and accumulated evidence
through successive Propose–Probe–Compose steps.

<p align="center">
  <a href="assets/harness2_recursion_modes.png">
    <img src="assets/harness2_recursion_modes.png" alt="Two ways to scale task-level recursion. Parallel: probe k general and k domain-specific candidate harnesses, then produce k compositions from the shared evidence. Sequential: carry the refined harness and accumulated evidence through k Propose–Probe–Compose steps." width="100%">
  </a>
</p>
<p align="center"><em>Parallel recursion explores wider; sequential recursion refines deeper.</em></p>

| Option | Behavior |
|---|---|
| `--k 1` | One Propose–Probe–Compose step |
| `--k K --mode parallel` | Probe `K` general and `K` domain-specific candidates, then produce `K` compositions |
| `--k K --mode sequential` | Refine the harness through `K` successive steps |
| `--substrate cx` | Use Codex instead of the default OpenCode executor |

After each task, harnessing-level recursion retains the adopted harness and
evidence-supported lessons to guide future refinement. See the
[experiment guide](docs/EXPERIMENTS.md) for task selection, concurrency,
reproducibility, and baseline comparisons.

## Web access

Executor network access is unrestricted, and Codex runs with its sandbox
disabled. Public benchmark rubrics may be accessible online. Before evaluation,
configure [network restrictions](docs/EXPERIMENTS.md#web-access) to prevent
access to benchmark answers and grading criteria.

## Results and resume

Results are saved under `runs/`, organized by benchmark and subset where
applicable. They include task summaries, deliverables, adopted harnesses,
reflection notes, and evaluation results.

Repeat the same command to resume. Use a new `HARNESS2_RUNS_DIR` when changing
models or task selection. See [results and resume](docs/EXPERIMENTS.md#results-and-resume)
for details; each command also supports `--help`.

## Citation

```bibtex
@article{xu2026harness2,
  title   = {Harness$^2$: Recursive Agent Harnessing for an Open World},
  author  = {Xu, Ruiyao and Chen, Yanfei and CuiZhu, Zhongying and Dalvi Mishra, Bhavana and Ming, Yifei and Yu, Han and Han, Rujun and Lee, Chen-Yu and Pfister, Tomas},
  journal = {arXiv preprint arXiv:2610.14224},
  year    = {2026},
  url     = {https://arxiv.org/abs/2610.14224}
}
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Harness² is licensed under [Apache 2.0](LICENSE). Third-party code under
[`third_party/`](third_party/README.md), benchmarks, and datasets retain their
upstream licenses; see
[third-party notices](dependencies/README.md).

## Disclaimer

This is not an officially supported Google product. This project is not eligible
for the [Google Open Source Software Vulnerability Rewards Program](https://bughunters.google.com/open-source-security).
