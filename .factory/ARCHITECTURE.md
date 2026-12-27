# SYSTEM ARCHITECTURE & DESIGN SYSTEM BLUEPRINT

- **Project Name:** HARNESS NEXUS
- **Architecture Status:** `LOCKED`
- **Primary Runtime & Stack:** Python 3.12+ stdlib (SQLite WAL, `http.server` ThreadingHTTPServer, `urllib`, `ssl`, `hmac`, `hashlib.scrypt`, `resource`), self-contained static ES-module SPA (HTML/CSS/JS, no build toolchain), upstream Harness² core preserved. Optional integration with upstream benchmark/model CLIs.
- **Last Updated By:** `@architect`

---

## 1. TECH STACK & PINNED DEPENDENCIES

| Layer | Technology / Package | Version | Purpose & Architectural Justification |
| :--- | :--- | :--- | :--- |
| **Runtime** | CPython stdlib | 3.12+ (declared `<3.14` upstream) | Zero mandatory dependencies; local-first offline operation; minimal supply chain. |
| **Persistence** | `sqlite3` WAL | stdlib | ACID local store; workspace-scoped rows; migrations; triggers for audit immutability. PostgreSQL optional deployment target documented, not required. |
| **HTTP API** | `http.server.ThreadingHTTPServer` | stdlib | hardened local API; custom security middleware; no framework CVE surface; Pydantic/FastAPI optional upstream bridge untouched. |
| **Validation** | `harness2.nexus.validation` | stdlib | strict JSON schema/type/format validation at boundary; field errors; no eval/pickle. |
| **Crypto/Auth** | `hashlib.scrypt`, HMAC-SHA256, HKDF | stdlib | password hashing, HMAC-CTR+MAC authenticated secret envelope, signed cookies/tokens, audit chain. |
| **Frontend** | Vanilla ES modules + CSS tokens | — | professional SPA served locally without npm/Node/build/network; strict CSP `'self'`; avoids supply-chain and offline failures. React/Vite evaluated in ADR-003. |
| **Model Access** | `urllib.request` adapters | stdlib | Ollama / llama.cpp OpenAI-compatible / OpenAI-compatible APIs; SSRF-safe; optional local deterministic runtime explicitly labelled. |
| **Testing & QA** | pytest + hypothesis (dev), ruff | dev-only | upstream tests + Nexus unit/integration/property/security/perf/recovery/licensing; optional Playwright/browser audit. |
| **Visible upstream extras** | `[render]` openpyxl/python-pptx; `[bridge]` litellm/fastapi/google-auth | unchanged | preserve upstream benchmark setup capability; never required by Nexus local mode. |

---

## 2. DIRECTORY & MODULE TOPOLOGY

> **Regla para `@builder`:** Prohibido crear archivos fuera de esta estructura sin actualizar primero este árbol.

```text
harness2/                         # upstream package preserved
├── core/ substrate/ benchmarks/ cli/ config.py install.py preflight.py demo.py
└── nexus/                        # NEXUS-owned platform layer
    ├── __init__.py
    ├── config.py                 # NexusConfig, env loading, safe defaults, paths
    ├── errors.py                 # NexusError hierarchy + HTTP mapping
    ├── validation.py             # strict validators (ids, urls, paths, schemas, sizes)
    ├── storage.py                # SQLite WAL Store, migrations, tx, workspace scoping
    ├── audit.py                  # hash-chained append-only ledger + redaction
    ├── identity.py               # users, workspaces, members, sessions, tokens, RBAC
    ├── events.py                 # EventBus (persisted + subscribers)
    ├── workflows.py              # DAG WorkflowEngine, TaskManager, ExecutionRegistry
    ├── harness.py                # NexusSurface, harness tree templates/safe I/O/validation
    ├── agents.py                 # Agent Factory, templates, versioning, export/import
    ├── evaluators.py             # independent evaluators, local suites, adversarial/regression
    ├── forge.py                  # Recursive Forge, mutations, search, Pareto, ablation, Bayes opt
    ├── benchmarks.py             # Benchmark Lab manager, comparison, reports
    ├── memory.py                 # Memory Intelligence + knowledge graph
    ├── mesh.py                   # Multi-Agent Mesh + roles + permissions + budgets
    ├── router.py                 # Model Router adapters/routing/fallback/circuit/cache/budget
    ├── tools.py                  # Tool Ecosystem, plugins, skills, MCP stdio client
    ├── observability.py          # structured logging, spans, metrics, timeline, costs, diagnostics
    ├── deploy.py                 # hybrid local/remote workers, sync classification, HMAC/TLS
    ├── security/
    │   ├── __init__.py
    │   ├── policy.py             # risk matrix, PolicyEngine, approvals, tool permissions
    │   ├── secrets.py            # SecretManager encrypted at rest, temp secrets, redaction
    │   ├── sandbox.py            # SandboxManager, safe paths/writes, URL/SSRF, script isolation
    │   └── scanner.py            # SecurityScanner static + threat detection + license checks
    ├── server.py                 # ThreadingHTTPServer API, middleware, static SPA serving
    ├── cli.py                    # `harness-nexus` CLI
    └── web/                      # index.html, styles.css, app.js, components/*.js (static)
tests/
├── *.py                          # 70 upstream tests preserved untouched
└── nexus/                        # comprehensive Nexus test suites
docs/
├── SETUP.md BENCHMARKS.md EXPERIMENTS.md   # upstream preserved
├── nexus/                        # Nexus operations/architecture/API/security guides
└── legal/                        # notices, components CSV, compatibility, origin, licenses, SBOM
sbom/                             # harness-nexus.spdx.json, harness-nexus.cdx.json
scripts/
└── generate_sbom.py              # reproducible SBOM generator (new; upstream scripts untouched)
.factory/                         # SDD state, audits, threat model, ADRs, logs
```

---

## 3. DATA LAYER & SCHEMA CONTRACTS

All tables carry `workspace_id` where workspace-scoped; all queries parameterized; UUID-like IDs generated with `secrets.token_hex`/uuid4; SQLite `PRAGMA foreign_keys=ON`, `journal_mode=WAL`, `busy_timeout=5000`.

### 3.1 Identity & Workspace

| Table | Columns (keys) | Security / Notes |
|---|---|---|
| `workspaces` | `id PK`, `name`, `slug UNIQUE`, `description`, `classification`, `settings_json`, `created_at` | classification `public/internal/confidential/secret`; used by hybrid selective sync. |
| `users` | `id PK`, `username UNIQUE`, `display_name`, `password_hash`, `is_system_admin`, `created_at` | password scrypt `n=2^14,r=8,p=1`, random 16-byte salt; never returned. |
| `workspace_members` | `workspace_id`, `user_id`, `role`, `created_at`, PK(`workspace_id`,`user_id`) | role enum `owner/admin/member/viewer`; owner ≥1 enforced in app logic. |
| `sessions` | `token_hash PK`, `user_id`, `workspace_id`, `csrf_token`, `expires_at`, `created_at`, `ip`, `user_agent`, `revoked` | random 32-byte token stored hashed; cookie HttpOnly SameSite=Strict; CSRF token per session. |
| `api_tokens` | `id PK`, `workspace_id`, `user_id`, `name`, `token_hash UNIQUE`, `scopes_json`, `expires_at`, `created_at`, `last_used_at`, `revoked_at` | tokens hashed; scoped RBAC/permissions. |

### 3.2 Core & Governance

| Table | Columns | Notes |
|---|---|---|
| `events` | `id PK AUTOINCREMENT`, `workspace_id`, `type`, `actor`, `payload_json`, `correlation_id`, `ts` | event bus persistence + polling timeline. |
| `audit_log` | `seq PK AUTOINCREMENT`, `workspace_id`, `ts`, `actor`, `action`, `resource_type`, `resource_id`, `risk`, `outcome`, `prev_hash`, `entry_hash`, `metadata_json` | SQLite triggers forbid UPDATE/DELETE; hash chain `sha256(prev_hash + canonical_fields)`; genesis `"0"*64`. |
| `workflows` | `id PK`, `workspace_id`, `name`, `definition_json`, `status`, `created_at`, `started_at`, `finished_at` | DAG workflow definitions/state. |
| `tasks` | `id PK`, `workspace_id`, `workflow_id`, `parent_id`, `title`, `kind`, `status`, `assigned_agent`, `dependencies_json`, `budget_json`, `input_json`, `output_json`, `error`, `created_at`, `updated_at` | task state `pending/running/done/failed/cancelled`. |
| `executions` | `id PK`, `workspace_id`, `kind`, `agent_id`, `workflow_id`, `status`, `objective`, `input_json`, `output_json`, `error`, `cost_usd`, `latency_ms`, `tokens_in`, `tokens_out`, `trace_id`, `created_at`, `started_at`, `finished_at` | execution registry + cost monitor. |
| `spans` | `id PK`, `workspace_id`, `trace_id`, `span_id`, `parent_id`, `name`, `kind`, `start_ts`, `end_ts`, `status`, `attributes_json`, `events_json` | traces/timeline. |
| `metrics` | `id PK`, `workspace_id`, `name`, `kind`, `value`, `labels_json`, `ts` | counters/gauges/histograms. |
| `configs` | `workspace_id`, `key`, `value_json`, `updated_by`, `updated_at`, PK(`workspace_id`,`key`) | non-security settings; security policy constants immutable via API. |
| `approvals` | `id PK`, `workspace_id`, `action`, `risk`, `requested_by`, `requester_agent`, `payload_json`, `status`, `decided_by`, `decision_reason`, `created_at`, `decided_at`, `expires_at` | HIGH approval queue; requester ≠ approver; single-use token hash + expiry. |
| `security_findings` | `id PK`, `workspace_id`, `scan_id`, `severity`, `category`, `title`, `location`, `evidence`, `status`, `remediation`, `created_at` | scanner results. |

### 3.3 Agents, Forge, Benchmarks

| Table | Columns | Notes |
|---|---|---|
| `agents` | `id PK`, `workspace_id`, `name`, `slug`, `description`, `template`, `status`, `current_version`, `config_json`, `created_by`, `created_at`, `updated_at` | unique `(workspace_id, slug)`. |
| `agent_versions` | `id PK`, `agent_id`, `workspace_id`, `version`, `harness_json`, `config_json`, `message`, `content_hash`, `created_by`, `created_at` | immutable; UNIQUE(`agent_id`,`version`). |
| `experiments` | `id PK`, `workspace_id`, `name`, `agent_id`, `baseline_version`, `mode`, `k`, `generations`, `seed`, `objectives_json`, `constraints_json`, `status`, `config_json`, `result_json`, `best_version`, `created_at`, `finished_at` | complete experiment evidence. |
| `candidates` | `id PK`, `experiment_id`, `workspace_id`, `label`, `parent_label`, `generation`, `harness_json`, `config_json`, `metrics_json`, `constraint_report_json`, `pareto_optimal`, `eligible`, `spurious`, `ablation_json`, `evidence_json`, `created_at` | baseline + mutated candidates. |
| `benchmarks` | `id PK`, `workspace_id`, `name`, `description`, `suite_json`, `created_at` | benchmark suites. |
| `benchmark_runs` | `id PK`, `workspace_id`, `benchmark_id`, `agent_id`, `agent_version`, `seed`, `status`, `metrics_json`, `results_json`, `created_at`, `finished_at` | reproducible lab runs. |

### 3.4 Memory, Tools, Models, Secrets

| Table | Columns | Notes |
|---|---|---|
| `memory_entries` | `id PK`, `workspace_id`, `kind`, `key`, `content`, `subject`, `predicate`, `object`, `confidence`, `importance`, `source`, `provenance_json`, `tags_json`, `valid_from`, `expires_at`, `version`, `status`, `supersedes_id`, `created_at`, `updated_at` | kinds `episodic/semantic/procedural/strategic/negative`; status `active/invalidated/superseded/expired/contradicted`. |
| `memory_history` | `id PK`, `memory_id`, `workspace_id`, `version`, `content`, `confidence`, `status`, `changed_by`, `change_reason`, `created_at` | version/invalidation audit. |
| `memory_relations` | `id PK`, `workspace_id`, `from_id`, `to_id`, `relation`, `weight`, `created_at` | knowledge graph edges. |
| `tools` | `id PK`, `workspace_id`, `name`, `version`, `type`, `description`, `schema_json`, `risk`, `permissions_json`, `provenance_json`, `status`, `enabled`, `config_json`, `created_at` | registry; UNIQUE(`workspace_id`,`name`,`version`). |
| `model_providers` | `id PK`, `workspace_id`, `name`, `kind`, `base_url`, `model`, `capabilities_json`, `cost_in_per_1k`, `cost_out_per_1k`, `latency_ms`, `enabled`, `secret_ref`, `config_json`, `created_at` | kind `ollama/llamacpp/openai-compatible`; secret_ref points to SecretManager. |
| `secrets` | `id PK`, `workspace_id`, `name`, `ciphertext`, `nonce`, `hint`, `temporary`, `expires_at`, `created_at`, `created_by` | encrypted envelope; one-time reveal; TTL cleanup. |

---

## 4. API & SERVER CONTRACTS

Base `/api/v1`. All responses JSON `{data, meta}` or errors `{error:{code,message,requestId,fields?}}`.
Auth: session cookie `nexus_session` (HttpOnly, SameSite=Strict, Secure when HTTPS) + `X-CSRF-Token` for cookie mutations; or `Authorization: Bearer <token>` for API tokens (no CSRF). `X-Workspace-ID` optional selector validated against membership. Rate limits: login 10/min/IP, mutations/API generic 300/min/IP. Body max 1 MiB. Security headers global: CSP, X-Frame-Options DENY, X-Content-Type-Options nosniff, Referrer-Policy strict-origin-when-cross-origin, Permissions-Policy, COOP. CORS disabled by default; explicit allowlist only.

| Method | Endpoint | Auth / Role | Input Schema | Success | Error Codes |
|---|---|---|---|---|---|
| GET | `/api/v1/health` | Public | — | `200 {status, version}` | — |
| POST | `/api/v1/auth/login` | Public rate-limited | `LoginSchema` | `200 {user, workspaces, csrf_token}` + cookie | `400,401,429` |
| POST | `/api/v1/auth/logout` | session | CSRF | `204` | `401,403` |
| GET | `/api/v1/auth/me` | auth | — | `200 {user, workspaces, workspace, csrf_token}` | `401` |
| GET/POST | `/api/v1/workspaces` | auth / system_admin | `WorkspaceCreate` | list/create | `400,403` |
| GET/PATCH | `/api/v1/workspaces/:id` | member / owner-admin | `WorkspaceUpdate` | details/settings | `400,403,404` |
| GET/POST/DELETE | `/api/v1/workspaces/:id/members` | admin/owner | `MemberAdd` | members CRUD | `400,403,404` |
| GET | `/api/v1/dashboard` | viewer | — | aggregate stats | `401` |
| GET/POST | `/api/v1/agents` | viewer/member | `AgentCreate` | list/create | `400,403,422` |
| GET/PATCH/DELETE | `/api/v1/agents/:id` | viewer/member/admin | `AgentUpdate` | detail/update/delete | `400,403,404` |
| GET | `/api/v1/agents/:id/versions` | viewer | — | versions list | `404` |
| POST | `/api/v1/agents/:id/harness/validate` | member | `HarnessTree` | census or 422 errors | `400,422` |
| POST | `/api/v1/agents/:id/export` | viewer | — | JSON export | `404` |
| POST | `/api/v1/agents/import` | member | `AgentImport` | created agent | `400,409,422` |
| POST | `/api/v1/agents/:id/rollback` | member | `VersionRequest` | new current version | `400,404` |
| GET/POST | `/api/v1/experiments` | viewer/member | `ExperimentCreate` | list/start forge | `400,403,422` |
| GET | `/api/v1/experiments/:id` | viewer | — | experiment + candidates + Pareto/ablation | `404` |
| POST | `/api/v1/experiments/:id/promote` | member | `CandidateRef` | new agent version | `400,404,409` |
| POST | `/api/v1/experiments/:id/rollback` | member | — | restores baseline | `400,404` |
| GET/POST | `/api/v1/mesh/run` | member | `MeshRunRequest` | run pipeline | `400,403,422` |
| GET | `/api/v1/workflows`, `/api/v1/workflows/:id` | viewer | — | workflows/tasks | `404` |
| GET/POST | `/api/v1/memory` | viewer/member | `MemoryCreate` | list/search/create | `400,422` |
| GET/PATCH/DELETE | `/api/v1/memory/:id` | viewer/member | `MemoryUpdate` | get/update/invalidate | `404` |
| POST | `/api/v1/memory/:id/links` | member | `MemoryLink` | graph relation | `400,404` |
| GET | `/api/v1/memory/graph` | viewer | — | nodes/edges | `401` |
| GET/POST | `/api/v1/benchmarks`, `/api/v1/benchmarks/runs` | viewer/member | `BenchmarkRunCreate` | list/run | `400,403` |
| GET | `/api/v1/benchmarks/runs/:id` | viewer | — | results+report | `404` |
| GET | `/api/v1/security/overview` | viewer | — | policy/findings/approvals/audit head | `401` |
| POST | `/api/v1/security/scan` | admin | — | run scanner | `403` |
| GET/POST | `/api/v1/security/approvals` | member/admin | `ApprovalRequest`/`ApprovalDecision` | queue/request/decide | `400,403,404` |
| GET/POST | `/api/v1/security/audit` | viewer | `AuditQuery` | ledger entries/verify | `403` admin for full metadata |
| GET/POST | `/api/v1/models/providers` | viewer/admin | `ProviderCreate` | list/create/update/test | `400,403` |
| POST | `/api/v1/models/route-test` | member | `RouteRequest` | route + response | `400,502` |
| GET | `/api/v1/tools` | viewer | — | registry | `401` |
| POST | `/api/v1/tools` | admin | `ToolRegister` | register plugin/tool | `400,403,409` |
| POST | `/api/v1/tools/:name/invoke` | member | `ToolInvoke` | result or policy error | `400,403,404` |
| GET | `/api/v1/executions`, `/api/v1/executions/:id` | viewer | — | timeline/trace | `404` |
| GET | `/api/v1/costs` | viewer | — | cost aggregates | `401` |
| GET/PATCH | `/api/v1/config` | viewer/admin | `ConfigUpdate` | workspace config | `400,403` |
| GET | `/api/v1/audit` | viewer | filters | audit entries | `401` |
| GET | `/api/v1/diagnostics` | admin | — | db/audit/provider diagnostics | `403` |
| GET | `/api/v1/plugins`, `/api/v1/skills` | viewer | — | loaded plugins/skills | `401` |

All list endpoints support pagination (`limit`, `offset`) and workspace scoping; every mutation emits event + audit entry.

---

## 5. UI DESIGN SYSTEM (`@ui-artisan` CONTRACT)

- **Aesthetic Personality:** Mission-control editorial — deep graphite layers, warm copper action accent, cyan telemetry, monospace metadata, clear typographic hierarchy, fine borders and soft inset highlights, restrained motion.
- **Color Tokens (styles.css `:root`):**
  - `--bg-canvas: #0b0e13` | `--bg-surface: #121722` | `--bg-elevated: #18202e`
  - `--border-subtle: #263043` | `--border-strong: #3a4861`
  - `--text-primary: #f4f1ea` | `--text-secondary: #b9c2d0` | `--text-muted: #7f8a9b`
  - `--accent-primary: #f2a65a` | `--accent-hover: #ffbf7d` | `--accent-foreground: #1b1206`
  - `--telemetry: #5fd4c4`
  - `--status-success: #54d18a` | `--status-warning: #f2c14e` | `--status-danger: #ec6a6a`
- **Typography & Rhythm:** sans stack (`"Avenir Next", "Segoe UI", system-ui`) + mono stack (`"JetBrains Mono", "SFMono-Regular", Consolas`); 4px spacing scale; radii `--radius-sm: 6px`, `--radius-md: 10px`, `--radius-lg: 14px`; max content width 1440px.
- **Mandatory Component Standards:**
  - Layout: collapsible left rail (desktop) / top bar + drawer (mobile), top context bar with workspace selector, role badge, search/command, user menu.
  - Every data view: `<TableSkeleton />`/card skeletons (`aria-busy="true"`), `<EmptyState />` with icon + explanation + primary CTA, `<ErrorBanner onRetry />`.
  - Forms: inline field errors, submit disabled while sending (`aria-busy="true"`), optimistic feedback only after server confirmation.
  - All user-provided content escaped via DOM `textContent` or `escapeHtml`; templates never interpolate untrusted data into `innerHTML` without escaping.
  - Keyboard: focus-visible outlines, skip link, aria labels, modal focus trap, reduced-motion media query.
  - Charts: pure CSS/SVG (no external libs/CDNs), min/max labels, accessible table fallback.

---

## 6. SECURITY & INFRASTRUCTURE HARDENING

- **Defaults:** local bind `127.0.0.1`; no default credentials; no permissive CORS; no sandbox-bypass flags; network deny-by-default for tools/sandbox; secrets encrypted at rest; logs redacted.
- **Authentication & Sessions:** scrypt password hashing; session tokens stored hashed; cookie `HttpOnly; SameSite=Strict; Secure` when HTTPS; CSRF double-submit bound to session; API tokens hashed, scoped, expiring, revocable.
- **Authorization (Anti-IDOR):** every workspace-scoped query filters `WHERE workspace_id = ? AND id = ?`; membership verified; cross-workspace returns 404; role checks server-side on every mutation.
- **Policy Engine:** risk matrix immutable constants: LOW/MEDIUM allowed for authorized agents; HIGH requires external human approval (not requester/agent), token single-use+expiring; CRITICAL always denied; agents can never approve/authorize themselves; audit every decision.
- **Sandbox Manager:** `shell=False` argv lists only; scrubbed minimal env; temp workspace; `resource` rlimits CPU/AS/FSIZE/NPROC/NOFILE; `start_new_session` + killpg on timeout; Python audit hook denies network/subprocess/out-of-jail file access unless profile allows; symlink/TOCTOU-safe file APIs (`O_NOFOLLOW`, resolved root checks, atomic `os.replace`); SSRF-safe URL validator (scheme allowlist, DNS resolve, all IPs public unless explicit allowlist, redirect revalidation, size/time caps).
- **Secret Manager:** random master key in mode-0600 local file or env; HKDF subkeys; HMAC-SHA256-CTR authenticated encryption (EtM) with random 16-byte nonce; tamper detection; temporary secret TTL; redaction of registered values and common token patterns in logs/errors/audit.
- **Audit Ledger:** hash-chained JSON canonical entries; SQLite triggers block UPDATE/DELETE; verification recomputes chain; workspace/global head anchor exposed in diagnostics; events mirrored.
- **Threat Detection:** prompt injection heuristics taint untrusted inputs; tool outputs treated as data; MCP/plugin manifests validated; no pickle/eval/exec on untrusted input; JSON only; XSS-safe frontend + strict CSP; CSRF tokens; rate limiting; body/time caps.
- **Error Handling & Logging:** centralized handler catches exceptions, logs internal error with requestId (redacted), returns `{error:{code,message,requestId}}` with no stack traces/paths.

---

## 7. ARCHITECTURAL DECISION RECORDS (ADR) & CIRCUIT BREAKER LOG

- **ADR-001:** Additive Nexus layer under `harness2/nexus/`; preserve upstream Harness² modules/tests/CLIs; only minimal opt-in hardening edits to inherited code.
- **ADR-002:** Zero mandatory runtime dependencies using Python stdlib + SQLite WAL; avoids supply-chain risk and enables offline local-first mode; FastAPI/Pydantic/SQLAlchemy evaluated and available in environment but not required. See `ADR/ADR-002-stdlib-local-first.md`.
- **ADR-003:** Self-contained static SPA instead of React/Vite because npm/Node toolchain is absent, the platform must run offline/local-first, and CSP `'self'` with vanilla ES modules eliminates a large build dependency surface. See `ADR/ADR-003-static-control-center.md`.
- **ADR-004:** HMAC-SHA256-CTR + Encrypt-then-MAC authenticated secret envelope with HKDF keys (stdlib-only) instead of third-party AES/Fernet; documented construction and tamper tests.
- **ADR-005:** Forge uses independent evaluator + mandatory security gate; proposer/mutator never evaluates itself; holdout split and ablation guard against overfitting.
- **ADR-006:** Hybrid deployment uses TLS-required remote worker endpoints + HMAC-signed job envelopes + classification-based selective sync; no automatic transmission of confidential/secret workspace data.
- **ADR-007:** WorkBuddy-Bench stays an opt-in upstream benchmark install; Nexus never bundles or auto-enables it due to Tencent territorial license restriction.

*Circuit breaker log: see `.factory/TASKS.md`.*
