# ADVERSARIAL SECURITY AUDIT REPORT

- **Audit Status:** `COMPLETE — APPROVED FOR PRODUCTION DELIVERY`
- **Auditor Agent:** `@redteam-auditor` + `@qa-verifier`
- **Target Commit / Iteration:** baseline `6868817518876de8fd170c6a8354daca273b6191` + HARNESS NEXUS 0.2.0 implementation
- **Final Summary Counts (OPEN findings):**
  - `0 OPEN CRITICAL`
  - `0 OPEN HIGH`
  - `0 OPEN MEDIUM` (3 accepted upstream legacy SHA-1 MEDIUM findings documented in §3, non-blocking; see VULN-010)
  - `0 OPEN LOW`
- **Resolved findings during implementation/audit:** 14 (4 HIGH, 4 MEDIUM, 6 LOW/MEDIUM hardening) — all verified by automated tests.
- **Ready for Production Delivery: APPROVED**

> **EXIT GATE RULE:** El proyecto NO puede darse por finalizado mientras exista cualquier hallazgo `CRITICAL` o `HIGH` en estado `OPEN`.
> **Final gate result:** 0 CRITICAL OPEN, 0 HIGH OPEN, `blocking` scanner findings = 0, audit ledger hash chain verified, all security tests passing.

---

## 1. ATTACK SURFACE & THREAT MODEL

See `.factory/THREAT_MODEL.md` for full STRIDE register (TM-01..TM-18).

- **External Entry Points:** Control Center HTTP API (`/api/v1/*`), static SPA, login/logout, workspace/member management, agent/harness CRUD, forge/benchmark triggers, memory CRUD/graph, mesh run, security approval/audit endpoints, model providers/route test, tool registry/invoke, remote worker sync endpoint (TLS/HMAC), MCP stdio clients, sandboxed script execution.
- **Authentication Mechanism:** scrypt-hashed passwords (`n=2^14, r=8, p=1`, random 16-byte salt); session cookie `nexus_session` `HttpOnly; SameSite=Strict` (+`Secure` when configured) + per-session CSRF header (`X-CSRF-Token`, constant-time compare); Bearer API tokens (`nxp_`) stored SHA-256 hashed with scopes/expiry; remote worker credentials (`nxw_`) hashed + HMAC-signed temporary job envelopes.
- **Sensitive Data Assets:** password hashes, session/CSRF tokens, API tokens, provider secrets (authenticated encryption at rest), workspace confidential data, audit ledger, evaluation evidence.
- **Trust Boundaries:** browser→API, API→SQLite, model/agent→tools/sandbox, external content→agent context, workspace A→B, local↔remote worker, sandboxed child→host, upstream vendored benchmark runners→host.

---

## 2. MANDATORY APPSEC VERIFICATION CHECKLIST

### 2.1 Injection & Input Validation
- [x] Todas las entradas externas (body, query, params, headers) pasan por validación estricta de esquema (stdlib `validation.py`, JSON-only, sin eval/pickle; rechaza `NaN`/`Infinity` y UTF-8 inválido).
- [x] Consultas a base de datos parametrizadas; fragmentos SQL dinámicos limitados a columnas estáticas/allowlist (`# nosec NEX-SEC-009` justificado en cada caso); scanner reporta 0 SQL dinámico abierto.
- [x] Sin uso inseguro de `eval()`, `new Function()`, `pickle`, `shell=True` con input de usuario; subprocess solo argv list + sandbox; SPA renderiza con `textContent`/DOM APIs (cero `innerHTML`/`outerHTML`/`insertAdjacentHTML`).
- [x] Path traversal, symlinks, TOCTOU y ficheros fuera del jail bloqueados con `O_NOFOLLOW`/`openat`-style dirfd + escritura atómica; harness tree y skills/scripts validados estrictamente.
- [x] Prompt injection/tool poisoning/unsafe deserialization/XSS payloads detectados por scanner y rechazados en validación de harness; reglas de amenaza no suprimibles por marcadores inline.

### 2.2 Authentication, Sessions & Access Control
- [x] Contraseñas almacenadas con scrypt (`n=2^14, r=8, p=1`, salt aleatorio); prohibido texto plano/hash débil; bootstrap genera contraseña aleatoria de un solo uso si no se aporta una.
- [x] Verificación de autorización (membership/role/ownership) ejecutada en el servidor en cada endpoint y filtro `workspace_id`; IDs cross-workspace devuelven `404` idéntico a inexistente (sin fuga de existencia).
- [x] Cookies de sesión `HttpOnly`, `Secure` (configurable HTTPS) y `SameSite=Strict`; CSRF double-submit en mutaciones por cookie; logout revoca sesión; expiración y revocación verificadas.
- [x] Rate limiting activo en login y API; bloqueo con `429` + `Retry-After`.
- [x] RBAC: `viewer`/`member`/`admin`/`owner`/`system_admin`; no-owners no pueden modificar roles admin/owner ni auto-escalarse; último owner protegido; API tokens con scopes `read`/`write`/`admin`, expiración y revocación; tokens de worker (`nxw_`) rechazados en API.
- [x] Aprobaciones HIGH: solicitante/agente no puede auto-aprobar (incluso con rol admin), solo admin/owner distinto decide, token single-use ligado a acción+payload y con expiración; acciones CRITICAL y `CRITICAL_HARD_DENY` siempre denegadas.

### 2.3 Secrets, Configuration & HTTP Hardening
- [x] Cero secretos, API keys o credenciales hardcodeadas en código fuente; `.env` en `.gitignore`; bootstrap sin credenciales fijas; master key en archivo `0600` o env; secretos cifrados con HKDF-SHA256 + HMAC-SHA256-CTR + Encrypt-then-MAC y redactados en logs/audit/errores/respuestas.
- [x] CORS no habilitado (same-origin por defecto; sin `Access-Control-Allow-Origin: *`).
- [x] Cabeceras de seguridad globales: `Content-Security-Policy` (self-only sin `unsafe-inline`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `Cache-Control: no-store` en estáticos, HSTS si cookies seguras.
- [x] Errores en producción ocultan stack traces, rutas internas y detalles internos; envelope `{error:{code,message,requestId,fields}}`; `requestId` para correlación; auditoría de denegaciones CSRF/RBAC.

### 2.4 SSRF, File Handling, Sandbox & Dependencies
- [x] Descargas/URLs externas (tools/router/worker endpoints) bloquean esquemas no HTTP(S), credenciales embebidas, query/fragment en endpoints, caracteres de control/whitespace (CRLF), rangos privados/loopback/link-local/metadata (`127.0.0.1`, `169.254.169.254`, `10/8`, `172.16/12`, `192.168/16`, `::1`, `fc00::/7`) y redirects a privados/DNS-resolve-private; allowlist explícita solo para proveedores locales configurados/loopback opt-in de test.
- [x] Rutas de archivos validadas (sin traversal, sin symlinks fuera del jail, `O_NOFOLLOW`, escrituras atómicas); scripts en sandbox con `rlimit` CPU/memoria/ficheros/procesos, env allowlist, `cwd` aislado, audit hook Python denegando red/subprocess/ctypes/ficheros fuera del jail, timeout con `killpg` y límite de salida.
- [x] Auditoría de dependencias: runtime stdlib-only (`dependencies = []`); upstream extras preservados; SBOM SPDX/CycloneDX determinista; licencias allowlist y WorkBuddy EU restriction bloqueada por defecto (`HARNESS_NEXUS_ALLOW_WORKBUDDY=0`); plugins declarativos sin código ejecutable y operaciones allowlist.

### 2.5 Hybrid Deployment, Integrity & Recovery
- [x] Remote workers: TLS obligatorio para hosts remotos; HTTP loopback solo con opt-in explícito de test; credenciales temporales revocables; jobs firmados HMAC-SHA256 con worker/workspace binding, ventana issued/expires, límite de vida, nonce anti-replay; rechazo de unsigned/bad-HMAC/expired/future/overlong/mismatch.
- [x] Sync selectivo por clasificación: solo `public`/`internal` en workspaces `public`/`internal`; `confidential`/`secret` nunca auto-sync ni dispatch remoto.
- [x] Backups SQLite online verificados (integridad + audit chain) antes de restore; restauración bloqueada si tampering; rutas de backup confinadas al directorio de backups (admin-only).
- [x] Ledger de auditoría append-only con triggers SQLite que prohíben UPDATE/DELETE + cadena SHA-256; verificación detecta modificación/eliminación y diagnostics marca alarma.
- [x] Inmutabilidad de versiones de agente (triggers) y hashes de contenido/export verificados en import.

---

## 3. VULNERABILITY FINDINGS LOG

### [VULN-001] Unsafe default flags in inherited executor helpers (`--dangerously-skip-permissions`, `--dangerously-bypass-approvals-and-sandbox`, `--dangerously-bypass-hook-trust`)
- **Severity:** `HIGH`
- **Category:** Security Misconfiguration / Unsafe Defaults
- **Location:** `harness2/core/proposer.py`, `harness2/substrate/codex.py`
- **Status:** `FIXED (VERIFIED)`
- **Exploit Scenario (PoC):** A benchmark/proposer run invokes Claude CLI or Codex with approvals and sandbox disabled; a malicious prompt/harness/model output can execute arbitrary host commands and exfiltrate files/secrets without approval.
- **Remediation Applied:** Bypass flags are omitted by default and only restored when `HARNESS2_ALLOW_UNSANDBOXED_EXECUTION=1` is explicitly set; Nexus code never sets this variable or invokes vendor runners. Documented in `.factory/UPSTREAM_COMPATIBILITY.md` and `.env.example`; scanner detects regressions.
- **Verification Proof:** `tests/nexus/test_upstream_hardening.py`, `tests/test_subprocess_env.py`, `tests/test_proposer_session_errors.py`, upstream 70/70 pass.

### [VULN-002] Unrestricted network / rubric leakage risk in upstream benchmark execution
- **Severity:** `MEDIUM`
- **Category:** Information Exposure / Evaluation Integrity
- **Location:** inherited benchmark launchers / docs
- **Status:** `MITIGATED (VERIFIED)`
- **Exploit Scenario:** An executor with internet access downloads public benchmark rubrics (e.g., Hugging Face `RUBRICS.json`) to grade itself.
- **Remediation Applied:** Nexus model router/tools deny network by default with explicit allowlisted provider URLs/SSRF policy; sandbox blocks sockets; built-in deterministic evaluator uses local suites only; README documents upstream egress firewall requirement.
- **Verification Proof:** `tests/nexus/test_security_policy.py`, `tests/nexus/test_sandbox.py`, `tests/nexus/test_router.py`, `tests/nexus/test_benchmarks.py`.

### [VULN-003] Missing persistence/auth/authorization boundary prior to Nexus (platform gap)
- **Severity:** `HIGH` (platform gap)
- **Category:** Broken Access Control / Missing Authentication
- **Location:** entire upstream repo (no server existed)
- **Status:** `FIXED (VERIFIED)`
- **Remediation Applied:** Identity + scrypt + sessions/CSRF + scoped hashed API tokens + RBAC + workspace-scoped queries returning 404 for cross-workspace IDs + rate limits + body caps + security headers + immutable audit chain.
- **Verification Proof:** `tests/nexus/test_security_http.py`, `tests/nexus/test_identity.py`, `tests/nexus/test_secrets_audit.py`, `tests/nexus/test_e2e_api.py`.

### [VULN-004] Prompt injection / tool poisoning / unsafe harness content
- **Severity:** `HIGH`
- **Category:** Injection / Agent Safety
- **Location:** agent harness inputs, memory/plugin/tool manifests, evaluator/forge
- **Status:** `FIXED (VERIFIED)`
- **Remediation Applied:** Strict harness tree validation (paths, sizes, skills/subagents/scripts, injection/threat patterns), non-suppressible threat scanner rules, plugin manifests declarative-only with allowlisted operations/licenses/permissions, agent CRITICAL risk blocked, security constraint mandatory in Forge with ineligible/spurious candidates not promotable.
- **Verification Proof:** `tests/nexus/test_harness_security.py`, `tests/nexus/test_scanner_licensing.py`, `tests/nexus/test_forge.py`, `tests/nexus/test_benchmarks.py`.

### [VULN-005] Sandbox escape / network / subprocess / filesystem boundary
- **Severity:** `HIGH`
- **Category:** Sandboxing / Privilege Escalation
- **Location:** `harness2/nexus/security/sandbox.py`, tools `sandbox_python`
- **Status:** `FIXED (VERIFIED)`
- **Remediation Applied:** Resource limits, timeout + process-group kill, env allowlist, path jail with symlink/TOCTOU-safe openat-style helpers, Python audit hooks denying socket/subprocess/os.system/ctypes/out-of-jail file I/O, output caps, no shell; HIGH-risk tool requires external approval; agent allowlist/permission checks.
- **Verification Proof:** `tests/nexus/test_sandbox.py`, `tests/nexus/test_tools.py`, `tests/nexus/test_properties.py`.

### [VULN-006] SSRF / CRLF URL parser bypass and redirect escape
- **Severity:** `HIGH`
- **Category:** SSRF / Header Injection
- **Location:** `harness2/nexus/security/sandbox.py::validate_url`, `safe_http_request`
- **Status:** `FIXED (VERIFIED)`
- **Remediation Applied:** URL validation rejects non-HTTP(S) schemes, embedded credentials, ASCII whitespace/control characters (including CR/LF forms that could smuggle headers), userinfo tricks; resolves DNS and blocks private/loopback/link-local/metadata ranges; re-validates every redirect hop and blocks redirect-to-private; explicit per-provider host allowlist required for local providers.
- **Verification Proof:** `tests/nexus/test_security_policy.py::test_ssrf_url_policy`, `test_safe_http_redirect_to_private_is_blocked`, `tests/nexus/test_router.py`.

### [VULN-007] Non-owner admin could demote/change admin membership; session revoke semantics
- **Severity:** `MEDIUM`
- **Category:** Privilege Boundary / Access Control
- **Location:** `harness2/nexus/identity.py::update_member_role`, `revoke_session`
- **Status:** `FIXED (VERIFIED)`
- **Remediation Applied:** Any change touching `owner` or `admin` current/target roles now requires owner/system actor; `revoke_session` only reports True when transitioning revoked=0→1; API tokens reject empty scopes instead of silently granting read/write.
- **Verification Proof:** `tests/nexus/test_identity.py`, `tests/nexus/test_security_http.py::test_rbac_denials_and_audit`.

### [VULN-008] Task ID collision across workflows/workspaces (`UNIQUE constraint failed: tasks.id`)
- **Severity:** `MEDIUM`
- **Category:** Availability / Data Integrity
- **Location:** `harness2/nexus/storage.py` migration v3, `harness2/nexus/workflows.py`
- **Status:** `FIXED (VERIFIED)`
- **Remediation Applied:** Tasks primary key changed to `(workspace_id, workflow_id, id)` via idempotent migration v3; TaskManager queries scoped by workflow; workflow creation sorts tasks topologically before inserting dependencies; deterministic mesh runs no longer collide.
- **Verification Proof:** `tests/nexus/test_core.py`, `tests/nexus/test_mesh.py`, `tests/nexus/test_recovery.py`.

### [VULN-009] Agent import integrity bypass with empty/missing `export_hash`
- **Severity:** `MEDIUM`
- **Category:** Input Validation / Evidence Integrity
- **Location:** `harness2/nexus/agents.py::import_agent`
- **Status:** `FIXED (VERIFIED)`
- **Remediation Applied:** `export_hash` is mandatory SHA-256 over canonical unsigned export, content hash must match normalized imported harness/config; slug collisions on reimport get unique deterministic slug; tampered harness/config rejected.
- **Verification Proof:** `tests/nexus/test_agents.py::test_export_import_roundtrip_and_tamper_detection`, `tests/nexus/test_cli.py`.

### [VULN-010] Upstream legacy `hashlib.sha1` usage in deterministic run/selection helpers
- **Severity:** `MEDIUM` (accepted, non-blocking)
- **Category:** Weak Hash Algorithm (compatibility/non-authentication use)
- **Location:** `harness2/core/runmark.py:51,74`, `harness2/core/selection.py:73` (upstream files untouched)
- **Status:** `ACCEPTED (DOCUMENTED)` — not `OPEN` critical/high; scanner reports 3 MEDIUM, 0 HIGH/CRITICAL, blocking=0.
- **Analysis:** Upstream uses SHA-1 for deterministic run-mark/selection keys, not password storage, signatures or integrity authentication. Removing/changing it would break upstream compatibility/provenance; Nexus cryptographic controls use SHA-256/HMAC-SHA256/scrypt. Documented as accepted residual compatibility risk; tracked by scanner (`NEX-SEC-011`) so it remains visible.
- **Verification Proof:** `tests/nexus/test_scanner_licensing.py::test_repository_scan_has_no_open_critical_or_high_findings`.

### [VULN-011] Sensitive keys in structured log fields not redacted
- **Severity:** `LOW`
- **Category:** Sensitive Data Exposure
- **Location:** `harness2/nexus/observability.py::StructuredLogger.log`
- **Status:** `FIXED (VERIFIED)`
- **Remediation Applied:** Sensitive log keys (`api_key`, `token`, `password`, `authorization`, etc.) are forced to `[REDACTED]` before serialization in addition to string-pattern redaction; registered secrets always redacted in logs/audit/errors.
- **Verification Proof:** `tests/nexus/test_observability.py`, `tests/nexus/test_secrets_audit.py`.

### [VULN-012] Explicit empty collections silently fell back to privileged/default values
- **Severity:** `LOW`
- **Category:** Input Validation
- **Location:** `harness2/nexus/mesh.py::run`, `harness2/nexus/benchmarks.py::create_benchmark`, `harness2/nexus/identity.py::create_api_token`
- **Status:** `FIXED (VERIFIED)`
- **Remediation Applied:** `roles=[]`, `suites=[]`, and `scopes=[]` now raise `ValidationError` instead of defaulting to all roles/functional/read+write.
- **Verification Proof:** `tests/nexus/test_mesh.py`, `tests/nexus/test_benchmarks.py`, `tests/nexus/test_identity.py`.

### [VULN-013] Non-standard JSON constants (`NaN`/`Infinity`) accepted by strict parser
- **Severity:** `LOW`
- **Category:** Input Validation
- **Location:** `harness2/nexus/validation.py::parse_json_bytes`
- **Status:** `FIXED (VERIFIED)`
- **Remediation Applied:** `json.loads(..., parse_constant=reject)` rejects non-RFC JSON constants with structured `422 validation_error`; oversized/malformed/UTF-8-invalid payloads remain safely rejected.
- **Verification Proof:** `tests/nexus/test_properties.py::test_parse_json_bytes_never_evaluates_code`, `tests/nexus/test_validation.py`.

### [VULN-014] Worker registration service call lacked admin/owner role enforcement
- **Severity:** `MEDIUM`
- **Category:** Access Control (defense in depth)
- **Location:** `harness2/nexus/deploy.py::register_worker`
- **Status:** `FIXED (VERIFIED)`
- **Remediation Applied:** Service now enforces admin/owner/system role in addition to HTTP route RBAC; non-admin calls raise `PolicyError`; expiry/revocation/TLS/credential controls verified.
- **Verification Proof:** `tests/nexus/test_hybrid_deploy.py`, `tests/nexus/test_e2e_api.py`.

### [VULN-015] Memory expiry returned expired records on direct read
- **Severity:** `LOW`
- **Category:** Data Lifecycle / TTL Enforcement
- **Location:** `harness2/nexus/memory.py::get`
- **Status:** `FIXED (VERIFIED)`
- **Remediation Applied:** `purge_expired` marks TTL-expired entries as `expired` and `get()` now raises `NotFoundError` for them; update/invalidate/neighbors cannot resurrect expired entries.
- **Verification Proof:** `tests/nexus/test_memory.py`.

---

## 4. AUTOMATED SECURITY TOOLING LOG

| Tool / Command | Scope | Exit Code | Findings Summary |
| :--- | :--- | :--- | :--- |
| `python3 -m pytest -q` (baseline) | 70 upstream tests | `0` | 70 passed, 73 subtests passed |
| `pytest -q tests/nexus` | Nexus unit/integration/security/property/E2E/performance/recovery/CLI/UI | `0` | All Nexus tests passed (see `ITERATION_LOG.md` for exact count) |
| `python3 -m harness2.cli.demo --k 2` | Upstream offline demo | `0` | 2/2 tasks ok |
| `ruff check harness2/nexus tests/nexus scripts` | Nexus + tests + scripts | `0` | All checks passed |
| `python3 scripts/check_provenance.py` | 47 vendored assets | `0` | PASS 47 checksums |
| `python3 scripts/generate_sbom.py --check` | Legal/SBOM | `0` | PASS 8 files current, WorkBuddy EU restriction verified, 47 assets |
| Static security scan (`app.scanner.scan_repository`) | Whole repo (excluding tests) | `0` | 3 MEDIUM (accepted NEX-SEC-011 upstream SHA-1), 0 HIGH, 0 CRITICAL, blocking=0 |
| Secret/dangerous-pattern + threat scan | Nexus Python/JS/HTML/SQL | `0` | 0 HIGH/CRITICAL; all dynamic SQL lines parameterized/annotated |
| Browser/SPA security audit (Playwright) | 16 routes, 1440px + 375px | `0` | 0 XSS sinks (`innerHTML` absent), strict CSP self-only, no external CDNs, no overflow, 0 error cards |
| Sandbox adversarial tests | path/symlink/network/subprocess/ctypes/timeout/env/journal | `0` | All blocked as expected; process-group kill verified |

---

## 5. FINAL RELEASE SIGN-OFF

- [x] All `CRITICAL` findings resolved & verified: `YES` (0 open)
- [x] All `HIGH` findings resolved & verified: `YES` (0 open)
- [x] `MEDIUM` open findings: `0` (3 accepted upstream SHA-1 compatibility findings documented as VULN-010, non-blocking)
- [x] `LOW` open findings: `0`
- [x] Audit ledger integrity verified (`audit.verify().ok == true`); tamper detection verified.
- [x] WorkBuddy-Bench EU territorial restriction enforced (`HARNESS_NEXUS_ALLOW_WORKBUDDY=0` default; 403 `license_blocked`).
- [x] Secrets encrypted at rest; redaction verified in logs/audit/errors/provider config.
- [x] Upstream Harness² preserved: 70/70 tests, demo 2/2, provenance 47 checksums, LICENSE/notices intact.
- **Ready for Production Delivery: APPROVED**

*Signed off by `@redteam-auditor` / `@qa-verifier` — 2026-12-27. This is an engineering security audit, not a substitute for independent legal advice.*
