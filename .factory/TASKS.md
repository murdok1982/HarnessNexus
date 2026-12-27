# AUTONOMOUS EXECUTION BACKLOG

- **Project Name:** HARNESS NEXUS
- **Current Phase:** `PHASE_10_COMPLETE` (all phases verified)
- **Progress:** `22 / 22` tasks verified (`100%`) + `5 / 5` SEC-FIX remediations verified
- **State Legend:**
  - `- [ ]` Pending (Listo para ejecutar)
  - `- [~]` In Progress (Asignado a subagente activo)
  - `- [x]` Verified Done (`@qa-verifier` aprobó build + tests + AC)
  - `- [!]` Blocked (Alcanzó 3/3 reintentos — requiere intervención de `@architect`)

---

## PHASE 0: AUDITORÍA BASELINE Y PROTECCIÓN DEL REPOSITORIO

- [x] **TASK-001:** Verificar estado Git, crear rama local `feature/harness-nexus`, registrar commit upstream y generar auditoría baseline/inventario/mapa/tests/deuda.
  - **Owner:** `@architect` -> `@qa-verifier`
  - **Depends On:** `NONE`
  - **Spec Ref:** `BASELINE_AUDIT.md`, `UPSTREAM_MAP.md`
  - **Target Files:** `.factory/BASELINE_AUDIT.md`, `.factory/REPOSITORY_INVENTORY.md`, `.factory/UPSTREAM_MAP.md`, `.factory/BASELINE_TESTS.md`, `.factory/TECHNICAL_DEBT.md`
  - **Verification:** `git status`, `python3 -m pytest -q` (70 passed), `check_provenance.py`, `ruff check`
  - **Retries:** `0/3`

## PHASE 1: ESPECIFICACIÓN SDD, ARQUITECTURA, AMENAZAS Y LICENCIAS

- [x] **TASK-002:** Redactar SPEC con AC-01..AC-40, ARCHITECTURE, ROADMAP, THREAT_MODEL, SECURITY_AUDIT inicial, LICENSE_AUDIT, UPSTREAM_COMPATIBILITY, TEST_STRATEGY, PERFORMANCE_AUDIT, ITERATION_LOG, CHANGELOG y ADRs.
  - **Owner:** `@architect`
  - **Depends On:** `TASK-001`
  - **Spec Ref:** `SPEC.md`, `ARCHITECTURE.md`
  - **Target Files:** `.factory/**`, `.factory/ADR/**`
  - **Verification:** All docs exist; every AC has verification test path.
  - **Retries:** `0/3`

## PHASE 2: HARDENING BASE, PACKAGING Y CONTRATOS FUNDACIONALES

- [x] **TASK-003:** Crear estructura `harness2/nexus/` con `config.py`, `errors.py`, `validation.py` (validación estricta, sin eval/pickle, errores estructurados).
  - **Owner:** `@builder` -> `@qa-verifier`
  - **Depends On:** `TASK-002`
  - **Spec Ref:** `REQ-02`, `AC-04`, `ARCHITECTURE.md §2`
  - **Target Files:** `harness2/nexus/__init__.py`, `config.py`, `errors.py`, `validation.py`
  - **Verification:** `pytest tests/nexus/test_validation.py && ruff check harness2/nexus`
  - **Retries:** `0/3`

- [x] **TASK-004:** Actualizar `pyproject.toml` (entry point `harness-nexus`, package data, test extras opcionales), `MANIFEST.in`, `.env.example`, `.gitignore` preservando configuración upstream.
  - **Owner:** `@builder` -> `@qa-verifier`
  - **Depends On:** `TASK-003`
  - **Spec Ref:** `UPSTREAM_COMPATIBILITY.md`, `REQ-16`
  - **Target Files:** `pyproject.toml`, `MANIFEST.in`, `.env.example`, `.gitignore`
  - **Verification:** `pytest tests/test_env_example.py tests/nexus/test_upstream_regression.py`
  - **Retries:** `0/3`

- [x] **TASK-005:** Hardening opt-in de flags inseguros heredados (`proposer.py` Claude CLI, `substrate/codex.py` argv) con default seguro y tests de regresión; documentar divergencia.
  - **Owner:** `@builder` -> `@redteam-auditor` -> `@qa-verifier`
  - **Depends On:** `TASK-003`
  - **Spec Ref:** `REQ-08`, `AC-21`, `SECURITY_AUDIT.md`
  - **Target Files:** `harness2/core/proposer.py`, `harness2/substrate/codex.py`, `tests/nexus/test_upstream_hardening.py`
  - **Verification:** `pytest tests/test_subprocess_env.py tests/test_proposer_session_errors.py tests/nexus/test_upstream_hardening.py`
  - **Retries:** `0/3`

## PHASE 3: NEXUS CORE E IDENTIDAD/SEGURIDAD DE PLATAFORMA

- [x] **TASK-006:** Implementar `storage.py` (SQLite WAL, migraciones, transacciones, workspace scoping, triggers audit inmutables) y `audit.py` (hash chain, redaction).
  - **Owner:** `@builder` -> `@qa-verifier`
  - **Depends On:** `TASK-003`
  - **Spec Ref:** `REQ-02`, `AC-02`, `AC-20`
  - **Target Files:** `harness2/nexus/storage.py`, `audit.py`, `tests/nexus/test_core.py`, `tests/nexus/test_secrets_audit.py`
  - **Verification:** `pytest tests/nexus/test_core.py tests/nexus/test_secrets_audit.py`
  - **Retries:** `0/3`

- [x] **TASK-007:** Implementar `identity.py` (bootstrap sin credenciales fijas, scrypt, sesiones, CSRF, API tokens, RBAC, memberships) y `events.py` (event bus persistido + suscriptores).
  - **Owner:** `@builder` -> `@qa-verifier`
  - **Depends On:** `TASK-006`
  - **Spec Ref:** `REQ-03`, `AC-05`, `AC-06`
  - **Target Files:** `harness2/nexus/identity.py`, `events.py`, `tests/nexus/test_identity.py`
  - **Verification:** `pytest tests/nexus/test_identity.py`
  - **Retries:** `0/3`

- [x] **TASK-008:** Implementar `workflows.py` (DAG engine, dependencias, reintentos, cancelación, detección ciclos, TaskManager, ExecutionRegistry) y `observability.py` base (logs JSON redactados, spans, métricas, timeline, costes).
  - **Owner:** `@builder` -> `@qa-verifier`
  - **Depends On:** `TASK-007`
  - **Spec Ref:** `REQ-02`, `AC-03`, `REQ-12`, `AC-28`
  - **Target Files:** `harness2/nexus/workflows.py`, `observability.py`, `tests/nexus/test_core.py`, `tests/nexus/test_observability.py`
  - **Verification:** `pytest tests/nexus/test_core.py tests/nexus/test_observability.py`
  - **Retries:** `0/3`

## PHASE 4: SECURITY GUARDIAN

- [x] **TASK-009:** Implementar `security/policy.py` (matriz LOW/MEDIUM/HIGH/CRITICAL, PolicyEngine, approvals externos, prohibición auto-aprobación, tokens single-use/expiración, Tool Permission Manager).
  - **Owner:** `@builder` -> `@qa-verifier`
  - **Depends On:** `TASK-007`
  - **Spec Ref:** `REQ-08`, `AC-17`
  - **Target Files:** `harness2/nexus/security/policy.py`, `tests/nexus/test_security_policy.py`
  - **Verification:** `pytest tests/nexus/test_security_policy.py`
  - **Retries:** `0/3`

- [x] **TASK-010:** Implementar `security/secrets.py` (cifrado autenticado en reposo, master key 0600/env, TTL temporales, redacción) y `security/sandbox.py` (rlimits, env allowlist, path jail, symlink/TOCTOU, Python audit hook, URL/SSRF policy, safe writes, process-group kill).
  - **Owner:** `@builder` -> `@qa-verifier`
  - **Depends On:** `TASK-006`
  - **Spec Ref:** `REQ-08`, `AC-18`, `AC-19`, `AC-20`
  - **Target Files:** `harness2/nexus/security/secrets.py`, `sandbox.py`, `tests/nexus/test_sandbox.py`
  - **Verification:** `pytest tests/nexus/test_sandbox.py tests/nexus/test_secrets_audit.py`
  - **Retries:** `0/3`

- [x] **TASK-011:** Implementar `security/scanner.py` (scan estático, patrones peligrosos, secretos, licencias, threat detection prompt injection/tool poisoning) y `harness.py` (surface Nexus, plantillas c1..c8, validación/I/O seguros).
  - **Owner:** `@builder` -> `@redteam-auditor` -> `@qa-verifier`
  - **Depends On:** `TASK-009`, `TASK-010`
  - **Spec Ref:** `REQ-04`, `AC-08`, `AC-21`
  - **Target Files:** `harness2/nexus/security/scanner.py`, `harness.py`, `tests/nexus/test_harness_security.py`
  - **Verification:** `pytest tests/nexus/test_harness_security.py tests/nexus/test_scanner_licensing.py`
  - **Retries:** `0/3`

## PHASE 5: AGENT FACTORY, MEMORY Y MULTI-AGENT MESH

- [x] **TASK-012:** Implementar `agents.py` (plantillas, creación, versionado inmutable con hash, update/clone/rollback, export/import estricto) integrado con Memory/EventBus/Audit.
  - **Owner:** `@builder` -> `@qa-verifier`
  - **Depends On:** `TASK-011`
  - **Spec Ref:** `REQ-04`, `AC-07`
  - **Target Files:** `harness2/nexus/agents.py`, `tests/nexus/test_agents.py`
  - **Verification:** `pytest tests/nexus/test_agents.py`
  - **Retries:** `0/3`

- [x] **TASK-013:** Implementar `memory.py` (5 tipos, provenance/confidence/importance/tags, TTL, versionado/history, invalidación, contradicciones, knowledge graph, retrieval contextual).
  - **Owner:** `@builder` -> `@qa-verifier`
  - **Depends On:** `TASK-007`
  - **Spec Ref:** `REQ-06`, `AC-13`, `AC-14`
  - **Target Files:** `harness2/nexus/memory.py`, `tests/nexus/test_memory.py`
  - **Verification:** `pytest tests/nexus/test_memory.py`
  - **Retries:** `0/3`

- [x] **TASK-014:** Implementar `tools.py` (registro de capacidades, permisos, plugins declarativos, skills, builtin tools seguras, MCP stdio client) y `router.py` (adaptadores Ollama/llama.cpp/OpenAI-compatible, routing, fallback, circuit breaker, caché TTL, budgets, SSRF-safe).
  - **Owner:** `@builder` -> `@qa-verifier`
  - **Depends On:** `TASK-011`, `TASK-010`
  - **Spec Ref:** `REQ-10`, `REQ-11`, `AC-24..AC-27`
  - **Target Files:** `harness2/nexus/tools.py`, `router.py`, `tests/nexus/test_tools.py`, `tests/nexus/test_router.py`
  - **Verification:** `pytest tests/nexus/test_tools.py tests/nexus/test_router.py`
  - **Retries:** `0/3`

- [x] **TASK-015:** Implementar `mesh.py` (roles, coordinación jerárquica, message bus, delegación con permisos atenuados, budgets, límites de profundidad, prevención ciclos/deadlocks, integración memoria/ejecuciones/eventos).
  - **Owner:** `@builder` -> `@qa-verifier`
  - **Depends On:** `TASK-013`, `TASK-014`, `TASK-012`
  - **Spec Ref:** `REQ-07`, `AC-15`, `AC-16`
  - **Target Files:** `harness2/nexus/mesh.py`, `tests/nexus/test_mesh.py`
  - **Verification:** `pytest tests/nexus/test_mesh.py`
  - **Retries:** `0/3`

## PHASE 6: RECURSIVE FORGE Y BENCHMARK LAB

- [x] **TASK-016:** Implementar `evaluators.py` (evaluador independiente, suite local funcional, adversarial y regresión, métricas multiobjetivo, coste/latencia/robustez/cobertura) y `benchmarks.py` (manager, runs reproducibles, comparación, reportes JSON/Markdown).
  - **Owner:** `@builder` -> `@qa-verifier`
  - **Depends On:** `TASK-010`, `TASK-011`, `TASK-012`
  - **Spec Ref:** `REQ-09`, `AC-22`, `AC-23`
  - **Target Files:** `harness2/nexus/evaluators.py`, `benchmarks.py`, `tests/nexus/test_benchmarks.py`
  - **Verification:** `pytest tests/nexus/test_benchmarks.py`
  - **Retries:** `0/3`

- [x] **TASK-017:** Implementar `forge.py` (mutaciones controladas, beam/parallel/sequential, Pareto, ablation, holdout/detección mejoras espurias, regresión, rollback, BayesianOptimizer, registro completo de experimentos/evidencias, integración memoria/audit/events/observability).
  - **Owner:** `@builder` -> `@qa-verifier`
  - **Depends On:** `TASK-016`, `TASK-013`, `TASK-015`
  - **Spec Ref:** `REQ-05`, `AC-09..AC-12`
  - **Target Files:** `harness2/nexus/forge.py`, `tests/nexus/test_forge.py`
  - **Verification:** `pytest tests/nexus/test_forge.py`
  - **Retries:** `0/3`

## PHASE 7: OBSERVABILIDAD FINAL Y DESPLIEGUE HÍBRIDO

- [x] **TASK-018:** Completar `observability.py` (diagnostics DB/WAL/audit, cost monitor, timeline query, redacción global) y `deploy.py` (local mode, worker remoto HMAC/TLS, sync selectivo por clasificación, credenciales temporales, backup/restore).
  - **Owner:** `@builder` -> `@qa-verifier`
  - **Depends On:** `TASK-008`, `TASK-010`, `TASK-017`
  - **Spec Ref:** `REQ-12`, `REQ-14`, `AC-28`, `AC-32..AC-34`
  - **Target Files:** `harness2/nexus/observability.py`, `deploy.py`, `tests/nexus/test_observability.py`, `tests/nexus/test_hybrid_deploy.py`, `tests/nexus/test_recovery.py`
  - **Verification:** `pytest tests/nexus/test_observability.py tests/nexus/test_hybrid_deploy.py tests/nexus/test_recovery.py`
  - **Retries:** `0/3`

## PHASE 8: CONTROL CENTER API + SPA

- [x] **TASK-019:** Implementar `server.py` (ThreadingHTTPServer, middleware seguridad/CSP/CSRF/rate-limit/body-size/request-id/errores seguros, auth/workspace, rutas REST completas, estáticos seguros) y `cli.py` (`init/serve/agent/forge/bench/memory/audit/doctor/sbom/worker`).
  - **Owner:** `@builder` -> `@qa-verifier`
  - **Depends On:** `TASK-012..TASK-018`
  - **Spec Ref:** `REQ-13`, `AC-29..AC-31`, `ARCHITECTURE.md §4`
  - **Target Files:** `harness2/nexus/server.py`, `cli.py`, `tests/nexus/test_security_http.py`, `tests/nexus/test_e2e_api.py`, `tests/nexus/test_cli.py`
  - **Verification:** `pytest tests/nexus/test_security_http.py tests/nexus/test_e2e_api.py tests/nexus/test_cli.py`
  - **Retries:** `0/3`

- [x] **TASK-020:** Implementar SPA Control Center (`web/index.html`, `styles.css`, `app.js`, `views/*.js`) con todas las vistas conectadas a API real, design tokens, estados loading/empty/error, responsive y accesibilidad.
  - **Owner:** `@builder` -> `@ui-artisan` -> `@qa-verifier`
  - **Depends On:** `TASK-019`
  - **Spec Ref:** `SPEC.md §4`, `AC-29`, `AC-30`
  - **Target Files:** `harness2/nexus/web/**`, `tests/nexus/test_control_center.py`
  - **Verification:** `pytest tests/nexus/test_control_center.py`; browser audit at 375/768/1440 if available
  - **Retries:** `0/3`

## PHASE 9: LEGAL, SBOM, RENDIMIENTO, PROPIEDADES Y AUDITORÍA FINAL

- [x] **TASK-021:** Generar legal docs (`THIRD_PARTY_NOTICES.md`, `docs/legal/*`), `scripts/generate_sbom.py`, SBOM SPDX/CycloneDX, y tests de licencias/WorkBuddy restriction.
  - **Owner:** `@builder` -> `@qa-verifier`
  - **Depends On:** `TASK-004`
  - **Spec Ref:** `REQ-15`, `AC-35`, `AC-36`
  - **Target Files:** `THIRD_PARTY_NOTICES.md`, `docs/legal/**`, `sbom/**`, `scripts/generate_sbom.py`, `tests/nexus/test_scanner_licensing.py`
  - **Verification:** `pytest tests/nexus/test_scanner_licensing.py && python3 scripts/generate_sbom.py --check`
  - **Retries:** `0/3`

- [x] **TASK-022:** Añadir tests property-based (Hypothesis), performance, recovery, adversarial y quality gates; actualizar README y docs Nexus; redteam audit y remediación; verificación final Python 3.12 + ruff + upstream.
  - **Owner:** `@builder` -> `@redteam-auditor` -> `@qa-verifier`
  - **Depends On:** `TASK-020`, `TASK-021`
  - **Spec Ref:** `REQ-16`, `AC-37..AC-40`
  - **Target Files:** `tests/nexus/*`, `README.md`, `docs/nexus/**`, `.factory/SECURITY_AUDIT.md`, `.factory/ITERATION_LOG.md`
  - **Verification:** `/tmp/opencode/nexus-venv/bin/python -m pytest -q && ruff check ... && check_provenance.py`
  - **Retries:** `0/3`

---

## DYNAMIC SECURITY & QA REMEDIATION QUEUE

> `@redteam-auditor` o `@qa-verifier` añaden aquí tareas `SEC-FIX-XXX` si detectan fallos antes del Exit Gate.

- [x] **SEC-FIX-001:** Hardening de autorización de roles y sesiones (`update_member_role` bloquea cambios sobre roles admin/owner por no-owners; `revoke_session` devuelve `False` si ya estaba revocada; API tokens rechazan `scopes=[]`). Evidencia: `tests/nexus/test_identity.py`, `test_security_http.py`.
- [x] **SEC-FIX-002:** Rechazo de URLs con CR/LF/whitespace/control en `validate_url` (inyección de cabeceras/CRLF), manteniendo allowlist explícita para proveedores locales. Evidencia: `tests/nexus/test_security_policy.py`, `test_router.py`.
- [x] **SEC-FIX-003:** Aislamiento de tareas/ejecuciones: PK compuesta `(workspace_id, workflow_id, id)` + migración v3 y orden topológico al crear workflows; evita colisiones entre runs/workspaces y errores de dependencias. Evidencia: `tests/nexus/test_core.py`, `test_mesh.py`, `test_recovery.py`.
- [x] **SEC-FIX-004:** Integridad de importación de agentes: `export_hash` obligatorio y verificado, `content_hash` revalidado, slug único al reimportar; `get()` de memoria expirada devuelve 404; JSON estricto rechaza `NaN`/`Infinity`. Evidencia: `tests/nexus/test_agents.py`, `test_memory.py`, `test_properties.py`.
- [x] **SEC-FIX-005:** Endurecimiento de validación y despliegue híbrido: `register_worker` exige rol admin/owner en servicio; `roles=[]` y `suites=[]` rechazados explícitamente; redacción de claves sensibles en logs estructurados; `check_sbom`/`generate_sbom` expuestos y CLI `sbom` operativo; `--mode beam` habilitado en CLI Forge. Evidencia: `tests/nexus/test_hybrid_deploy.py`, `test_mesh.py`, `test_benchmarks.py`, `test_observability.py`, `test_cli.py`.

---

## CIRCUIT BREAKER & FAILURE ESCALATION LOG

| Task ID | Attempt | Failure Symptom / Stack Trace Summary | Root Cause & Architectural Fix (`@architect`) |
| :--- | :--- | :--- | :--- |
| TASK-017 | 1/3 | `ValueError: mode must be one of parallel, sequential` al probar beam search | Faltaba modo `beam` en `EXPERIMENT_MODES`/CLI; se implementó beam pool multi-padre y evidencia completa de parámetros/errores |
| TASK-006 | 1/3 | `sqlite3.IntegrityError: UNIQUE constraint failed: tasks.id` en segundo run mesh | PK global de tareas; migración v3 con PK compuesta `(workspace_id, workflow_id, id)`, scoping en TaskManager y orden topológico |
| TASK-010 | 1/3 | `BrokenPipeError` intermitente al probar body cap de 1 MiB | Test cliente enviaba payload grande tras rechazo temprano del servidor; prueba determinista con `Content-Length` sobre cap (el servidor rechaza antes de leer) |
| TASK-016 | 1/3 | `SUITES=[]` y `roles=[]` caían a defaults silenciosos | Validación explícita de listas vacías en `create_benchmark` y `mesh.run` |
| TASK-019 | 1/3 | CLI `sbom --check` -> `AttributeError: check_sbom` | Script legal no exponía helpers; se añadieron `check_sbom`/`generate_sbom` y se validó CLI end-to-end |
