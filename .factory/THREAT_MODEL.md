# THREAT MODEL — HARNESS NEXUS

## 1. Assets
- Workspace data: agents, immutable harness versions, experiments/evidence, memory entries, benchmark results, executions/traces.
- Credentials: user passwords (scrypt hashes), session/CSRF tokens, API tokens, model provider secrets, temporary worker credentials, master key file.
- Audit ledger integrity and evaluation integrity (benchmark results, security constraint decisions).
- Host filesystem/process/network resources during sandboxed script/tool execution.
- Upstream Harness² benchmark runs and provenance/license integrity.

## 2. Trust Boundaries
1. Browser/client ↔ Control Center HTTP API (untrusted input, cookies/Bearer, CSRF).
2. API ↔ SQLite store (trusted local DB; queries parameterized; audit triggers).
3. Agent/model outputs ↔ tool execution (untrusted model output; must pass policy/permissions/sandbox).
4. External content (prompts, files, HTTP responses, MCP servers, plugins) ↔ agent context (tainted untrusted data; prompt injection/tool poisoning).
5. Workspace A ↔ Workspace B (strict row scoping; membership checks; 404 non-disclosure).
6. Local host ↔ remote worker (TLS + HMAC signed envelopes; classification-based selective sync).
7. Sandboxed script child process ↔ host (rlimits, env allowlist, path jail, audit hook, network deny; container is defense-in-depth not sole boundary).
8. Upstream benchmark vendored runners ↔ host (benchmark-only opt-in; unsafe flags gated; never default in Nexus).

## 3. Actors & Capabilities
- **Anonymous attacker:** no credentials; can reach health/login/static only; attempts credential stuffing, CSRF, XSS, path traversal, DoS.
- **Viewer/member user:** authenticated; may attempt IDOR across workspaces, privilege escalation, SSRF via tools, malicious plugin/harness/memory, prompt injection.
- **Compromised agent/model:** can emit arbitrary tool calls/prompts; constrained to attenuated permissions, risk matrix, sandbox, mandatory approvals, audit.
- **Malicious remote worker/network attacker:** attempts replay, tampering, downgrade, exfiltration of confidential data via sync.
- **Malicious local process/filesystem:** attempts symlink/TOCTOU escape, secret file read, audit tampering.
- **Insider/admin:** limited by immutable security policy constants, hash-chained audit, agent self-approval ban, no secret plaintext logging.

## 4. Threat Register (STRIDE + AppSec)

| ID | Category | Threat | Likelihood | Impact | Mitigation | Verification |
|---|---|---|---|---|---|---|
| TM-01 | Injection | SQL injection via filters/IDs | Medium | High | Parameterized SQL everywhere; strict schema validation; no string SQL concat. | SQLi payload tests in `test_security_http.py` |
| TM-02 | Injection/SSRF | Tool HTTP fetch or provider URL reaches localhost/metadata/private networks or follows redirect | High | High | URL policy: scheme allowlist, DNS resolve, block private/loopback/link-local/metadata; revalidate redirects; size/time caps; explicit local provider allowlist only. | `test_ssrf_url_policy` + router tests |
| TM-03 | Injection | Command injection via scripts/tools/plugins | High | Critical | No `shell=True`; argv lists; allowlisted commands; sandboxed Python runner; plugin manifests declarative; no eval/pickle. | `test_sandbox.py`, scanner |
| TM-04 | Path Traversal / Symlink / TOCTOU | Harness/tool/memory file ops escape workspace or follow symlink | High | High | `safe_path` normalized root check + `O_NOFOLLOW` + component symlink rejection + atomic replace; temp dir jail. | `test_sandbox.py`, `test_harness_security.py` |
| TM-05 | Broken Access Control | IDOR across workspaces; role escalation; agent self-approval | High | Critical | Workspace scoping on every query; membership check; 404 non-disclosure; role checks; approver != requester; agent never approves; CRITICAL deny. | `test_security_http.py`, `test_security_policy.py` |
| TM-06 | Auth/Session | Credential stuffing, session fixation, CSRF, weak password hash | Medium | High | scrypt hashes; random hashed session tokens; HttpOnly SameSite=Strict; CSRF token; login rate limit; token expiry/revocation. | `test_security_http.py`, `test_identity.py` |
| TM-07 | XSS | Stored/reflected XSS in SPA/API errors | Medium | High | Escape all interpolated user data; DOM textContent; strict CSP `'self'`; nosniff; no inline script; JSON content type. | `test_control_center.py`, browser/UI audit |
| TM-08 | Secret Exposure | Secrets logged, returned in API/errors/audit, hardcoded in repo | Medium | High | SecretManager encrypted envelope; temp secrets TTL; redaction patterns + registered secret values; no secrets in prompts/logs; scanner. | `test_secrets_audit.py`, scanner |
| TM-09 | Deserialization | Unsafe pickle/yaml/eval loading of plugins/exports | Medium | Critical | JSON-only parsing; strict schema; no pickle/eval/exec; import size caps; script compile + scanner. | `test_harness_security.py`, scanner |
| TM-10 | Prompt Injection / Tool Poisoning | Untrusted content overrides system instructions or injects malicious tool outputs | High | High | Threat detector flags/taints inputs; guardrails templates; tool output sanitized/data-framed; high-risk tools require approval; MCP manifest validation. | adversarial tests in `test_benchmarks.py`, `test_scanner_licensing.py` |
| TM-11 | Sandbox Escape / DoS | Script reads host files, opens sockets, spawns processes, forks/OOMs, hangs | High | High | Python audit hook, env allowlist, rlimits CPU/AS/FSIZE/NPROC/NOFILE, timeout + killpg, output caps, cwd jail; no network unless allowed; container optional extra. | `test_sandbox.py` |
| TM-12 | Audit Tampering | Attacker edits/deletes audit rows or rewrites ledger | Medium | High | Hash chain + DB triggers blocking UPDATE/DELETE; verification endpoint/test detects tamper; diagnostics head anchor. | `test_secrets_audit.py`, `test_recovery.py` |
| TM-13 | SSRF / Remote Worker | Unsigned/replayed/tampered job; plaintext transport; confidential data exfiltration | Medium | High | TLS required for remote, HMAC-SHA256 signed envelopes with timestamp/nonce/expiry, replay protection, classification sync allowlist (never auto-sync confidential/secret), short-lived tokens. | `test_hybrid_deploy.py` |
| TM-14 | Supply Chain / Licensing | Malicious/incompatible plugin/tool/dependency; WorkBuddy EU license violation | Medium | High | Plugin manifest provenance/version validation; license allowlist check; SBOM SPDX/CycloneDX; WorkBuddy blocked by default with EU restriction; no runtime deps. | `test_tools.py`, `test_scanner_licensing.py` |
| TM-15 | Overfitting / Evaluation Tampering | Proposer self-grades, benchmark leak, spurious improvement promoted | Medium | High | Independent evaluator; mandatory security gate; holdout split + seed stability; ablation; audit/hash evidence; CRITICAL deny altering evaluations. | `test_forge.py` |
| TM-16 | DoS | Large body, expensive regex, many concurrent requests, unbounded task loops | Medium | Medium | 1 MiB body cap, request timeouts, rate limits, task budget/depth limits, bounded retrieval/pagination, SQLite busy timeout. | `test_security_http.py`, `test_performance.py` |
| TM-17 | Info Disclosure | Stack traces/paths/versions leaked in errors | Medium | Medium | Central error handler returns code/message/requestId; logs internal redacted; no debug in production responses. | `test_security_http.py` |
| TM-18 | Dependency / Upstream Risk | Unsafe benchmark executor flags (`--dangerously-*`), unrestricted network in upstream benchmarks | High | High | Opt-in guards in first-party modules; safe defaults; Nexus never uses unsafe flags; vendor assets documented and not used by Nexus flows; scanner flags regressions. | `test_upstream_hardening.py`, scanner |

## 5. Non-Modifiable Security Boundaries
Agents/API clients cannot modify risk matrix constants, disable audit, adjust approvals, disable sandbox, or alter benchmark evaluations. Such actions are CRITICAL and hard-denied + audited. Workspace config API only accepts display/runtime preferences (e.g., default model, retention), never security-control disable flags.
