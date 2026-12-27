# ADR-002: Zero-dependency stdlib local-first runtime (SQLite WAL + ThreadingHTTPServer)

- **Status:** Accepted
- **Date:** 2026-12-27
- **Context:** Harness² declares `dependencies = []` and local-first demo works offline. The environment has FastAPI/Pydantic/SQLAlchemy installed for Python 3.14 but project targets 3.12–3.13 and local mode must work without cloud, Docker, Node or external installs. Adding a web framework/ORM duplicates existing stdlib capabilities and enlarges supply-chain surface. Security requirements demand strict validation and safe HTTP defaults.
- **Decision:** Implement Nexus runtime using Python stdlib only: `sqlite3` (WAL, foreign keys, triggers), `http.server.ThreadingHTTPServer`, `urllib`, `ssl`, `hmac`, `hashlib.scrypt`, `resource`, `contextvars`. Provide strict custom schema validators and centralized error handling. Keep FastAPI/Pydantic/SQLAlchemy as optional upstream bridge/available stack, not required. Offer JSON Schema generation for API contracts.
- **Consequences:** Offline installability, minimal CVE surface, works on stock Python 3.12+. Tradeoff: custom HTTP router/validator must be rigorously tested (covered by security/E2E/property tests); no automatic OpenAPI docs server (we expose `/api/v1/schema` JSON schema document generated from validation definitions).
