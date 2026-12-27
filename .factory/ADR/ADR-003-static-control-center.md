# ADR-003: Self-contained static SPA Control Center (no React/Vite build)

- **Status:** Accepted
- **Date:** 2026-12-27
- **Context:** User lists React/TypeScript/Vite as stack to evaluate. Environment has Node 22 but no npm/npmjs/corepack; local-first/offline requirement and strict CSP favor minimal tooling. Control Center must be professional, responsive, accessible, connected to real APIs, with loading/empty/error states across 16 views.
- **Decision:** Build a static ES-module SPA (`harness2/nexus/web/index.html`, `styles.css`, `app.js`, `views/*.js`) served by the Python API with strict CSP (`script-src 'self'`, `style-src 'self'`, no CDNs), zero npm packages, no build step. Use design tokens, semantic HTML, DOM-safe rendering (`textContent`/`escapeHtml`), reusable skeleton/empty/error components, pure CSS/SVG charts, hash routing, fetch wrapper with CSRF/401/429 handling.
- **Consequences:** Works offline from wheel/source; no Node supply-chain risk; small fast bundle; testable via HTTP + browser. Tradeoff: no TypeScript compiler/type checking on frontend; mitigated by strict JSDoc-style contracts, static asset tests, and browser/UI audit. If a future team adopts React/Vite, API contracts remain stable.
