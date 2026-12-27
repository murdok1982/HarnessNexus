# LICENSE COMPATIBILITY MATRIX — HARNESS NEXUS

- **Date:** 2026-12-27
- **Project license:** Apache-2.0 (LICENSE preserved from upstream Harness², Copyright Google LLC)
- **Engineering audit only — not legal advice.**

## Compatibility table

| Component / Dependency | License | Usage | Apache-2.0 distribution compatibility | Decision |
| :--- | :--- | :--- | :--- | :--- |
| Harness² upstream | Apache-2.0 | Bundled upstream core | Compatible | Approved; LICENSE/NOTICE preserved; changes documented |
| job-bench-eval overlay | Apache-2.0 | Bundled runner/patches | Compatible | Approved |
| harvey-labs overlay | MIT | Bundled runner/patches | Compatible (permissive, notice required) | Approved |
| opencode patches | MIT | Patch + license only; no runtime bundled | Compatible | Approved |
| WorkBuddy-Bench runner/license | Custom Tencent License with EU territorial restriction | VENDOR preserved, disabled | **Incompatible / restricted for default distribution** | **Blocked by default**; opt-in only with env flag and legal review |
| CPython stdlib | PSF-2.0 | Mandatory runtime | Compatible | Approved |
| pytest | MIT | Dev/test only | Compatible | Approved (not distributed runtime) |
| hypothesis | MPL-2.0 | Dev/test only | Compatible for file-level use; not runtime | Approved (dev only) |
| ruff | MIT | Dev/test only | Compatible | Approved (not distributed runtime) |
| openpyxl / python-pptx | MIT | Optional upstream render extra | Compatible | Approved (optional, not Nexus runtime) |
| litellm / fastapi | MIT | Optional upstream bridge extra | Compatible | Approved (optional, not Nexus runtime) |
| google-auth | Apache-2.0 | Optional upstream bridge extra | Compatible | Approved (optional, not Nexus runtime) |
| Unknown / unlisted dependency | Unknown | Any | **Rejected** | Blocked by license validation gate |

## Policy

1. Runtime additions require an allowlisted license (Apache-2.0, MIT, BSD-2/3,
   ISC, PSF-2.0; MPL-2.0 dev-only), pinning, and SBOM registration.
2. `LicenseRef-*` and EU-territorial-restricted components are never enabled by
   default; WorkBuddy-Bench requires explicit operator opt-in and legal review.
3. Unknown licenses are rejected by plugin/manifest validation and licensing
   tests.
