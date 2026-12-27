# LICENSE AUDIT — HARNESS NEXUS (BASELINE + IMPLEMENTATION PLAN)

- **Status:** `FINAL AUDIT COMPLETE` — legal review documented; offline verification performed; pending external dataset/model licenses remain explicitly marked PENDING (not falsely claimed complete).
- **Date:** 2026-12-27
- **Scope:** repository files, vendored third_party assets, Python dependencies, datasets, models, plugins.

## 1. Repository License
- `LICENSE`: Apache License 2.0, Copyright Google LLC. Preserved verbatim. Apache-2.0 permits derivative works, redistribution, modification with notices, patent grant; requires preserving LICENSE, copyright/attribution notices and NOTICE if present, stating significant changes.
- Top-level `NOTICE`: absent in upstream. Nexus adds `THIRD_PARTY_NOTICES.md` documenting upstream attribution and third-party notices (does not replace LICENSE).
- File headers: upstream source files carry Apache-2.0 SPDX-style headers; preserved. New Nexus files use Apache-2.0-compatible headers or repo license; no copyright notices removed.

## 2. Third-Party Components (bundled / pinned)

| Component | Origin | License | Compatible with Apache-2.0 distribution? | Restriction / Action |
|---|---|---|---|---|
| job-bench-eval (derived runners, patches) | Job-Bench/job-bench-eval `fa03a17f…` | Apache-2.0 | Yes | Preserve LICENSE/PROVENANCE; attribution in notices. |
| harvey-labs (derived runners, patch) | harveyai/harvey-labs `b58a28ae…` | MIT | Yes | Preserve copyright/license; notices. |
| opencode (patch only; runtime downloaded at setup) | anomalyco/opencode `23fb5e05…` | MIT | Yes | Preserve copyright/license; not bundled runtime. |
| workbuddy-bench (derived runners/configs/patch/license) | Tencent/workbuddy-bench `b516950b…` | Custom Tencent License with **territorial limitation: NOT INTENDED FOR USE WITHIN THE EUROPEAN UNION** | **Conditional / restricted** | Not bundled into Nexus default flows; never auto-downloaded/enabled; EU restriction prominently surfaced and enforced by policy/licensing test. Requires legal review before any EU use/redistribution. Retain original license/provenance. |
| `[render]` openpyxl, python-pptx | PyPI | MIT | Yes | Optional upstream only; not Nexus runtime. |
| `[bridge]` litellm 1.95.0, fastapi 0.139.2, google-auth 2.56.3 | PyPI | MIT / MIT / Apache-2.0 | Yes | Optional upstream bridge only; pinned by upstream; not installed by Nexus local mode. |
| pytest / hypothesis (test extras) | PyPI | MIT / MPL-2.0 | Yes (MPL-2.0 file-level copyleft compatible for test tooling, not distributed runtime) | Dev/test only. |
| Nexus runtime | Python stdlib (PSF-2.0) | PSF-2.0 | Yes | No third-party runtime dependency added. |

## 3. Datasets & Models
- **JobBench dataset** (`JobBench/job-bench` on Hugging Face): downloaded by upstream setup at runtime; license not bundled in repo; **PENDING legal confirmation** — not redistributed by Nexus. See `docs/legal/DATASET_LICENSES.md`.
- **LAB tasks** (`harveyai/harvey-labs`): downloaded from pinned MIT repo checkout; task source licenses may inherit repo MIT but individual task content not independently verified; **PENDING review**.
- **WorkBuddy-Bench datasets** (`tencent/workbuddy-bench` subsets): custom Tencent license territorial restriction; **RESTRICTED**, not downloaded/used by Nexus tests/defaults.
- **Models**: no model weights bundled. Users configure local (Ollama, llama.cpp) or API providers; each model retains its own license/terms. Nexus does not assert model license compatibility; model registry records `license` metadata and router policy can block unapproved models. See `docs/legal/MODEL_LICENSES.md`.

## 4. Dependency Policy
- Runtime additions must be justified, license-compatible (allowlist: Apache-2.0, MIT, BSD-2/3, ISC, PSF-2.0, MPL-2.0 for dev-only), pinned, and SBOM-registered.
- Unknown or restricted licenses are blocked by plugin/license validation (`security/scanner.py` license gate).
- No new runtime dependencies are introduced by Nexus; stdlib-only.

## 5. Deliverables
- `THIRD_PARTY_NOTICES.md`
- `docs/legal/THIRD_PARTY_COMPONENTS.csv`
- `docs/legal/LICENSE_COMPATIBILITY_MATRIX.md`
- `docs/legal/UPSTREAM_ORIGIN_REGISTER.md`
- `docs/legal/DATASET_LICENSES.md`
- `docs/legal/MODEL_LICENSES.md`
- `sbom/harness-nexus.spdx.json`
- `sbom/harness-nexus.cdx.json`

## 6. Honest Legal Status
This is an engineering license audit, not legal advice. Dataset and model terms remain pending/unknown unless explicitly verified; WorkBuddy-Bench is restricted and disabled by default. No claim of "complete legal clearance" is made.

## 7. Final Verification (2026-12-27)
- `python scripts/generate_sbom.py --check`: PASS — 8 legal/SBOM files current, 47 asset checksums verified, WorkBuddy EU restriction text enforced.
- `python scripts/check_provenance.py`: PASS — 47 vendored release asset checksums unchanged.
- `THIRD_PARTY_NOTICES.md`, `docs/legal/THIRD_PARTY_COMPONENTS.csv`, `docs/legal/LICENSE_COMPATIBILITY_MATRIX.md`, `docs/legal/UPSTREAM_ORIGIN_REGISTER.md`, `docs/legal/DATASET_LICENSES.md`, `docs/legal/MODEL_LICENSES.md` generated deterministically by `scripts/generate_sbom.py`.
- `sbom/harness-nexus.spdx.json` (SPDX-2.3) and `sbom/harness-nexus.cdx.json` (CycloneDX 1.5) parse as valid JSON, list upstream/Nexus/optional components and flag WorkBuddy-Bench as `restricted` with EU territorial notice.
- WorkBuddy-Bench remains disabled by default (`HARNESS_NEXUS_ALLOW_WORKBUDDY=0`), is never bundled/downloaded by init/tests, and execution requests return `403 license_blocked` unless explicit opt-in is supplied (and even then no assets are fetched).
- Dataset/model license unknowns (JobBench, LAB, external models) remain `PENDING`; no claim of complete legal clearance is made. This is an engineering audit, not legal advice.
