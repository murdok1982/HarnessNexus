# THIRD-PARTY NOTICES — HARNESS NEXUS

HARNESS NEXUS is an additive derivative built on **Harness²** (upstream
`google-research/harness2`, Apache License 2.0, Copyright Google LLC). The
original `LICENSE` file is preserved verbatim at the repository root.

Nexus modifies upstream files only minimally (packaging metadata, optional
environment hardening in `harness2/core/proposer.py` and
`harness2/substrate/codex.py`). All upstream copyright and license notices are
retained. Significant changes are documented in `.factory/UPSTREAM_COMPATIBILITY.md`
and `.factory/CHANGELOG.md`.

## Bundled third-party runners and patches

| Component | Origin | License | Status |
| :--- | :--- | :--- | :--- |
| job-bench-eval | Job-Bench/job-bench-eval @ fa03a17 | Apache-2.0 | Approved; LICENSE and PROVENANCE.md preserved in `third_party/jb_runner/` |
| harvey-labs | harveyai/harvey-labs @ b58a28a | MIT | Approved; LICENSE and PROVENANCE.md preserved in `third_party/lab_runner/` |
| opencode | anomalyco/opencode @ 23fb5e0 | MIT | Approved; patch and license only in `third_party/patches/` and `third_party/licenses/` |
| workbuddy-bench | Tencent/workbuddy-bench @ b516950 | Custom Tencent License with EU territorial restriction | **RESTRICTED** — not enabled or automatically used by Nexus; see below |

## WorkBuddy-Bench territorial restriction

The bundled WorkBuddy-Bench runner, patch and license under `third_party/wb_runner/`,
`third_party/patches/workbuddy-bench-runtime.diff` and
`third_party/licenses/workbuddy-bench.LICENSE` are preserved unmodified. That
license states the material is **NOT INTENDED FOR USE WITHIN THE EUROPEAN
UNION**. HARNESS NEXUS does not bundle WorkBuddy-Bench into default flows, does
not install or download it during `init`, tests or local mode, and blocks it
unless both (a) `HARNESS_NEXUS_ALLOW_WORKBUDDY=1` is explicitly set and (b) the
operator has completed legal review. See `docs/legal/DATASET_LICENSES.md`.

## Optional Python extras

The upstream `[render]` (openpyxl, python-pptx), `[bridge]` (litellm, fastapi,
google-auth) and `[dev]` (pytest, hypothesis, ruff) extras remain declared in
`pyproject.toml`. Nexus local mode requires **none** of them; its runtime uses
only the Python 3.12+ standard library. Details and hashes are recorded in
`docs/legal/THIRD_PARTY_COMPONENTS.csv` and `sbom/`.

## Honest legal status

This file is an engineering notice, not legal advice. Dataset and model terms
that have not been verified offline are explicitly marked pending. No claim of
complete legal clearance is made.
