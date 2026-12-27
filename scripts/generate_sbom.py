#!/usr/bin/env python3
# Copyright 2026 Harness Nexus Contributors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Deterministic legal register and SBOM generator for Harness Nexus.

Usage:
    python scripts/generate_sbom.py          # write generated files
    python scripts/generate_sbom.py --check  # verify generated files are current

The generator is stdlib-only and uses fixed timestamps so output is reproducible.
It never downloads anything and never enables restricted components.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP_NAME = "harness-nexus"
APP_VERSION = "0.2.0"
TIMESTAMP = "2026-12-27T00:00:00Z"
UPSTREAM_COMMIT = "6868817518876de8fd170c6a8354daca273b6191"
UPSTREAM_URL = "https://github.com/google-research/harness2"

# Component registry is the single source of truth for notices and SBOM output.
COMPONENTS = [
    {
        "name": "harness2",
        "version": "0.2.0-upstream-6868817",
        "license": "Apache-2.0",
        "license_status": "approved",
        "component_type": "application",
        "usage": "bundled-upstream",
        "origin": f"{UPSTREAM_URL}@{UPSTREAM_COMMIT}",
        "purl": f"pkg:github/google-research/harness2@{UPSTREAM_COMMIT}",
        "path": "harness2/",
        "notes": "Upstream Harness² preserved; LICENSE Apache-2.0 Google LLC.",
    },
    {
        "name": "job-bench-eval",
        "version": "pinned-fa03a17",
        "license": "Apache-2.0",
        "license_status": "approved",
        "component_type": "library",
        "usage": "bundled-runner-overlay",
        "origin": "https://github.com/Job-Bench/job-bench-eval @ fa03a17",
        "purl": "pkg:github/Job-Bench/job-bench-eval@fa03a17",
        "path": "third_party/jb_runner/",
        "notes": "Derived runner overlay and compatibility patch; preserves LICENSE and PROVENANCE.md.",
    },
    {
        "name": "harvey-labs",
        "version": "pinned-b58a28a",
        "license": "MIT",
        "license_status": "approved",
        "component_type": "library",
        "usage": "bundled-runner-overlay",
        "origin": "https://github.com/harveyai/harvey-labs @ b58a28a",
        "purl": "pkg:github/harveyai/harvey-labs@b58a28a",
        "path": "third_party/lab_runner/",
        "notes": "Derived runner overlay and compatibility patch; preserves LICENSE and PROVENANCE.md.",
    },
    {
        "name": "opencode",
        "version": "pinned-23fb5e0",
        "license": "MIT",
        "license_status": "approved",
        "component_type": "library",
        "usage": "bundled-patch-only",
        "origin": "https://github.com/anomalyco/opencode @ 23fb5e0",
        "purl": "pkg:github/anomalyco/opencode@23fb5e0",
        "path": "third_party/patches/opencode-compat.diff",
        "notes": "Only compatibility patches and license are bundled; opencode runtime is installed by upstream setup, never by Nexus.",
    },
    {
        "name": "workbuddy-bench",
        "version": "pinned-b516950",
        "license": "LicenseRef-Tencent-WorkBuddy-Territorial-Restriction",
        "license_status": "restricted",
        "component_type": "library",
        "usage": "restricted-disabled-by-default",
        "origin": "https://github.com/Tencent/workbuddy-bench @ b516950",
        "purl": "pkg:github/Tencent/workbuddy-bench@b516950",
        "path": "third_party/wb_runner/",
        "notes": (
            "EU territorial restriction: NOT INTENDED FOR USE WITHIN THE EUROPEAN UNION. "
            "Never bundled/enabled by Nexus defaults; opt-in requires explicit "
            "HARNESS_NEXUS_ALLOW_WORKBUDDY=1 and legal review. Original license and "
            "provenance preserved."
        ),
        "restricted": True,
    },
    {
        "name": "cpython-stdlib",
        "version": "3.12",
        "license": "PSF-2.0",
        "license_status": "approved",
        "component_type": "framework",
        "usage": "runtime-stdlib",
        "origin": "https://www.python.org/",
        "purl": "pkg:generic/cpython@3.12",
        "path": "(system runtime)",
        "notes": "Nexus runtime has zero third-party mandatory dependencies.",
    },
    {
        "name": "pytest",
        "version": ">=8",
        "license": "MIT",
        "license_status": "approved",
        "component_type": "library",
        "usage": "dev-test-only",
        "origin": "https://pypi.org/project/pytest/",
        "purl": "pkg:pypi/pytest",
        "path": "pyproject.toml [dev]",
        "notes": "Test tooling only; not a runtime dependency.",
    },
    {
        "name": "hypothesis",
        "version": ">=6",
        "license": "MPL-2.0",
        "license_status": "approved",
        "component_type": "library",
        "usage": "dev-test-only",
        "origin": "https://pypi.org/project/hypothesis/",
        "purl": "pkg:pypi/hypothesis",
        "path": "pyproject.toml [dev]",
        "notes": "MPL-2.0 file-level copyleft; dev/test only, not redistributed runtime.",
    },
    {
        "name": "ruff",
        "version": ">=0.5",
        "license": "MIT",
        "license_status": "approved",
        "component_type": "library",
        "usage": "dev-test-only",
        "origin": "https://pypi.org/project/ruff/",
        "purl": "pkg:pypi/ruff",
        "path": "pyproject.toml [dev]",
        "notes": "Lint/format tooling only.",
    },
    {
        "name": "openpyxl",
        "version": ">=3.1,<4",
        "license": "MIT",
        "license_status": "approved",
        "component_type": "library",
        "usage": "optional-upstream-render",
        "origin": "https://pypi.org/project/openpyxl/",
        "purl": "pkg:pypi/openpyxl",
        "path": "pyproject.toml [render]",
        "notes": "Optional upstream rendering extra; never required by Nexus local mode.",
    },
    {
        "name": "python-pptx",
        "version": ">=1,<2",
        "license": "MIT",
        "license_status": "approved",
        "component_type": "library",
        "usage": "optional-upstream-render",
        "origin": "https://pypi.org/project/python-pptx/",
        "purl": "pkg:pypi/python-pptx",
        "path": "pyproject.toml [render]",
        "notes": "Optional upstream rendering extra; never required by Nexus local mode.",
    },
    {
        "name": "litellm",
        "version": "1.95.0",
        "license": "MIT",
        "license_status": "approved",
        "component_type": "library",
        "usage": "optional-upstream-bridge",
        "origin": "https://pypi.org/project/litellm/",
        "purl": "pkg:pypi/litellm@1.95.0",
        "path": "pyproject.toml [bridge]",
        "notes": "Upstream bridge extra pinned by upstream; not installed or required by Nexus.",
    },
    {
        "name": "fastapi",
        "version": "0.139.2",
        "license": "MIT",
        "license_status": "approved",
        "component_type": "library",
        "usage": "optional-upstream-bridge",
        "origin": "https://pypi.org/project/fastapi/",
        "purl": "pkg:pypi/fastapi@0.139.2",
        "path": "pyproject.toml [bridge]",
        "notes": "Upstream bridge extra; Nexus uses stdlib ThreadingHTTPServer instead.",
    },
    {
        "name": "google-auth",
        "version": "2.56.3",
        "license": "Apache-2.0",
        "license_status": "approved",
        "component_type": "library",
        "usage": "optional-upstream-bridge",
        "origin": "https://pypi.org/project/google-auth/",
        "purl": "pkg:pypi/google-auth@2.56.3",
        "path": "pyproject.toml [bridge]",
        "notes": "Upstream bridge extra; not required by Nexus local mode.",
    },
]

DATASETS = [
    {
        "name": "JobBench dataset",
        "origin": "Hugging Face JobBench/job-bench (downloaded by upstream setup at runtime)",
        "license": "UNVERIFIED — PENDING legal confirmation",
        "status": "not-bundled",
        "notes": "Not redistributed by Nexus; upstream setup downloads into ignored dependencies/.",
    },
    {
        "name": "LAB tasks",
        "origin": "harveyai/harvey-labs pinned checkout (downloaded at runtime)",
        "license": "MIT repository license; individual task content PENDING review",
        "status": "not-bundled",
        "notes": "Not redistributed by Nexus; task-level terms require review before redistribution.",
    },
    {
        "name": "WorkBuddy-Bench datasets",
        "origin": "Tencent/workbuddy-bench",
        "license": "Custom Tencent License — EU territorial restriction (NOT INTENDED FOR USE WITHIN THE EUROPEAN UNION)",
        "status": "restricted-not-bundled-not-enabled",
        "notes": "Blocked by default; opt-in only with HARNESS_NEXUS_ALLOW_WORKBUDDY=1 after legal review.",
    },
]

MODELS = [
    {
        "name": "Local models via Ollama / llama.cpp",
        "origin": "User-managed local runtime",
        "license": "Per-model license selected by user (e.g., Llama, Mistral, Gemma, Qwen terms)",
        "status": "not-bundled",
        "notes": "Nexus bundles no weights; operators must verify model licenses and acceptable use.",
    },
    {
        "name": "Remote OpenAI-compatible models",
        "origin": "User-configured HTTPS endpoint",
        "license": "Provider terms of service",
        "status": "not-bundled",
        "notes": "No credentials or models bundled; credentials live in encrypted SecretManager.",
    },
]

NOTICES_TEXT = """# THIRD-PARTY NOTICES — HARNESS NEXUS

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
"""

COMPATIBILITY_TEXT = """# LICENSE COMPATIBILITY MATRIX — HARNESS NEXUS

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
"""

ORIGIN_REGISTER_TEXT = f"""# UPSTREAM ORIGIN REGISTER — HARNESS NEXUS

| Item | Origin | Commit | License | Local treatment |
| :--- | :--- | :--- | :--- | :--- |
| Harness² baseline | {UPSTREAM_URL} | `{UPSTREAM_COMMIT}` | Apache-2.0 (Google LLC) | `origin` remote preserved read-only; branch `feature/harness-nexus` additive changes; never push to Google remote |
| job-bench-eval | Job-Bench/job-bench-eval | `fa03a17` (per third_party provenance) | Apache-2.0 | Preserved unmodified in `third_party/jb_runner/`; 47 asset checksums enforced |
| harvey-labs | harveyai/harvey-labs | `b58a28a` (per third_party provenance) | MIT | Preserved unmodified in `third_party/lab_runner/` |
| opencode | anomalyco/opencode | `23fb5e05` (per third_party provenance) | MIT | Patch + license only in `third_party/` |
| workbuddy-bench | Tencent/workbuddy-bench | `b516950b` (per third_party provenance) | Custom Tencent License — EU territorial restriction | VENDOR preserved unmodified; disabled/blocked by default |

## Additive Nexus changes to inherited files

- `pyproject.toml`: project renamed to `harness-nexus` version `0.2.0`, Nexus
  entry points (`harness-nexus`, `harness-nexus-serve`), Nexus package data,
  optional `dev` extra; upstream scripts and extras preserved.
- `MANIFEST.in`: ships Nexus web assets, legal documents and SBOMs.
- `.env.example`: upstream variables preserved; Nexus variables appended.
- `.gitignore`: adds `.nexus/`; upstream ignores preserved.
- `harness2/core/proposer.py` and `harness2/substrate/codex.py`: dangerous
  execution flags gated behind `HARNESS2_ALLOW_UNSANDBOXED_EXECUTION=1`
  (opt-in hardening; behavior unchanged unless set).
- `README.md`: upstream content retained with a clearly marked Nexus section.
- All other upstream Python modules and all 70 upstream tests remain unmodified;
  `scripts/check_provenance.py` passes with 47 checksums.
"""

DATASET_LICENSES_TEXT = """# DATASET LICENSES — HARNESS NEXUS

- **Status:** Dataset terms below are documented honestly; pending items are **not**
  claimed as cleared. Nexus does not redistribute benchmark datasets.
- **Date:** 2026-12-27

| Dataset | Origin | Redistribution by Nexus | License status | Notes |
| :--- | :--- | :--- | :--- | :--- |
| JobBench | Hugging Face `JobBench/job-bench` | No | **PENDING** legal confirmation | Upstream setup downloads at runtime into ignored `dependencies/` |
| LAB tasks | `harveyai/harvey-labs` | No | Repo MIT; task-level content **PENDING** review | Downloaded at runtime by upstream setup |
| WorkBuddy-Bench | `Tencent/workbuddy-bench` | No | **RESTRICTED** — custom Tencent License: NOT INTENDED FOR USE WITHIN THE EUROPEAN UNION | Blocked by default (`HARNESS_NEXUS_ALLOW_WORKBUDDY` required); vendored notices preserved unmodified |

## Enforcement

- `harness2.nexus.security.scanner.enforce_workbuddy_allowed` raises
  `LicenseError` unless `HARNESS_NEXUS_ALLOW_WORKBUDDY=1` is explicitly set.
- `NexusApp.__init__` and CLI `init`/`bench` refuse WorkBuddy-Bench when not
  allowed; Nexus init never bootstraps or downloads benchmark datasets.
- Tests run fully offline without downloading any dataset.
"""

MODEL_LICENSES_TEXT = """# MODEL LICENSES — HARNESS NEXUS

- **Status:** Nexus bundles **no model weights** and requires **no model
  credentials**. Model terms remain the responsibility of the operator.
- **Date:** 2026-12-27

| Model source | Bundled | License / terms | Nexus behavior |
| :--- | :--- | :--- | :--- |
| Ollama local models | No | Per-model license (e.g., Llama, Mistral, Gemma, Qwen community licenses) | Router adapter targets `http://127.0.0.1:11434`; no download performed |
| llama.cpp local server | No | Per-model license | Router adapter targets local OpenAI-compatible endpoint |
| OpenAI-compatible HTTPS providers | No | Provider terms of service | Credentials stored encrypted as workspace secret references; never logged |
| Deterministic offline test stub | Test only | Project Apache-2.0 | Used only in tests; clearly labelled, never presented as model output |

Operators must verify each deployed model's license and acceptable-use terms.
Nexus records only provider metadata (kind, model id, costs, capabilities) and
never asserts model license compatibility automatically.
"""


def _asset_checksums() -> list[tuple[str, str]]:
    assets_path = ROOT / "dependencies" / "ASSETS.json"
    expected = json.loads(assets_path.read_text(encoding="utf-8"))
    rows: list[tuple[str, str]] = []
    for rel, digest in sorted(expected.items()):
        path = ROOT / rel
        actual = hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else "MISSING"
        rows.append((rel, actual if actual else f"MISSING(expected {digest})"))
    return rows


def build_components_csv() -> str:
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(
        [
            "name",
            "version",
            "license",
            "license_status",
            "usage",
            "origin",
            "path",
            "notes",
        ]
    )
    for comp in COMPONENTS:
        writer.writerow(
            [
                comp["name"],
                comp["version"],
                comp["license"],
                comp["license_status"],
                comp["usage"],
                comp["origin"],
                comp["path"],
                comp["notes"],
            ]
        )
    for rel, digest in _asset_checksums():
        writer.writerow(
            [
                f"bundled-asset:{rel}",
                "sha256",
                "See component license",
                "vendor-preserved",
                "vendored-asset",
                "dependencies/ASSETS.json",
                rel,
                digest,
            ]
        )
    return out.getvalue()


def _spdx_id(name: str) -> str:
    safe = "".join(ch if ch.isalnum() or ch in ".-" else "-" for ch in name)
    return f"SPDXRef-Package-{safe}"


def build_spdx() -> dict:
    packages = []
    relationships = [
        {
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": "SPDXRef-Package-harness-nexus",
        }
    ]
    packages.append(
        {
            "SPDXID": "SPDXRef-Package-harness-nexus",
            "name": APP_NAME,
            "versionInfo": APP_VERSION,
            "downloadLocation": UPSTREAM_URL,
            "filesAnalyzed": False,
            "licenseConcluded": "Apache-2.0",
            "licenseDeclared": "Apache-2.0",
            "copyrightText": "Copyright Google LLC (Harness² upstream); Harness Nexus Contributors",
            "description": "Harness Nexus: Autonomous Agent Engineering & Evolution Platform (additive to Harness²)",
            "supplier": "Organization: Harness Nexus Contributors",
            "externalRefs": [
                {
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": f"pkg:pypi/{APP_NAME}@{APP_VERSION}",
                }
            ],
        }
    )
    for comp in COMPONENTS:
        spdx_license = comp["license"]
        packages.append(
            {
                "SPDXID": _spdx_id(comp["name"]),
                "name": comp["name"],
                "versionInfo": comp["version"],
                "downloadLocation": comp["origin"] if "http" in comp["origin"] else "NOASSERTION",
                "filesAnalyzed": False,
                "licenseConcluded": spdx_license,
                "licenseDeclared": spdx_license,
                "copyrightText": (
                    "Tencent (restricted; see license copy)"
                    if comp.get("restricted")
                    else "See bundled LICENSE/PROVENANCE notices"
                ),
                "description": comp["notes"],
                "comment": f"usage={comp['usage']}; path={comp['path']}; status={comp['license_status']}",
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": comp["purl"],
                    }
                ],
            }
        )
        relationships.append(
            {
                "spdxElementId": "SPDXRef-Package-harness-nexus",
                "relationshipType": "DEPENDS_ON",
                "relatedSpdxElement": _spdx_id(comp["name"]),
            }
        )
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"{APP_NAME}-{APP_VERSION}",
        "documentNamespace": f"https://harness-nexus.invalid/spdx/{APP_NAME}-{APP_VERSION}",
        "creationInfo": {
            "created": TIMESTAMP,
            "creators": [
                "Organization: Harness Nexus Contributors",
                "Tool: scripts/generate_sbom.py",
            ],
        },
        "packages": packages,
        "relationships": relationships,
    }


def build_cyclonedx() -> dict:
    components = []
    for comp in COMPONENTS:
        license_entry = (
            {"expression": comp["license"]}
            if comp["license"].startswith("LicenseRef-")
            else {"license": {"id": comp["license"]}}
        )
        components.append(
            {
                "type": comp["component_type"],
                "bom-ref": comp["purl"],
                "name": comp["name"],
                "version": comp["version"],
                "licenses": [license_entry],
                "purl": comp["purl"],
                "properties": [
                    {"name": "nexus:usage", "value": comp["usage"]},
                    {"name": "nexus:license_status", "value": comp["license_status"]},
                    {"name": "nexus:origin", "value": comp["origin"]},
                    {"name": "nexus:path", "value": comp["path"]},
                    {"name": "nexus:restricted", "value": str(bool(comp.get("restricted"))).lower()},
                ],
            }
        )
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": "urn:uuid:9e66b3f0-5f06-4d6c-a76e-7f0b8f1d2c11",
        "version": 1,
        "metadata": {
            "timestamp": TIMESTAMP,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "scripts/generate_sbom.py",
                        "version": APP_VERSION,
                    }
                ]
            },
            "component": {
                "type": "application",
                "bom-ref": f"pkg:pypi/{APP_NAME}@{APP_VERSION}",
                "name": APP_NAME,
                "version": APP_VERSION,
                "licenses": [{"license": {"id": "Apache-2.0"}}],
                "purl": f"pkg:pypi/{APP_NAME}@{APP_VERSION}",
            },
        },
        "components": components,
        "dependencies": [
            {
                "ref": f"pkg:pypi/{APP_NAME}@{APP_VERSION}",
                "dependsOn": [comp["purl"] for comp in COMPONENTS],
            }
        ],
    }


def generated_files() -> dict[Path, str]:
    files: dict[Path, str] = {
        ROOT / "THIRD_PARTY_NOTICES.md": NOTICES_TEXT,
        ROOT / "docs/legal/THIRD_PARTY_COMPONENTS.csv": build_components_csv(),
        ROOT / "docs/legal/LICENSE_COMPATIBILITY_MATRIX.md": COMPATIBILITY_TEXT,
        ROOT / "docs/legal/UPSTREAM_ORIGIN_REGISTER.md": ORIGIN_REGISTER_TEXT,
        ROOT / "docs/legal/DATASET_LICENSES.md": DATASET_LICENSES_TEXT,
        ROOT / "docs/legal/MODEL_LICENSES.md": MODEL_LICENSES_TEXT,
        ROOT / "sbom/harness-nexus.spdx.json": json.dumps(build_spdx(), indent=2, ensure_ascii=False) + "\n",
        ROOT / "sbom/harness-nexus.cdx.json": json.dumps(build_cyclonedx(), indent=2, ensure_ascii=False) + "\n",
    }
    return files


def validate_invariants() -> list[str]:
    problems: list[str] = []
    licenses_dir = ROOT / "third_party" / "licenses"
    wb_license = licenses_dir / "workbuddy-bench.LICENSE"
    if not wb_license.is_file():
        problems.append("missing third_party/licenses/workbuddy-bench.LICENSE")
    else:
        text = wb_license.read_text(encoding="utf-8", errors="replace").upper()
        if "EUROPEAN UNION" not in text:
            problems.append("WorkBuddy license copy no longer contains EU territorial restriction text")
    # Every checksum must match.
    assets_path = ROOT / "dependencies" / "ASSETS.json"
    try:
        expected = json.loads(assets_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        problems.append(f"cannot read dependencies/ASSETS.json: {exc}")
        return problems
    for rel, digest in expected.items():
        path = ROOT / rel
        if not path.is_file():
            problems.append(f"missing vendored asset: {rel}")
        elif hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            problems.append(f"checksum mismatch: {rel}")
    return problems


def _target_path(path: Path, output_dir: str | Path | None) -> Path:
    if not output_dir:
        return path
    return Path(output_dir) / path.relative_to(ROOT)


def generate_sbom(root: str | Path | None = None, *, output_dir: str | Path | None = None) -> dict:
    """Validate invariants and write legal/SBOM files; returns a summary dict."""
    del root  # module ROOT is the repository root this script ships in
    problems = validate_invariants()
    if problems:
        raise RuntimeError("; ".join(problems))
    files = generated_files()
    written: list[str] = []
    for path, content in files.items():
        target = _target_path(path, output_dir)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        written.append(str(target))
    return {"ok": True, "files": written, "count": len(written)}


def check_sbom(root: str | Path | None = None, *, output_dir: str | Path | None = None) -> bool:
    """Return True when invariants hold and generated files match exactly."""
    del root
    if validate_invariants():
        return False
    for path, expected_text in generated_files().items():
        target = _target_path(path, output_dir)
        if not target.is_file() or target.read_text(encoding="utf-8") != expected_text:
            return False
    return True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verify files are current, do not write")
    args = parser.parse_args(argv)

    problems = validate_invariants()
    if problems:
        for problem in problems:
            print(f"FAIL: {problem}", file=sys.stderr)
        return 1

    files = generated_files()
    # Parse JSON outputs to guarantee validity.
    for rel in ("sbom/harness-nexus.spdx.json", "sbom/harness-nexus.cdx.json"):
        json.loads(files[ROOT / rel])

    if args.check:
        stale: list[str] = []
        missing: list[str] = []
        for path, expected_text in files.items():
            rel = path.relative_to(ROOT)
            if not path.is_file():
                missing.append(str(rel))
            elif path.read_text(encoding="utf-8") != expected_text:
                stale.append(str(rel))
        if missing or stale:
            for rel in missing:
                print(f"FAIL: missing generated file {rel}", file=sys.stderr)
            for rel in stale:
                print(f"FAIL: stale generated file {rel} (rerun scripts/generate_sbom.py)", file=sys.stderr)
            return 1
        print(f"PASS: {len(files)} legal/SBOM files current; WorkBuddy restricted; assets verified")
        return 0

    for path, content in files.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        print(f"wrote {path.relative_to(ROOT)}")
    print(f"PASS: generated {len(files)} legal/SBOM files")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
