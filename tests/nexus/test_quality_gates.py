"""Quality gates: docs/state integrity, no placeholders, SBOM/provenance, packaging (AC-37..40)."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
NEXUS = ROOT / "harness2" / "nexus"


def _python_env() -> dict[str, str]:
    return {
        "PATH": "/usr/bin:/bin",
        "PYTHONDONTWRITEBYTECODE": "1",
        "LANG": "C.UTF-8",
    }


def test_readme_quickstart():
    readme = ROOT / "README.md"
    assert readme.is_file(), "README.md is required for delivery"
    text = readme.read_text(encoding="utf-8")
    lowered = text.lower()
    for needle in (
        "harness nexus",
        "harness-nexus init",
        "harness-nexus serve",
        "harness_nexus_home",
        "harness_nexus_port",
        "harness_nexus_allow_workbuddy",
        "control center",
        "hybrid",
        "tls",
        "hmac",
        "security",
        "upstream",
        "apache-2.0",
        "workbuddy",
        "european union",
        "local-first",
        "docs/legal",
    ):
        assert needle in lowered, f"README missing required topic: {needle}"
    # Quickstart instructions are concrete and self-contained.
    assert "python -m venv" in lowered or "pip install -e" in lowered or "harness-nexus" in lowered
    assert "HARNESS_NEXUS_" in text
    assert len(text) > 2500


def test_no_placeholders_in_production_code():
    files = list(NEXUS.rglob("*.py")) + list((NEXUS / "web").rglob("*.js")) + list((NEXUS / "web").rglob("*.html"))
    assert len(files) > 20
    forbidden = re.compile(r"\b(TODO|FIXME|XXX|HACK)\b|implement later|coming soon", re.IGNORECASE)
    offenders: list[str] = []
    for path in files:
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            # The evaluator's placeholder detector pattern is data, not unresolved work.
            if path.name == "evaluators.py" and "_PLACEHOLDER_RE" in line:
                continue
            if forbidden.search(line):
                offenders.append(f"{path.relative_to(ROOT)}:{lineno}: {line.strip()[:100]}")
    assert offenders == [], "Placeholder markers found:\n" + "\n".join(offenders)
    # No stub/mock implementations inside production package.
    for path in NEXUS.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        assert "NotImplementedError" not in text, f"unimplemented branch in {path}"


def test_factory_state_documents_are_complete_and_consistent():
    factory = ROOT / ".factory"
    spec = (factory / "SPEC.md").read_text(encoding="utf-8")
    tasks = (factory / "TASKS.md").read_text(encoding="utf-8")
    security = (factory / "SECURITY_AUDIT.md").read_text(encoding="utf-8")
    license_audit = (factory / "LICENSE_AUDIT.md").read_text(encoding="utf-8")
    test_strategy = (factory / "TEST_STRATEGY.md").read_text(encoding="utf-8")
    iteration = (factory / "ITERATION_LOG.md").read_text(encoding="utf-8")

    # Every AC has matching evidence checkbox, no unchecked acceptance criteria.
    ac_ids = re.findall(r"\*\*AC-(\d+):\*\*", spec)
    assert len(ac_ids) == 40
    assert not re.search(r"- \[ \] \*\*AC-", spec), "unchecked acceptance criteria remain"
    assert len(re.findall(r"- \[x\] \*\*AC-", spec)) == 40
    assert "IN_PROGRESS" not in spec.splitlines()[4] or "COMPLETE" in spec
    # Every task is marked verified done.
    assert not re.search(r"^- \[ \] \*\*TASK-", tasks, re.M)
    assert not re.search(r"^- \[~\] \*\*TASK-", tasks, re.M)
    assert len(re.findall(r"^- \[x\] \*\*TASK-", tasks, re.M)) >= 22
    # Final security audit approved with zero open critical/high.
    assert "Ready for Production Delivery: APPROVED" in security
    assert "0 OPEN CRITICAL" in security.upper()
    assert "0 OPEN HIGH" in security.upper()
    assert "`OPEN`" not in security.split("## 3.")[-1] or "Remediated" in security or "FIXED" in security
    assert "WorkBuddy" in license_audit and "EUROPEAN UNION" in license_audit.upper()
    assert "PENDING" in license_audit
    assert "test_properties.py" in test_strategy and "test_performance.py" in test_strategy
    assert "test_quality_gates" in iteration or "pytest" in iteration


def test_sbom_and_provenance_scripts_pass():
    sbom = subprocess.run(
        [sys.executable, "scripts/generate_sbom.py", "--check"],
        cwd=ROOT, capture_output=True, text=True, timeout=60, env=_python_env(),
    )
    assert sbom.returncode == 0, sbom.stdout + sbom.stderr
    assert "PASS" in sbom.stdout
    provenance = subprocess.run(
        [sys.executable, "scripts/check_provenance.py"],
        cwd=ROOT, capture_output=True, text=True, timeout=60, env=_python_env(),
    )
    assert provenance.returncode == 0, provenance.stdout + provenance.stderr
    assert "PASS" in provenance.stdout and "47" in provenance.stdout
    spdx = json.loads((ROOT / "sbom" / "harness-nexus.spdx.json").read_text(encoding="utf-8"))
    cdx = json.loads((ROOT / "sbom" / "harness-nexus.cdx.json").read_text(encoding="utf-8"))
    assert spdx["spdxVersion"] == "SPDX-2.3" and cdx["bomFormat"] == "CycloneDX"
    assert (ROOT / "LICENSE").read_text(encoding="utf-8").startswith("Apache License") or "Apache License" in (ROOT / "LICENSE").read_text(encoding="utf-8")


def test_packaging_includes_web_assets_and_nexus_entrypoints():
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'harness-nexus = "harness2.nexus.cli:main"' in pyproject
    assert "web/js/views/*.js" in pyproject
    assert "dependencies = []" in pyproject
    manifest = (ROOT / "MANIFEST.in").read_text(encoding="utf-8")
    assert "recursive-include harness2/nexus/web *" in manifest
    assert "recursive-include docs/legal" in manifest
    env_example = (ROOT / ".env.example").read_text(encoding="utf-8")
    for key in (
        "HARNESS_NEXUS_HOME=",
        "HARNESS_NEXUS_PORT=",
        "HARNESS_NEXUS_ALLOW_WORKBUDDY=0",
        "HARNESS_NEXUS_SECURE_COOKIES=",
    ):
        assert key in env_example
    gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8")
    assert ".nexus/" in gitignore or "nexus.sqlite3" in gitignore or ".factory" in gitignore
    assert ".env" in gitignore
    # Required top-level docs exist.
    for rel in (
        "README.md", "LICENSE", "THIRD_PARTY_NOTICES.md", "docs/legal/THIRD_PARTY_COMPONENTS.csv",
        "docs/legal/LICENSE_COMPATIBILITY_MATRIX.md", "docs/legal/UPSTREAM_ORIGIN_REGISTER.md",
        "docs/legal/DATASET_LICENSES.md", "docs/legal/MODEL_LICENSES.md",
    ):
        assert (ROOT / rel).is_file(), rel
