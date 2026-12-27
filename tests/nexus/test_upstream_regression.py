"""Upstream Harness² preservation regression checks (AC-01)."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _run(args: list[str], timeout: int = 240) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args,
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=timeout,
        env={"PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1", "LANG": "C.UTF-8"},
    )


def test_upstream_test_suite_passes_unmodified():
    upstream_tests = sorted(
        p.name for p in (ROOT / "tests").glob("test_*.py")
    )
    assert len(upstream_tests) >= 15
    result = _run(
        [sys.executable, "-m", "pytest", "-q", "tests", "--ignore=tests/nexus", "-p", "no:cacheprovider"],
        timeout=240,
    )
    assert result.returncode == 0, result.stdout[-3000:] + result.stderr[-2000:]
    summary = result.stdout.strip().splitlines()[-1] if result.stdout.strip() else ""
    assert "70 passed" in summary or "passed" in summary
    assert "failed" not in summary


def test_upstream_demo_and_provenance_pass():
    demo = _run([sys.executable, "-m", "harness2.cli.demo", "--k", "2"], timeout=120)
    assert demo.returncode == 0, demo.stdout + demo.stderr
    combined = (demo.stdout + demo.stderr).lower()
    assert "2/2" in combined or "2 / 2" in combined or "passed=2" in combined, combined[-1500:]
    provenance = _run([sys.executable, "scripts/check_provenance.py"], timeout=60)
    assert provenance.returncode == 0, provenance.stderr
    assert "PASS" in provenance.stdout and "47" in provenance.stdout


def test_upstream_license_and_notices_preserved():
    license_text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "Apache License" in license_text
    assert "Version 2.0" in license_text
    assert (ROOT / "third_party" / "licenses").is_dir()
    # Upstream package remains importable and unchanged public entrypoints resolve.
    for module in ("harness2", "harness2.config", "harness2.core.proposer", "harness2.substrate.codex"):
        check = _run([sys.executable, "-c", f"import {module}"], timeout=30)
        assert check.returncode == 0, check.stderr
    # .env.example retains upstream documented lines alongside Nexus settings.
    env_example = (ROOT / ".env.example").read_text(encoding="utf-8")
    assert "HARNESS2_" in env_example
    assert "HARNESS_NEXUS_" in env_example
