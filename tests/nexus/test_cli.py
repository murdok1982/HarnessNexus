"""CLI tests: offline init, agent/forge/bench/memory/audit/doctor/sbom/scan/worker flows (AC-32)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from harness2.nexus.cli import main

ROOT = Path(__file__).resolve().parents[2]


def _run_cli(capsys, *args: str) -> tuple[int, object]:
    code = main([*args, "--json"])
    captured = capsys.readouterr()
    payload = None
    if captured.out.strip():
        payload = json.loads(captured.out)
    return code, payload, captured.err


def test_cli_init_agent_forge_memory_bench_audit_and_doctor(tmp_path, capsys):
    home = tmp_path / "nexus-home"
    code, out, err = _run_cli(
        capsys, "init", "--home", str(home), "--root", str(ROOT),
        "--workspace-name", "CLI Workspace", "--username", "cliadmin",
        "--password", "Cli-Secret-Pass-9!",
    )
    assert code == 0, err
    assert out["workspace"]["name"] == "CLI Workspace"
    assert out["user"]["username"] == "cliadmin"
    assert out["generated_password"] is False
    assert (home / "nexus.sqlite3").is_file()

    # Re-init fails cleanly with structured error code 1.
    code2, _, err2 = _run_cli(
        capsys, "init", "--home", str(home), "--root", str(ROOT),
        "--username", "other", "--password", "Other-Secret-Pass-9!",
    )
    assert code2 == 1 and "conflict" in err2.lower()

    minimal = json.dumps(
        {"AGENTS.md": "# Minimal Agent\n\nYou are a careful autonomous agent. Plan, act and report.\n"}
    )
    code, created, err = _run_cli(
        capsys, "agent", "create", "--home", str(home), "--root", str(ROOT),
        "--name", "CLI Agent", "--template", "general", "--harness-json", minimal,
    )
    assert code == 0, err
    agent_id = created["id"]
    assert created["current_version"] == 1
    code, listed, _ = _run_cli(capsys, "agent", "list", "--home", str(home), "--root", str(ROOT))
    assert code == 0 and [a["id"] for a in listed] == [agent_id]
    code, updated, _ = _run_cli(
        capsys, "agent", "update", "--home", str(home), "--root", str(ROOT),
        "--agent-id", agent_id, "--description", "Updated from CLI", "--message", "cli edit",
    )
    assert code == 0 and updated["current_version"] == 2 and updated["description"] == "Updated from CLI"
    code, versions, _ = _run_cli(
        capsys, "agent", "versions", "--home", str(home), "--root", str(ROOT), "--agent-id", agent_id
    )
    assert code == 0 and [v["version"] for v in versions] == [2, 1]
    code, rolled, _ = _run_cli(
        capsys, "agent", "rollback", "--home", str(home), "--root", str(ROOT),
        "--agent-id", agent_id, "--version", "1", "--reason", "cli rollback",
    )
    assert code == 0 and rolled["current_version"] == 3
    export_path = tmp_path / "export.json"
    code, exported, _ = _run_cli(
        capsys, "agent", "export", "--home", str(home), "--root", str(ROOT),
        "--agent-id", agent_id, "--output", str(export_path),
    )
    assert code == 0 and exported["export_hash"] and export_path.is_file()
    # Import into same workspace chooses unique slug and validates hash.
    code, imported, _ = _run_cli(
        capsys, "agent", "import", "--home", str(home), "--root", str(ROOT), "--file", str(export_path)
    )
    assert code == 0 and imported["id"] != agent_id
    code, validated, _ = _run_cli(
        capsys, "agent", "validate", "--home", str(home), "--root", str(ROOT), "--agent-id", agent_id
    )
    assert code == 0 and validated["valid"] is True
    # Unknown template is a safe structured error.
    code, _, err = _run_cli(
        capsys, "agent", "create", "--home", str(home), "--root", str(ROOT),
        "--name", "Bad", "--template", "unknown",
    )
    assert code == 1 and "validation_error" in err

    # Forge supports parallel, sequential and beam modes and promotion.
    code, result, err = _run_cli(
        capsys, "forge", "--home", str(home), "--root", str(ROOT), "--agent-id", agent_id,
        "--mode", "beam", "--k", "2", "--generations", "2", "--seed", "1",
    )
    assert code == 0, err
    experiment = result["experiment"]
    assert experiment["mode"] == "beam"
    assert experiment["result"]["improved"] is True
    assert experiment["result"]["promoted"] is False
    code, promoted, err = _run_cli(
        capsys, "forge", "--home", str(home), "--root", str(ROOT), "--agent-id", agent_id,
        "--mode", "parallel", "--k", "1", "--generations", "1", "--seed", "2",
        "--promote", "g1_c1",
    )
    assert code == 0, err
    assert promoted["promotion"]["result"]["promoted"] is True

    # Bench list/run/report/compare and WorkBuddy blocked by default.
    code, benches, _ = _run_cli(capsys, "bench", "list", "--home", str(home), "--root", str(ROOT))
    assert code == 0 and {"nexus-full", "nexus-functional"} <= {b["name"] for b in benches}
    code, run, err = _run_cli(
        capsys, "bench", "run", "--home", str(home), "--root", str(ROOT),
        "--agent-id", agent_id, "--benchmark", "nexus-full", "--seed", "5",
    )
    assert code == 0, err
    assert run["status"] == "completed" and "quality" in run["metrics"]
    code, run2, _ = _run_cli(
        capsys, "bench", "run", "--home", str(home), "--root", str(ROOT),
        "--agent-id", agent_id, "--benchmark", "nexus-full", "--seed", "5",
    )
    assert code == 0 and run2["metrics"] == run["metrics"]
    code, report, _ = _run_cli(
        capsys, "bench", "report", "--home", str(home), "--root", str(ROOT), "--run-id", run["id"]
    )
    assert code == 0 and "Benchmark report" in report["markdown"] and report["json"]["run_id"] == run["id"]
    code, comparison, _ = _run_cli(
        capsys, "bench", "compare", "--home", str(home), "--root", str(ROOT),
        "--baseline-run-id", run["id"], "--candidate-run-id", run2["id"],
    )
    assert code == 0 and comparison["regression_detected"] is False
    code, _, err = _run_cli(capsys, "bench", "workbuddy", "--home", str(home), "--root", str(ROOT))
    assert code == 1 and "license" in err.lower()
    code, _, err = _run_cli(
        capsys, "bench", "run", "--home", str(home), "--root", str(ROOT),
        "--agent-id", agent_id, "--benchmark", "workbuddy-bench",
    )
    assert code == 1 and "license" in err.lower()

    # Memory commands.
    code, mem, err = _run_cli(
        capsys, "memory", "add", "--home", str(home), "--root", str(ROOT),
        "--kind", "semantic", "--content", "Nexus uses SQLite WAL", "--tags", "cli,storage",
    )
    assert code == 0, err
    mem_id = mem["id"]
    code, found, _ = _run_cli(
        capsys, "memory", "search", "--home", str(home), "--root", str(ROOT), "--query", "SQLite WAL"
    )
    assert code == 0 and found and found[0]["id"] == mem_id
    code, updated_mem, _ = _run_cli(
        capsys, "memory", "update", "--home", str(home), "--root", str(ROOT),
        "--memory-id", mem_id, "--content", "Nexus uses SQLite WAL mode", "--confidence", "0.9",
    )
    assert code == 0 and updated_mem["version"] == 2
    code, hist, _ = _run_cli(
        capsys, "memory", "history", "--home", str(home), "--root", str(ROOT), "--memory-id", mem_id
    )
    assert code == 0 and len(hist) == 2
    code, graph, _ = _run_cli(capsys, "memory", "graph", "--home", str(home), "--root", str(ROOT))
    assert code == 0 and graph["nodes"]
    code, contradicted, _ = _run_cli(
        capsys, "memory", "add", "--home", str(home), "--root", str(ROOT),
        "--kind", "episodic", "--content", "temporary note", "--ttl-s", "600",
    )
    assert code == 0 and contradicted["expires_at"]
    code, forgot, _ = _run_cli(
        capsys, "memory", "forget", "--home", str(home), "--root", str(ROOT),
        "--memory-id", contradicted["id"],
    )
    assert code == 0 and forgot["forgotten"] is True

    # Audit verify/list and doctor.
    code, audit, _ = _run_cli(capsys, "audit", "--home", str(home), "--root", str(ROOT), "--verify")
    assert code == 0 and audit["ok"] is True and audit["checked"] > 0
    code, audit_list, _ = _run_cli(
        capsys, "audit", "--home", str(home), "--root", str(ROOT), "--limit", "10"
    )
    assert code == 0 and audit_list["verified"] is True and len(audit_list["entries"]) <= 10
    code, doctor, _ = _run_cli(capsys, "doctor", "--home", str(home), "--root", str(ROOT))
    assert code == 0
    assert doctor["ok"] is True
    assert doctor["deployment"]["mode"] == "local"
    assert doctor["deployment"]["requires_cloud_credentials"] is False
    assert doctor["workbuddy"]["restricted"] is True and doctor["workbuddy"]["allowed"] is False

    # SBOM check, scan, worker backup/list/verify, sync-plan.
    code, sbom, err = _run_cli(capsys, "sbom", "--home", str(home), "--root", str(ROOT), "--check")
    assert code == 0 and sbom["ok"] is True
    code, scan, err = _run_cli(capsys, "scan", "--home", str(home), "--root", str(ROOT))
    assert code == 0, err
    assert scan["summary"]["by_severity"]["HIGH"] == 0
    assert scan["summary"]["by_severity"]["CRITICAL"] == 0
    code, backup, err = _run_cli(
        capsys, "worker", "backup", "--home", str(home), "--root", str(ROOT), "--label", "cli"
    )
    assert code == 0, err
    code, backups, _ = _run_cli(capsys, "worker", "backups", "--home", str(home), "--root", str(ROOT))
    assert code == 0 and any(b["path"] == backup["path"] for b in backups)
    code, verified, _ = _run_cli(
        capsys, "worker", "verify-backup", "--home", str(home), "--root", str(ROOT), "--path", backup["path"]
    )
    assert code == 0 and verified["ok"] is True
    code, plan, _ = _run_cli(
        capsys, "worker", "sync-plan", "--home", str(home), "--root", str(ROOT),
        "--items-json", json.dumps([
            {"id": "pub", "classification": "public"},
            {"id": "sec", "classification": "secret"},
        ]),
    )
    assert code == 0 and plan["eligible_count"] == 1 and plan["blocked_count"] == 1
    code, worker, err = _run_cli(
        capsys, "worker", "register", "--home", str(home), "--root", str(ROOT),
        "--name", "cli-worker", "--endpoint", "https://worker.example.com", "--ttl-s", "600",
    )
    assert code == 0, err
    code, job, _ = _run_cli(
        capsys, "worker", "submit", "--home", str(home), "--root", str(ROOT),
        "--worker-id", worker["id"], "--job-json", '{"task":"ping"}',
    )
    assert code == 0 and job["verified"] is True
    code, _, err = _run_cli(
        capsys, "worker", "submit", "--home", str(home), "--root", str(ROOT),
        "--worker-id", worker["id"], "--job-json", '{"task":"secret"}', "--classification", "secret",
    )
    assert code == 1 and "confidential" in err.lower()


def test_cli_serve_requires_initialization(tmp_path, capsys):
    code, _, err = _run_cli(
        capsys, "serve", "--home", str(tmp_path / "uninit"), "--root", str(ROOT),
        "--host", "127.0.0.1", "--port", "0",
    )
    assert code == 1
    assert "not initialized" in err.lower()


def test_cli_version_and_help(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert "HARNESS NEXUS" in capsys.readouterr().out
    assert main([]) == 2
