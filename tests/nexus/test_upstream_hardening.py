"""Opt-in hardening of inherited execution flags (TASK-005)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from harness2.core.proposer import Proposer
from harness2.core.spec import ChannelSpec
from harness2.substrate.codex import CodexSubstrate


def test_codex_exec_argv_omits_bypass_flags_by_default(monkeypatch):
    monkeypatch.delenv("HARNESS2_ALLOW_UNSANDBOXED_EXECUTION", raising=False)
    substrate = CodexSubstrate()
    argv = substrate.exec_argv("do the task", Path("/tmp/ws"), "gpt-5-codex")
    assert argv[0].endswith("/codex") or argv[0].endswith("codex")
    assert "exec" in argv and "do the task" in argv
    joined = " ".join(argv)
    assert "dangerously-bypass-approvals-and-sandbox" not in joined
    assert "dangerously-bypass-hook-trust" not in joined
    assert "--ephemeral" in argv and "--json" in argv
    assert "--skip-git-repo-check" in argv

    # Explicit opt-in still works (documented escape hatch).
    monkeypatch.setenv("HARNESS2_ALLOW_UNSANDBOXED_EXECUTION", "1")
    opt_in = substrate.exec_argv("do the task", Path("/tmp/ws"), "gpt-5-codex")
    assert "--dangerously-bypass-approvals-and-sandbox" in opt_in
    assert "--dangerously-bypass-hook-trust" in opt_in
    # Other required flags preserved in both modes.
    assert opt_in[-4:] == ["-C", "/tmp/ws", "--add-dir", "/tmp/ws"]
    assert argv[-4:] == ["-C", "/tmp/ws", "--add-dir", "/tmp/ws"]


def test_claude_cli_proposer_omits_skip_permissions_by_default(monkeypatch, tmp_path):
    captured: dict[str, list[str]] = {}

    def fake_run(cmd, **kwargs):
        captured["cmd"] = list(cmd)
        captured["kwargs"] = kwargs
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout=json.dumps({"result": "ok", "total_cost_usd": 0.01, "subtype": "success"}),
            stderr="",
        )

    monkeypatch.setattr("harness2.core.proposer.shutil.which", lambda name: "/usr/bin/claude")
    monkeypatch.setattr("harness2.core.proposer.subprocess.run", fake_run)
    monkeypatch.delenv("HARNESS2_ALLOW_UNSANDBOXED_EXECUTION", raising=False)
    proposer = Proposer(spec=ChannelSpec(kind="claude_cli", model="claude-test"))
    text, cost, err = proposer._claude_cli(tmp_path, "mission text", "", 60)
    assert text == "ok" and cost == 0.01 and err == ""
    assert "/usr/bin/claude" == captured["cmd"][0]
    assert "--dangerously-skip-permissions" not in captured["cmd"]
    assert "-p" in captured["cmd"] and "--output-format" in captured["cmd"]
    assert captured["kwargs"]["input"] == "mission text"
    assert captured["kwargs"]["timeout"] == 60
    # Credentials from the parent environment are scrubbed by env().
    env = captured["kwargs"]["env"]
    assert "CLAUDE_CODE_USE_VERTEX" in env
    assert "OPencode" not in "".join(env)

    monkeypatch.setenv("HARNESS2_ALLOW_UNSANDBOXED_EXECUTION", "1")
    proposer._claude_cli(tmp_path, "mission text", "", 60)
    assert "--dangerously-skip-permissions" in captured["cmd"]
    # Long system prompt uses stdin fallback instead of argv overflow.
    proposer._claude_cli(tmp_path, "mission text", "S" * 130_000, 60)
    assert captured["cmd"][captured["cmd"].index("--append-system-prompt") + 1].startswith("Follow the SYSTEM")
    assert "SYSTEM INSTRUCTIONS" in captured["kwargs"]["input"]
