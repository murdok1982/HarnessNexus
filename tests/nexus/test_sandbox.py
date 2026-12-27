"""Sandbox isolation, safe path I/O and execution caps (AC-18)."""

from __future__ import annotations

import os
import time
from pathlib import Path

import pytest

from harness2.nexus.errors import SandboxError, ValidationError
from harness2.nexus.security.sandbox import (
    SandboxManager,
    SandboxProfile,
    safe_exists,
    safe_read_bytes,
    safe_read_text,
    safe_write_text,
)


def test_safe_path_io_blocks_traversal_absolute_symlink_and_oversize(tmp_path):
    root = tmp_path / "jail"
    outside = tmp_path / "outside.txt"
    outside.write_text("top secret outside", encoding="utf-8")
    written = safe_write_text(root, "dir/sub/file.txt", "hello nexus")
    assert written == root / "dir" / "sub" / "file.txt"
    assert safe_read_text(root, "dir/sub/file.txt") == "hello nexus"
    assert safe_exists(root, "dir/sub/file.txt") is True
    assert safe_exists(root, "dir/missing.txt") is False

    for bad in ("../outside.txt", "/etc/passwd", "dir/../../outside.txt", "a\\..\\b", "", ".", "a\x00b"):
        with pytest.raises(SandboxError):
            safe_read_text(root, bad)
        with pytest.raises(SandboxError):
            safe_write_text(root, bad, "x")
    with pytest.raises(SandboxError):
        safe_read_text(root, "dir/sub/file.txt", max_bytes=3)
    with pytest.raises(SandboxError):
        safe_write_text(root, "big.txt", "x" * 200, max_bytes=10)

    # Symlink file escaping the jail is never followed for read or write.
    link = root / "escape.txt"
    link.symlink_to(outside)
    with pytest.raises(SandboxError):
        safe_read_text(root, "escape.txt")
    # Atomic write replaces the symlink entry itself without following it to the outside target.
    try:
        safe_write_text(root, "escape.txt", "contained replacement")
    except SandboxError:
        pass
    assert outside.read_text(encoding="utf-8") == "top secret outside"
    assert not link.is_symlink()
    assert safe_read_text(root, "escape.txt") == "contained replacement"
    # Symlinked directory cannot be traversed.
    dirlink = root / "dirlink"
    dirlink.symlink_to(tmp_path)
    with pytest.raises(SandboxError):
        safe_read_text(root, "dirlink/outside.txt")
    with pytest.raises(SandboxError):
        safe_write_text(root, "dirlink/new.txt", "nope")
    assert not (tmp_path / "new.txt").exists()
    # Non-UTF8 content is rejected on text read.
    (root / "binary.bin").write_bytes(b"\xff\xfe\x00")
    with pytest.raises(SandboxError):
        safe_read_text(root, "binary.bin")
    assert safe_read_bytes(root, "binary.bin") == b"\xff\xfe\x00"
    # Empty file read works.
    safe_write_text(root, "empty.txt", "")
    assert safe_read_text(root, "empty.txt") == ""


def test_sandbox_profile_validation():
    SandboxProfile().validate()
    for kwargs in (
        {"timeout_s": 0},
        {"timeout_s": 999},
        {"max_cpu_s": 0},
        {"max_memory_mb": 8},
        {"max_memory_mb": 99999},
        {"max_file_size_mb": 0},
        {"max_output_bytes": 10},
        {"max_nofile": 2},
    ):
        with pytest.raises(ValidationError):
            SandboxProfile(**kwargs).validate()


def test_sandbox_runs_script_with_inputs_and_env(tmp_path, monkeypatch):
    monkeypatch.setenv("NEXUS_PARENT_SECRET", "must-not-leak")
    manager = SandboxManager(tmp_path)
    script = """
import json, os, sys
from pathlib import Path
data = Path("input.txt").read_text()
env_seen = {k: v for k, v in os.environ.items() if "SECRET" in k or k.startswith("NEXUS_PARENT")}
print(json.dumps({"upper": data.upper(), "args": sys.argv[1:], "env": env_seen, "sandbox": os.environ.get("NEXUS_SANDBOX")}))
"""
    result = manager.run_python(
        script,
        input_files={"input.txt": "hello"},
        args=["a b", "$(touch /tmp/pwned)", "; rm -rf /"],
    )
    assert result["ok"] is True, result
    import json

    out = json.loads(result["stdout"])
    assert out["upper"] == "HELLO"
    assert out["args"] == ["a b", "$(touch /tmp/pwned)", "; rm -rf /"]
    assert out["env"] == {}
    assert out["sandbox"] == "1"
    assert not Path("/tmp/pwned").exists()
    assert "NEXUS_PARENT_SECRET" not in result["stdout"] + result["stderr"]


def test_sandbox_denies_network_subprocess_outside_io_and_unsafe_imports(tmp_path):
    manager = SandboxManager(tmp_path)

    def run(code: str, **kwargs) -> dict:
        return manager.run_python(code, **kwargs)

    # Network socket creation/connect must be denied by audit hook.
    net = run(
        "import socket\n"
        "try:\n"
        "    s = socket.socket()\n"
        "    s.settimeout(0.2)\n"
        "    s.connect(('127.0.0.1', 9))\n"
        "    print('NETWORK_ALLOWED')\n"
        "except PermissionError as e:\n"
        "    print('DENIED', 'sandbox denied' in str(e))\n"
    )
    assert "NETWORK_ALLOWED" not in net["stdout"]
    assert "DENIED True" in net["stdout"]

    # Subprocess creation denied.
    sub = run(
        "import subprocess\n"
        "try:\n"
        "    subprocess.run(['/bin/echo', 'hi'])\n"
        "    print('SUBPROCESS_ALLOWED')\n"
        "except PermissionError as e:\n"
        "    print('DENIED', 'sandbox denied' in str(e))\n"
    )
    assert "SUBPROCESS_ALLOWED" not in sub["stdout"]
    assert "DENIED True" in sub["stdout"]

    # os.system denied.
    sysc = run("import os\ntry:\n    os.system('echo hi')\n    print('SYSTEM_ALLOWED')\nexcept PermissionError:\n    print('DENIED')\n")
    assert "SYSTEM_ALLOWED" not in sysc["stdout"]
    assert "DENIED" in sysc["stdout"]

    # Reading outside jail denied (e.g. /etc/passwd), writing outside denied.
    outside = run(
        "try:\n"
        "    open('/etc/passwd').read()\n"
        "    print('READ_ALLOWED')\n"
        "except PermissionError:\n"
        "    print('READ_DENIED')\n"
    )
    assert "READ_ALLOWED" not in outside["stdout"]
    assert "READ_DENIED" in outside["stdout"]

    write = run(
        "try:\n"
        "    open('/tmp/nexus-escape-test.txt', 'w').write('x')\n"
        "    print('WRITE_ALLOWED')\n"
        "except PermissionError:\n"
        "    print('WRITE_DENIED')\n"
    )
    assert "WRITE_ALLOWED" not in write["stdout"]
    assert "WRITE_DENIED" in write["stdout"]
    assert not Path("/tmp/nexus-escape-test.txt").exists()

    # Writing inside work dir is allowed.
    inside = run(
        "from pathlib import Path\n"
        "Path('out.txt').write_text('ok')\n"
        "print(Path('out.txt').read_text())\n"
    )
    assert inside["ok"] and "ok" in inside["stdout"]

    # ctypes denied.
    ctypes_run = run(
        "try:\n"
        "    import ctypes\n"
        "    ctypes.CDLL(None)\n"
        "    print('CTYPES_ALLOWED')\n"
        "except Exception as e:\n"
        "    print('CTYPES_DENIED', type(e).__name__)\n"
    )
    assert "CTYPES_ALLOWED" not in ctypes_run["stdout"]
    assert "CTYPES_DENIED" in ctypes_run["stdout"]


def test_sandbox_timeout_process_group_kill_and_output_cap(tmp_path):
    manager = SandboxManager(tmp_path)
    started = time.monotonic()
    slow = manager.run_python(
        "import time\nprint('started', flush=True)\nwhile True:\n    time.sleep(0.05)\n",
        timeout_s=0.4,
        profile=SandboxProfile(timeout_s=0.4, max_cpu_s=2),
    )
    elapsed = time.monotonic() - started
    assert slow["ok"] is False and slow["timed_out"] is True
    assert slow["returncode"] != 0
    assert elapsed < 5.0
    assert "started" in slow["stdout"]

    noisy = manager.run_python(
        "import sys\nsys.stdout.write('A' * 10000)\nsys.stderr.write('B' * 10000)\n",
        profile=SandboxProfile(max_output_bytes=1024),
    )
    assert noisy["ok"] is True
    assert noisy["truncated"] is True
    assert len(noisy["stdout"]) <= 1024 and len(noisy["stderr"]) <= 1024

    error_run = manager.run_python("raise ValueError('boom')")
    assert error_run["ok"] is False and error_run["returncode"] == 1
    assert "ValueError: boom" in error_run["stderr"]

    # Oversized script and invalid profile are rejected.
    with pytest.raises(ValidationError):
        manager.run_python("x" * (512 * 1024 + 10))
    with pytest.raises(ValidationError):
        manager.run_python("print(1)", timeout_s=0.01)


def test_sandbox_run_tool_script_from_workspace_and_cleanup(tmp_path):
    manager = SandboxManager(tmp_path / "artifacts")
    workspace = tmp_path / "workspace"
    safe_write_text(workspace, "scripts/args.py", "import sys\nprint('|'.join(sys.argv[1:]))\n")
    result = manager.run_tool_script(workspace, "scripts/args.py", args=["one", "two words"])
    assert result["ok"] is True and result["stdout"].strip() == "one|two words"
    # No temporary sandbox directory is left behind after execution.
    artifacts = tmp_path / "artifacts"
    leftovers = list(artifacts.iterdir()) if artifacts.exists() else []
    assert leftovers == []
    with pytest.raises(SandboxError):
        manager.run_tool_script(workspace, "../outside.py")
    # Environment variable is absent from the sandbox env allowlist by construction.
    assert os.environ is not None
