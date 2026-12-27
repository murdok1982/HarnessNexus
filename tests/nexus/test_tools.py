"""Tool Ecosystem tests: builtins, plugins, permissions, approvals and MCP stdio (AC-26, AC-27)."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest

from harness2.nexus.errors import (
    ApprovalRequiredError,
    ConflictError,
    ForbiddenError,
    LicenseError,
    NotFoundError,
    PolicyError,
    SandboxError,
    SandboxTimeoutError,
    ValidationError,
)
from harness2.nexus.tools import (
    BUILTIN_TOOL_DEFS,
    PLUGIN_OPERATIONS,
    PLUGIN_PERMISSIONS,
    MCPClient,
    MCPToolBridge,
    load_skills_from_tree,
    validate_plugin_manifest,
)

PLUGIN_MANIFEST = {
    "name": "demo-toolkit",
    "version": "1.0.0",
    "description": "Declarative helper tools.",
    "license": "Apache-2.0",
    "source": "local:plugins/demo-toolkit",
    "risk": "LOW",
    "permissions": ["read:workspace"],
    "tools": [
        {
            "name": "shout",
            "description": "Uppercase text.",
            "risk": "LOW",
            "operation": "text.uppercase",
            "input_schema": {
                "properties": {"text": {"type": "string"}},
                "required": ["text"],
                "additionalProperties": False,
            },
        },
        {
            "name": "echo_identity",
            "description": "Return a value unchanged.",
            "risk": "MEDIUM",
            "operation": "identity",
            "input_schema": {"properties": {"value": {}}, "required": ["value"]},
        },
    ],
}


def test_builtin_tools_validation_and_invocation(app, workspace_id):
    tools = app.tools
    listed = tools.list_tools(workspace_id)
    names = {t["name"] for t in listed}
    assert {d["name"] for d in BUILTIN_TOOL_DEFS} <= names
    assert {"text_stats", "json_validate", "sha256_hash", "workspace_search", "sandbox_python", "web_fetch"} <= names
    assert all(t["type"] == "builtin" and t["enabled"] for t in listed)
    assert tools.get_tool(workspace_id, "text_stats")["risk"] == "LOW"
    with pytest.raises(NotFoundError):
        tools.get_tool(workspace_id, "missing_tool")
    with pytest.raises(NotFoundError):
        tools.get_tool(workspace_id, "bad name!")

    stats = tools.invoke(workspace_id, "text_stats", {"text": "hello world\nsecond line"}, actor="tester", actor_role="member")
    assert stats["result"] == {"chars": 23, "words": 4, "lines": 2}
    assert stats["risk"] == "LOW" and stats["tool"] == "text_stats"
    assert tools.invoke(workspace_id, "json_validate", {"text": '{"a": 1}'})["result"]["valid"] is True
    bad_json = tools.invoke(workspace_id, "json_validate", {"text": "{oops"})["result"]
    assert bad_json["valid"] is False and "position" in bad_json["error"]
    digest = tools.invoke(workspace_id, "sha256_hash", {"text": "abc"})["result"]["sha256"]
    assert digest == hashlib.sha256(b"abc").hexdigest()

    # Tool argument validation rejects unknown/missing/wrong types.
    with pytest.raises(ValidationError) as exc:
        tools.invoke(workspace_id, "text_stats", {"text": 5})
    assert "text" in exc.value.fields
    with pytest.raises(ValidationError):
        tools.invoke(workspace_id, "text_stats", {"text": "ok", "extra": 1})
    with pytest.raises(ValidationError):
        tools.invoke(workspace_id, "text_stats", {})

    # workspace_search integrates with memory.
    app.memory.add(workspace_id, kind="semantic", content="Nexus uses SQLite WAL persistence", actor="tester")
    found = tools.invoke(
        workspace_id, "workspace_search", {"query": "SQLite WAL", "limit": 5}, actor="tester",
        permissions=["read:workspace"],
    )
    assert found["result"]["results"] and "SQLite" in found["result"]["results"][0]["content"]

    # Execution + audit records persisted for invocation.
    assert any(e["action"] == "tool.invoke" for e in app.audit.list_entries(workspace_id, limit=200))
    executions = app.executions.list(workspace_id, kind="tool", limit=50)
    assert len(executions) >= 4
    statuses = {e["status"] for e in executions}
    assert "completed" in statuses
    assert any(e["status"] == "completed" for e in executions)
    tool_audit = app.audit.list_entries(workspace_id, action="tool.invoke", limit=200)
    assert any(e["outcome"] == "success" for e in tool_audit)
    assert any(e["outcome"] == "failed" for e in tool_audit)

    # Disabled tool cannot be invoked; CRITICAL risk not configurable.
    disabled = tools.update_tool(workspace_id, "text_stats", enabled=False, actor="admin")
    assert disabled["enabled"] is False
    with pytest.raises(PolicyError, match="disabled"):
        tools.invoke(workspace_id, "text_stats", {"text": "hi"})
    tools.update_tool(workspace_id, "text_stats", enabled=True)
    with pytest.raises(ForbiddenError):
        tools.update_tool(workspace_id, "text_stats", risk="CRITICAL")
    with pytest.raises(ValidationError):
        tools.update_tool(workspace_id, "text_stats", permissions=["bogus:perm"])
    with pytest.raises(NotFoundError):
        tools.update_tool(workspace_id, "missing_tool", enabled=True)

    # Agent allowlist + permission enforcement.
    with pytest.raises(PolicyError, match="allowlist"):
        tools.invoke(workspace_id, "text_stats", {"text": "x"}, actor="agent_1", actor_kind="agent")
    with pytest.raises(PolicyError, match="allowlist"):
        tools.invoke(
            workspace_id, "text_stats", {"text": "x"}, actor="agent_1", actor_kind="agent",
            allowed_tools=["json_validate"],
        )
    agent_ok = tools.invoke(
        workspace_id, "text_stats", {"text": "agent text"}, actor="agent_1", actor_kind="agent",
        allowed_tools=["text_stats"], permissions=["tool:use"],
    )
    assert agent_ok["result"]["words"] == 2
    with pytest.raises(PolicyError, match="permissions"):
        tools.invoke(
            workspace_id, "workspace_search", {"query": "SQLite"}, actor="agent_1", actor_kind="agent",
            allowed_tools=["workspace_search"], permissions=["memory.write"],
        )


def test_high_risk_tool_requires_external_approval_and_sandbox_executes(app, workspace_id):
    tools = app.tools
    script_args = {"script": "print('sandbox-tool-ok')"}
    with pytest.raises(ApprovalRequiredError) as exc:
        tools.invoke(
            workspace_id, "sandbox_python", script_args, actor="member_user",
            actor_kind="user", actor_role="member", permissions=["*"],
        )
    approval_id = exc.value.details["approval_id"]
    assert approval_id and exc.value.status == 202
    # Requester cannot approve themselves.
    with pytest.raises(PolicyError):
        app.policy.decide_approval(
            workspace_id, approval_id, approver_user_id="member_user",
            approver_role="owner", decision="approved",
        )
    approval = app.policy.decide_approval(
        workspace_id, approval_id, approver_user_id="admin", approver_role="owner",
        decision="approved", reason="approved for test",
    )
    token = approval["approval_token"]
    # Payload binding: changed arguments fail consumption.
    with pytest.raises(PolicyError):
        tools.invoke(
            workspace_id, "sandbox_python", {"script": "print('tampered')"}, actor="member_user",
            actor_kind="user", actor_role="member", permissions=["*"],
            approval_id=approval_id, approval_token=token,
        )
    # Correct payload consumes single-use token and executes.
    result = tools.invoke(
        workspace_id, "sandbox_python", script_args, actor="member_user",
        actor_kind="user", actor_role="member", permissions=["*"],
        approval_id=approval_id, approval_token=token,
    )
    assert result["result"]["ok"] is True
    assert result["result"]["stdout"].strip() == "sandbox-tool-ok"
    assert result["risk"] == "HIGH"
    # Token is single use.
    with pytest.raises(PolicyError):
        tools.invoke(
            workspace_id, "sandbox_python", script_args, actor="member_user",
            actor_kind="user", actor_role="member", permissions=["*"],
            approval_id=approval_id, approval_token=token,
        )
    # Owners/admins may run HIGH tools directly.
    direct = tools.invoke(
        workspace_id, "sandbox_python", {"script": "print(2+2)"}, actor="admin",
        actor_kind="user", actor_role="owner", permissions=["*"],
    )
    assert direct["result"]["stdout"].strip() == "4"
    actions = [e["action"] for e in app.audit.list_entries(workspace_id, limit=500)]
    assert "tool.approval_consumed" in actions


def test_plugin_manifest_validation_and_registration(app, workspace_id):
    clean = validate_plugin_manifest(PLUGIN_MANIFEST)
    assert clean["name"] == "demo-toolkit" and len(clean["tools"]) == 2
    assert set(PLUGIN_PERMISSIONS) >= {"read:workspace", "tool:call"}
    assert "text.uppercase" in PLUGIN_OPERATIONS

    def base() -> dict:
        return json.loads(json.dumps(PLUGIN_MANIFEST))

    def mutated(mutator) -> dict:
        manifest = base()
        mutator(manifest)
        return manifest

    bad_cases: list[dict] = [
        mutated(lambda m: m.__setitem__("entrypoint", "evil.sh")),
        mutated(lambda m: m.__setitem__("name", "Bad Name!")),
        mutated(lambda m: m.__setitem__("version", "1.0")),
        mutated(lambda m: m.__setitem__("license", "GPL-3.0-only")),
        mutated(lambda m: m.__setitem__("source", "")),
        mutated(lambda m: m.__setitem__("risk", "CRITICAL")),
        mutated(lambda m: m.__setitem__("permissions", ["shell:exec"])),
        mutated(lambda m: m.__setitem__("tools", [])),
        mutated(lambda m: m["tools"][0].__setitem__("risk", "CRITICAL")),
        mutated(lambda m: m["tools"][0].__setitem__("operation", "exec.shell")),
        mutated(lambda m: m["tools"][0].__setitem__("entrypoint", "./run.sh")),
        mutated(lambda m: m["tools"][1].__setitem__("name", "shout")),
        mutated(lambda m: m["tools"][0].__setitem__(
            "input_schema", {"properties": {"x": {"type": "function"}}}
        )),
        mutated(lambda m: m["tools"][0].__setitem__(
            "input_schema", {"properties": [], "required": []}
        )),
        mutated(lambda m: m["tools"][0].__setitem__(
            "input_schema", {"properties": {}, "required": "text"}
        )),
    ]
    for manifest in bad_cases:
        with pytest.raises((ValidationError, LicenseError)):
            validate_plugin_manifest(manifest)
    with pytest.raises(ValidationError):
        validate_plugin_manifest("not a object")
    wb = base()
    wb["source"] = "https://example.com/workbuddy-bench/plugin.zip"
    with pytest.raises(LicenseError):
        validate_plugin_manifest(wb)

    tools = app.tools
    registered = tools.register_plugin(
        workspace_id, PLUGIN_MANIFEST, actor="admin", provenance={"test": True}
    )
    plugin = registered["plugin"]
    assert plugin["name"] == "demo-toolkit" and plugin["version"] == "1.0.0"
    assert plugin["license"] == "Apache-2.0" and plugin["manifest_hash"]
    assert {t["name"] for t in registered["tools"]} == {"shout", "echo_identity"}
    assert all(t["type"] == "plugin" for t in registered["tools"])
    assert registered["tools"][0]["provenance"]["origin"] == "plugin"
    assert registered["tools"][0]["provenance"]["manifest_hash"] == plugin["manifest_hash"]
    with pytest.raises(ConflictError):
        tools.register_plugin(workspace_id, PLUGIN_MANIFEST, actor="admin")
    plugins = tools.list_plugins(workspace_id)
    assert [p["name"] for p in plugins] == ["demo-toolkit"]
    assert {t["name"] for t in plugins[0]["tools"]} == {"shout", "echo_identity"}

    # Invoke declarative plugin tools with schema enforcement.
    shout = tools.invoke(
        workspace_id, "shout", {"text": "quiet"}, actor="member", actor_role="member",
        permissions=["read:workspace"],
    )
    assert shout["result"] == {"text": "QUIET"}
    assert shout["type"] == "plugin"
    with pytest.raises(ValidationError):
        tools.invoke(workspace_id, "shout", {"wrong": "x"}, permissions=["read:workspace"])
    with pytest.raises(ValidationError):
        tools.invoke(workspace_id, "echo_identity", {}, permissions=["read:workspace"])
    ident = tools.invoke(
        workspace_id, "echo_identity", {"value": {"a": [1, 2]}}, permissions=["read:workspace"]
    )
    assert ident["result"] == {"value": {"a": [1, 2]}}
    # Missing permission denies required-permission builtin/tool.
    with pytest.raises(PolicyError, match="permissions"):
        tools.invoke(
            workspace_id, "shout", {"text": "no"}, actor="agent_1", actor_kind="agent",
            allowed_tools=["shout"], permissions=[],
        )
    # Disable plugin tool then restore.
    tools.update_tool(workspace_id, "shout", enabled=False)
    with pytest.raises(PolicyError):
        tools.invoke(workspace_id, "shout", {"text": "disabled"}, permissions=["read:workspace"])
    tools.update_tool(workspace_id, "shout", enabled=True)

    # Skills loader reads valid skill frontmatter only.
    skills = load_skills_from_tree(
        {
            "skills/one.md": "---\nname: one\ndescription: First skill.\n---\nBody",
            "skills/bad.md": "---\nname: wrong\n---\nBody",
            "skills/plain.md": "Plain skill body",
            "scripts/x.py": "print(1)",
        }
    )
    assert {s["name"] for s in skills} == {"one", "plain"}
    agent = app.agents.create_agent(workspace_id, "Skill Agent", template="researcher")
    loaded = tools.load_skills(app.agents.get_agent(workspace_id, agent["id"]))
    assert loaded and all(s["path"].startswith("skills/") for s in loaded)


MCP_SERVER_SOURCE = r'''
import json, sys

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        msg = json.loads(line)
    except ValueError:
        continue
    method = msg.get("method")
    rid = msg.get("id")
    if method == "initialize":
        result = {
            "protocolVersion": "2024-11-05",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "test-mcp", "version": "1.0.0"},
        }
    elif method == "tools/list":
        result = {"tools": [
            {"name": "echo", "description": "Echo text back.", "inputSchema": {
                "type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]}},
            {"name": "add", "description": "Add two ints.", "inputSchema": {
                "type": "object", "properties": {"a": {"type": "integer"}, "b": {"type": "integer"}}}},
        ]}
    elif method == "tools/call":
        params = msg.get("params") or {}
        name = params.get("name")
        args = params.get("arguments") or {}
        if name == "echo":
            result = {"content": [{"type": "text", "text": str(args.get("text", ""))}], "echo": args}
        elif name == "add":
            result = {"content": [{"type": "text", "text": str(int(args.get("a", 0)) + int(args.get("b", 0)))}]}
        else:
            result = None
            if rid is not None:
                sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "unknown tool"}}) + "\n")
                sys.stdout.flush()
            continue
    elif method == "notifications/initialized":
        continue
    else:
        result = None
        if rid is not None:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "unknown method"}}) + "\n")
            sys.stdout.flush()
        continue
    if rid is not None:
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rid, "result": result}) + "\n")
        sys.stdout.flush()
'''


def test_mcp_stdio_client(tmp_path, app, workspace_id):
    server_path = tmp_path / "mcp_server.py"
    server_path.write_text(MCP_SERVER_SOURCE, encoding="utf-8")
    client = MCPClient([sys.executable, "-u", str(server_path)], cwd=tmp_path, timeout_s=5.0)
    with pytest.raises(SandboxError):
        client.request("ping")  # not started yet
    started = client.start()
    assert started["serverInfo"]["name"] == "test-mcp"
    assert started["protocolVersion"] == "2024-11-05"
    listed = client.list_tools()
    assert {t["name"] for t in listed} == {"echo", "add"}
    echo = client.call_tool("echo", {"text": "hello mcp"})
    assert echo["content"][0]["text"] == "hello mcp"
    assert client.call_tool("add", {"a": 2, "b": 3})["content"][0]["text"] == "5"
    with pytest.raises(SandboxError, match="unknown tool"):
        client.call_tool("missing", {})
    # Bridge enforces allowlist, permissions and risk policy before calling MCP.
    bridge = MCPToolBridge(client, app.policy, workspace_id, tool_risks={"echo": "LOW", "add": "LOW"})
    result = bridge.invoke(
        "echo", {"text": "via bridge"}, actor="agent_1", actor_kind="agent", actor_role="member",
        permissions=["tool:call"], allowed_tools=["echo"],
    )
    assert result["echo"] == {"text": "via bridge"}
    with pytest.raises(PolicyError, match="allowlist"):
        bridge.invoke("echo", {"text": "x"}, actor="agent_1", actor_kind="agent", allowed_tools=["add"])
    with pytest.raises(PolicyError, match="allowlist"):
        bridge.invoke("echo", {"text": "x"}, actor="agent_1", actor_kind="agent")
    with pytest.raises(PolicyError, match="permissions"):
        bridge.invoke(
            "echo", {"text": "x"}, actor="agent_1", actor_kind="agent",
            allowed_tools=["echo"], permissions=[],
        )
    # Default bridge risk is HIGH -> pending approval for non-admin members.
    high_bridge = MCPToolBridge(client, app.policy, workspace_id)
    with pytest.raises(ApprovalRequiredError):
        high_bridge.invoke(
            "echo", {"text": "x"}, actor="member_1", actor_kind="agent",
            actor_role="member", allowed_tools=["echo"], permissions=["tool:call"],
        )
    client.close()
    # Context manager restarts cleanly.
    with MCPClient([sys.executable, "-u", str(server_path)], cwd=tmp_path) as managed:
        assert managed.call_tool("add", {"a": 40, "b": 2})["content"][0]["text"] == "42"

    # Command/cwd/env/timeout validation.
    for bad_cmd in ([], "python script.py", ["python", ""], ["python", "bad\narg"]):
        with pytest.raises(ValidationError):
            MCPClient(bad_cmd)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        MCPClient([sys.executable], cwd=tmp_path / "missing")
    with pytest.raises(ValidationError):
        MCPClient([sys.executable], timeout_s=100)
    with pytest.raises(ValidationError):
        MCPClient([sys.executable], env={"BAD\nKEY": "x"})


def test_mcp_timeout_and_crash_handling(tmp_path):
    sleeper = tmp_path / "sleepy.py"
    sleeper.write_text("import time\ntime.sleep(30)\n", encoding="utf-8")
    client = MCPClient([sys.executable, "-u", str(sleeper)], timeout_s=0.4)
    try:
        with pytest.raises(SandboxTimeoutError):
            client.start()
    finally:
        client.close(kill=True)
    crasher = tmp_path / "crasher.py"
    crasher.write_text("import sys\nsys.stderr.write('fatal boom\\n')\nsys.exit(2)\n", encoding="utf-8")
    crashing = MCPClient([sys.executable, "-u", str(crasher)], timeout_s=2.0)
    try:
        with pytest.raises((SandboxError, SandboxTimeoutError)):
            crashing.start()
    finally:
        crashing.close(kill=True)
    assert Path(tmp_path) == tmp_path
