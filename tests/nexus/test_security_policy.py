"""Security policy, approvals and SSRF defenses (AC-17, AC-19)."""

from __future__ import annotations

import http.server
import socket
import threading

import pytest

from harness2.nexus.errors import (
    ApprovalRequiredError,
    NotFoundError,
    PolicyError,
    SandboxError,
    ValidationError,
)
from harness2.nexus.security.policy import (
    CRITICAL_HARD_DENY,
    RISK_MATRIX,
    PolicyEngine,
    ToolPermissionManager,
    classify_action,
)
from harness2.nexus.security.sandbox import (
    SandboxProfile,
    safe_http_request,
    validate_url,
)


def test_risk_matrix_and_classification():
    for level in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
        assert level in RISK_MATRIX.values()
    assert classify_action("read.agent") == "LOW"
    assert classify_action("propose.candidate") == "LOW"
    assert classify_action("agent.create") == "MEDIUM"
    assert classify_action("tool.invoke") == "MEDIUM"
    assert classify_action("deploy.worker") == "HIGH"
    assert classify_action("plugin.install") == "HIGH"
    assert classify_action("unknown.something") == "HIGH"
    for action in CRITICAL_HARD_DENY:
        assert classify_action(action) == "CRITICAL"
    assert "self_approve" in CRITICAL_HARD_DENY
    assert "disable_audit" in CRITICAL_HARD_DENY


def test_policy_agent_cannot_self_authorize_and_critical_denied(app, workspace_id):
    policy = app.policy
    # LOW/MEDIUM allowed for an agent with a matching permission scope.
    low = policy.authorize(
        workspace_id,
        actor="agent_1",
        actor_kind="agent",
        action="read.memory",
        permissions={"read.memory"},
    )
    assert low.allowed and low.risk == "LOW"
    missing = policy.authorize(
        workspace_id,
        actor="agent_1",
        actor_kind="agent",
        action="agent.create",
        permissions={"read.memory"},
    )
    assert not missing.allowed and "Permission" in missing.reason

    # HIGH risk creates a pending approval instead of executing.
    high = policy.authorize(
        workspace_id,
        actor="agent_1",
        actor_kind="agent",
        action="deploy.worker",
        permissions={"*"},
        payload={"endpoint": "https://worker.example"},
        requester_agent="agent_1",
    )
    assert not high.allowed and high.requires_approval and high.risk == "HIGH"
    approval_id = high.approval_id
    assert approval_id
    with pytest.raises(ApprovalRequiredError) as exc:
        policy.enforce(
            workspace_id,
            actor="agent_1",
            actor_kind="agent",
            action="deploy.worker",
            permissions={"*"},
        )
    assert exc.value.status == 202
    assert exc.value.details["approval_id"]

    # Agent/requester cannot approve its own request (even if given admin role).
    with pytest.raises(PolicyError):
        policy.decide_approval(
            workspace_id,
            approval_id,
            approver_user_id="agent_1",
            approver_role="admin",
            decision="approved",
        )
    # Non-admin roles cannot decide.
    with pytest.raises(PolicyError):
        policy.decide_approval(
            workspace_id,
            approval_id,
            approver_user_id="human_member",
            approver_role="member",
            decision="approved",
        )

    # A different human admin approves; token returned once and never stored plaintext.
    decided = policy.decide_approval(
        workspace_id,
        approval_id,
        approver_user_id="human_admin",
        approver_role="admin",
        decision="approved",
        reason="Ticket CHG-1 approved",
    )
    token = decided["approval_token"]
    assert decided["status"] == "approved"
    with app.store.connect() as conn:
        row = conn.execute(
            "SELECT approval_token_hash FROM approvals WHERE id=?", (approval_id,)
        ).fetchone()
        assert row["approval_token_hash"] != token
        assert len(row["approval_token_hash"]) == 64

    # Consume requires exact action/payload, token is single-use.
    with pytest.raises(PolicyError):
        policy.consume_approval(
            workspace_id, approval_id, token, action="other.action", payload={"x": 1}
        )
    with pytest.raises(PolicyError):
        policy.consume_approval(
            workspace_id, approval_id, "wrong-token", action="deploy.worker",
            payload={"endpoint": "https://worker.example"},
        )
    with pytest.raises(PolicyError):
        policy.consume_approval(
            workspace_id, approval_id, token, action="deploy.worker", payload={"different": True}
        )
    assert policy.consume_approval(
        workspace_id,
        approval_id,
        token,
        action="deploy.worker",
        payload={"endpoint": "https://worker.example"},
    )
    with pytest.raises(PolicyError):
        policy.consume_approval(
            workspace_id, approval_id, token, action="deploy.worker",
            payload={"endpoint": "https://worker.example"},
        )

    # CRITICAL is hard-denied even with wildcard permissions and prior approval tokens.
    for action in ("self_approve", "disable_audit", "alter_evaluation"):
        decision = policy.authorize(
            workspace_id,
            actor="agent_1",
            actor_kind="agent",
            action=action,
            permissions={"*"},
            risk="CRITICAL",
        )
        assert not decision.allowed and decision.outcome == "denied"
        assert not decision.requires_approval
    with pytest.raises(PolicyError):
        policy.consume_approval(
            workspace_id,
            approval_id,
            token,
            action="disable_audit",
            payload={"endpoint": "https://worker.example"},
        )
    with pytest.raises(PolicyError):
        policy.request_approval(
            workspace_id, action="disable_audit", risk="CRITICAL", requested_by="user_1"
        )
    with pytest.raises(ValidationError):
        policy.request_approval(
            workspace_id, action="read.memory", risk="LOW", requested_by="user_1"
        )

    # Denied approvals are terminal.
    denied_req = policy.request_approval(
        workspace_id, action="deploy.worker", risk="HIGH", requested_by="user_requester"
    )
    denied = policy.decide_approval(
        workspace_id,
        denied_req["id"],
        approver_user_id="owner_2",
        approver_role="owner",
        decision="denied",
        reason="Not justified",
    )
    assert denied["status"] == "denied" and "approval_token" not in denied
    with pytest.raises(PolicyError):
        policy.decide_approval(
            workspace_id,
            denied_req["id"],
            approver_user_id="owner_3",
            approver_role="owner",
            decision="approved",
        )

    # All decisions are in the audit ledger.
    actions = [entry["action"] for entry in app.audit.list_entries(workspace_id, limit=500)]
    assert "approval.requested" in actions
    assert "approval.approved" in actions
    assert "approval.denied" in actions
    assert "approval.consumed" in actions
    assert "approval.self_approve_denied" in actions or any(
        a.startswith("policy.") for a in actions
    )
    assert app.audit.verify()["ok"]


def test_approval_expiry_and_tampering(app, workspace_id):
    policy = app.policy
    # Expired approval request cannot be approved.
    req = policy.request_approval(
        workspace_id,
        action="deploy.worker",
        risk="HIGH",
        requested_by="user_a",
        ttl_s=60,
    )
    with app.store.tx(immediate=True) as conn:
        conn.execute(
            "UPDATE approvals SET expires_at='2000-01-01T00:00:00.000000Z' WHERE id=?",
            (req["id"],),
        )
    with pytest.raises(PolicyError):
        policy.decide_approval(
            workspace_id,
            req["id"],
            approver_user_id="admin_b",
            approver_role="admin",
            decision="approved",
        )
    assert policy.get_approval(workspace_id, req["id"])["status"] == "expired"

    # Expired approval token cannot be consumed.
    req2 = policy.request_approval(
        workspace_id, action="deploy.worker", risk="HIGH", requested_by="user_a", ttl_s=600
    )
    approved = policy.decide_approval(
        workspace_id,
        req2["id"],
        approver_user_id="admin_b",
        approver_role="admin",
        decision="approved",
    )
    with app.store.tx(immediate=True) as conn:
        conn.execute(
            "UPDATE approvals SET token_expires_at='2000-01-01T00:00:00.000000Z' WHERE id=?",
            (req2["id"],),
        )
    with pytest.raises(PolicyError):
        policy.consume_approval(
            workspace_id, req2["id"], approved["approval_token"], action="deploy.worker"
        )

    # Cross-workspace approval lookups do not leak existence.
    other_ws = app.identity.create_workspace(
        "Other", owner_id=app.identity.list_users()[0]["id"], classification="internal"
    )
    with pytest.raises(NotFoundError):
        policy.get_approval(other_ws["id"], req2["id"])


def test_tool_permission_manager(app, workspace_id):
    manager = ToolPermissionManager(app.policy)
    denied = manager.check(
        workspace_id,
        actor="agent_1",
        tool_name="shell",
        tool_risk="MEDIUM",
        allowed_tools=["read_file"],
        granted_permissions=["*"],
    )
    assert not denied.allowed and "allowlist" in denied.reason
    missing = manager.check(
        workspace_id,
        actor="agent_1",
        tool_name="read_file",
        tool_risk="LOW",
        allowed_tools=["read_file"],
        required_permissions=["fs:read"],
        granted_permissions=[],
    )
    assert not missing.allowed and "permissions" in missing.reason
    allowed = manager.check(
        workspace_id,
        actor="agent_1",
        tool_name="read_file",
        tool_risk="LOW",
        allowed_tools=["read_file"],
        required_permissions=["fs:read"],
        granted_permissions=["fs:read"],
    )
    assert allowed.allowed
    high = manager.check(
        workspace_id,
        actor="agent_1",
        tool_name="deploy",
        tool_risk="HIGH",
        allowed_tools=["*"],
        granted_permissions=["*"],
    )
    assert not high.allowed and high.requires_approval
    assert PolicyEngine is not None


def test_ssrf_url_policy(monkeypatch):
    blocked = [
        "http://127.0.0.1/",
        "http://127.0.0.1:11434/api",
        "http://localhost/",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/",
        "http://172.16.5.4/",
        "http://192.168.1.10/",
        "http://[::1]/",
        "http://[fd00::1]/",
        "http://metadata.google.internal/",
        "http://service.local/",
        "http://0.0.0.0/",
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379/_INFO",
        "ftp://example.com/file",
        "http://user:pass@example.com/",
        "http://example.com/" + chr(13) + chr(10) + "X-Injected: 1",
        "javascript:alert(1)",
    ]
    for url in blocked:
        with pytest.raises((SandboxError, ValidationError), match="."):
            validate_url(url, resolve_dns=False)
    # Explicit allowlist permits the local provider endpoint only when listed.
    checked = validate_url(
        "http://127.0.0.1:11434/api/chat", allowlist=["127.0.0.1"], resolve_dns=False
    )
    assert checked.hostname == "127.0.0.1" and checked.port == 11434
    with pytest.raises(SandboxError):
        validate_url("http://127.0.0.1:11434/api/chat", resolve_dns=False)
    with pytest.raises(SandboxError):
        validate_url("http://127.0.0.2:11434/", allowlist=["127.0.0.1"], resolve_dns=False)
    # allow_private is the explicit broad opt-in used by tests/local deployments.
    assert validate_url("http://127.0.0.1:8080", allow_private=True, resolve_dns=False).port == 8080

    # DNS resolution to a private/loopback address is blocked.
    real_getaddrinfo = socket.getaddrinfo

    def fake_getaddrinfo(host, port, *args, **kwargs):
        if host == "evil.example":
            return [
                (
                    socket.AF_INET,
                    socket.SOCK_STREAM,
                    6,
                    "",
                    ("10.23.45.67", port or 80),
                )
            ]
        if host == "public.example":
            return [
                (
                    socket.AF_INET,
                    socket.SOCK_STREAM,
                    6,
                    "",
                    ("93.184.216.34", port or 443),
                )
            ]
        if host == "ollama.local":
            return [
                (
                    socket.AF_INET,
                    socket.SOCK_STREAM,
                    6,
                    "",
                    ("127.0.0.1", port or 11434),
                )
            ]
        return real_getaddrinfo(host, port, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    with pytest.raises(SandboxError, match="private"):
        validate_url("http://evil.example/")
    allowed = validate_url("https://public.example/path")
    assert allowed.resolved_ips == ("93.184.216.34",)
    # Allowlisted host can resolve privately (explicit local provider opt-in).
    local = validate_url("http://ollama.local:11434", allowlist=["ollama.local"])
    assert local.resolved_ips == ("127.0.0.1",) and local.hostname == "ollama.local"


def test_safe_http_redirect_to_private_is_blocked():
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            if self.path == "/redirect":
                self.send_response(302)
                self.send_header("Location", "http://10.0.0.9/secret")
                self.end_headers()
            else:
                body = b"ok"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        def log_message(self, *args):
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
    thread.start()
    try:
        host, port = server.server_address[:2]
        # Explicit allowlist for this test stub; redirect target is not allowlisted.
        base = f"http://{host}:{port}"
        ok = safe_http_request(base + "/ok", allowlist=[host], resolve_dns=False, timeout=5)
        assert ok.status == 200 and ok.text() == "ok"
        with pytest.raises(SandboxError, match="Private|blocked"):
            safe_http_request(
                base + "/redirect", allowlist=[host], resolve_dns=False, timeout=5
            )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
    assert SandboxProfile().allow_network is False
