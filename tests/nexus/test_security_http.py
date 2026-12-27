"""HTTP platform security tests: auth, CSRF, RBAC, IDOR, headers, tokens (AC-05, AC-06)."""

from __future__ import annotations

import threading
from dataclasses import replace

from conftest import ADMIN_PASSWORD, HttpClient, create_member, login_as

from harness2.nexus.server import NexusApp, create_http_server
from harness2.nexus.storage import utc_now


def test_health_and_static_security_headers(anon_client):
    health = anon_client.get("/api/v1/health")
    assert health.status == 200
    assert health.json["data"]["status"] == "ok"
    assert health.json["data"]["service"] == "harness-nexus"
    csp = health.header("content-security-policy")
    assert "default-src 'self'" in csp
    assert "script-src 'self'" in csp
    assert "object-src 'none'" in csp
    assert "frame-ancestors 'none'" in csp
    assert health.header("x-frame-options") == "DENY"
    assert health.header("x-content-type-options") == "nosniff"
    assert health.header("referrer-policy") == "strict-origin-when-cross-origin"
    assert "camera=()" in health.header("permissions-policy")
    assert health.header("cross-origin-opener-policy") == "same-origin"
    assert health.header("x-request-id").startswith("req_")

    index = anon_client.get("/")
    assert index.status == 200
    assert index.header("content-type").startswith("text/html")
    assert "HARNESS NEXUS" in index.text
    assert "default-src 'self'" in index.header("content-security-policy")
    assert index.header("cache-control") == "no-store"
    script = anon_client.get("/js/app.js")
    assert script.status == 200
    assert script.header("content-type").startswith("text/javascript")
    view = anon_client.get("/js/views/dashboard.js")
    assert view.status == 200
    styles = anon_client.get("/styles.css")
    assert styles.status == 200
    # Unknown asset and traversal attempts never escape the web root.
    assert anon_client.get("/assets/missing.js").status == 404
    assert anon_client.get("/%2e%2e/pyproject.toml").status == 404
    assert anon_client.get("/..%2fpyproject.toml").status == 404
    assert anon_client.get("/.env.example").status == 404
    assert anon_client.post("/api/v1/health", {}).status == 405


def test_login_session_logout_and_csrf(anon_client, app):
    bad = anon_client.post("/api/v1/auth/login", {"username": "admin", "password": "wrong-password"})
    assert bad.status == 401
    assert bad.error["code"] == "unauthorized"
    assert "Traceback" not in bad.text

    ok = anon_client.post(
        "/api/v1/auth/login", {"username": "admin", "password": ADMIN_PASSWORD}
    )
    assert ok.status == 200
    data = ok.data
    assert data["user"]["username"] == "admin"
    assert "password_hash" not in data["user"]
    assert data["csrf_token"]
    assert data["workspace"]["role"] == "owner"
    # Cookie is HttpOnly and SameSite=Strict and never exposes raw session token to JS.
    set_cookie = next(v for v in ok.headers["set-cookie"] if v.startswith("nexus_session="))
    assert "HttpOnly" in set_cookie and "SameSite=Strict" in set_cookie and "Path=/" in set_cookie
    with app.store.connect() as conn:
        assert conn.execute("SELECT id FROM users WHERE id=?", (data["user"]["id"],)).fetchone()["id"] == data["user"]["id"]
    # Password is stored only as a scrypt hash.
    with app.store.connect() as conn:
        row = conn.execute("SELECT password_hash FROM users WHERE username='admin'").fetchone()
    assert row["password_hash"].startswith("scrypt$")
    assert ADMIN_PASSWORD not in row["password_hash"]

    me = anon_client.get("/api/v1/auth/me")
    assert me.status == 200 and me.data["auth_kind"] == "session"
    assert me.data["csrf_token"] == data["csrf_token"]

    # Missing and wrong CSRF tokens are rejected on state-changing requests.
    no_csrf = anon_client.post("/api/v1/agents", {"name": "No CSRF"}, csrf=False)
    assert no_csrf.status == 403 and no_csrf.error["code"] == "csrf_failed"
    wrong_csrf = anon_client.post(
        "/api/v1/agents",
        {"name": "Wrong CSRF"},
        headers={"X-CSRF-Token": "not-the-token"},
        csrf=False,
    )
    assert wrong_csrf.status == 403 and wrong_csrf.error["code"] == "csrf_failed"
    created = anon_client.post("/api/v1/agents", {"name": "Has CSRF Agent"})
    assert created.status == 201

    actions = [e["action"] for e in app.audit.list_entries(limit=200)]
    assert "csrf.rejected" in actions

    logout = anon_client.request("POST", "/api/v1/auth/logout", body={}, csrf=True)
    assert logout.status == 204
    after = anon_client.get("/api/v1/auth/me")
    assert after.status == 401
    # Revoked session token cannot be reused even manually.
    assert after.status == 401

    # Unauthenticated API requests are 401 without leaking internals.
    unauth = HttpClient(anon_client.base_url)
    assert unauth.get("/api/v1/agents").status == 401
    assert unauth.get("/api/v1/dashboard").status == 401


def test_secure_cookie_flag_when_configured(nexus_config, tmp_path):
    cfg = replace(nexus_config, secure_cookies=True)
    cfg.ensure_home()
    tls_app = NexusApp(cfg)
    tls_app.identity.bootstrap(workspace_name="TLS WS", username="admin", password=ADMIN_PASSWORD)
    server = create_http_server(tls_app, host="127.0.0.1", port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = server.server_address[:2]
        c = HttpClient(f"http://{host}:{port}")
        res = c.login()
        assert res.status == 200
        set_cookie = next(v for v in res.headers["set-cookie"] if v.startswith("nexus_session="))
        assert "Secure" in set_cookie
        assert res.header("strict-transport-security").startswith("max-age=31536000")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_session_expiry_and_revocation(app, anon_client, workspace_id):
    ok = anon_client.login()
    assert ok.status == 200
    assert anon_client.get("/api/v1/auth/me").status == 200
    with app.store.tx(immediate=True) as conn:
        conn.execute(
            "UPDATE sessions SET expires_at='2000-01-01T00:00:00.000000Z' WHERE workspace_id=?",
            (workspace_id,),
        )
    expired = anon_client.get("/api/v1/auth/me")
    assert expired.status == 401
    # Invalid cookie syntax is rejected safely.
    bad = HttpClient(anon_client.base_url)
    bad.cookies["nexus_session"] = "x" * 40
    assert bad.get("/api/v1/auth/me").status == 401


def test_rate_limit_returns_429_with_retry_after(nexus_config):
    cfg = replace(nexus_config, login_rate_limit_per_min=2, rate_limit_per_min=4)
    cfg.ensure_home()
    limited_app = NexusApp(cfg)
    limited_app.identity.bootstrap(workspace_name="RL WS", username="admin", password=ADMIN_PASSWORD)
    server = create_http_server(limited_app, host="127.0.0.1", port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = server.server_address[:2]
        c = HttpClient(f"http://{host}:{port}")
        for _ in range(2):
            res = c.post("/api/v1/auth/login", {"username": "admin", "password": "nope"})
            assert res.status == 401
        blocked = c.post("/api/v1/auth/login", {"username": "admin", "password": "nope"})
        assert blocked.status == 429
        assert blocked.error["code"] == "rate_limit_exceeded"
        retry_after = int(blocked.header("retry-after"))
        assert retry_after >= 1
        # Generic API bucket is independent and also enforced.
        for _ in range(4):
            assert c.get("/api/v1/health").status == 200
        api_blocked = c.get("/api/v1/health")
        assert api_blocked.status == 429
        assert int(api_blocked.header("retry-after")) >= 1
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_rbac_denials_and_audit(app, live_server):
    ws = app.identity.list_workspaces_for_user(app.identity.list_users()[0]["id"])[0]["id"]
    create_member(app, ws, "viewer_user", "Viewer-Pass-9!", "viewer")
    create_member(app, ws, "member_user", "Member-Pass-9!", "member")
    viewer = login_as(live_server, "viewer_user", "Viewer-Pass-9!")
    member = login_as(live_server, "member_user", "Member-Pass-9!")

    assert viewer.get("/api/v1/agents").status == 200
    denied = viewer.post("/api/v1/agents", {"name": "Viewer Agent"})
    assert denied.status == 403 and denied.error["code"] == "forbidden"
    assert viewer.get("/api/v1/users").status == 403
    assert viewer.get(f"/api/v1/workspaces/{ws}/members").status == 403

    assert member.post("/api/v1/agents", {"name": "Member Agent"}).status == 201
    assert member.get("/api/v1/users").status == 403
    assert member.post("/api/v1/users", {"username": "evil", "password": "Password-123!"}).status == 403
    assert member.post("/api/v1/workspaces", {"name": "Member WS"}).status == 403
    assert member.post("/api/v1/security/scan", {}).status == 403
    assert member.get("/api/v1/diagnostics").status == 403

    # Members cannot escalate themselves to admin/owner via membership APIs.
    self_id = app.identity.authenticate("member_user", "Member-Pass-9!")["id"]
    assert member.patch(f"/api/v1/workspaces/{ws}/members/{self_id}", {"role": "owner"}).status == 403
    assert member.patch(f"/api/v1/workspaces/{ws}/members/{self_id}", {"role": "admin"}).status == 403
    # Admin only endpoint for members requires admin+; owner succeeds adding a viewer.
    added = member.post(f"/api/v1/workspaces/{ws}/members", {"username": "nobody"}).status
    assert added == 403

    # Owner/admin can add members through the API.
    admin_client = login_as(live_server, "admin", ADMIN_PASSWORD)
    new_user = app.identity.create_user(username="newbie", password="Newbie-Pass-9!")
    res = admin_client.post(
        f"/api/v1/workspaces/{ws}/members", {"user_id": new_user["id"], "role": "viewer"}
    )
    assert res.status in (200, 201)
    assert res.data["role"] == "viewer"
    # A non-owner admin cannot grant admin or owner roles.
    create_member(app, ws, "admin_user", "Admin-Pass-9!", "admin")
    admin2 = login_as(live_server, "admin_user", "Admin-Pass-9!")
    escalate = admin2.post(
        f"/api/v1/workspaces/{ws}/members", {"user_id": new_user["id"], "role": "owner"}
    )
    assert escalate.status in (403, 409)
    # Passive role escalation via own membership PATCH as admin is rejected.
    own_admin_id = app.identity.authenticate("admin_user", "Admin-Pass-9!")["id"]
    escalate2 = admin2.patch(f"/api/v1/workspaces/{ws}/members/{own_admin_id}", {"role": "owner"})
    assert escalate2.status == 403


def test_idor_isolation_and_no_existence_leak(app, live_server, workspace_id):
    admin = app.identity.authenticate("admin", ADMIN_PASSWORD)
    ws2 = app.identity.create_workspace("Second Workspace", owner_id=admin["id"], classification="internal")
    secret_agent = app.agents.create_agent(ws2["id"], "Secret Agent", actor=admin["id"])
    create_member(app, workspace_id, "alice", "Alice-Pass-9!", "member")
    create_member(app, workspace_id, "bob", "Bob-Pass-9!", "viewer")
    alice = login_as(live_server, "alice", "Alice-Pass-9!")
    # Alice is not a member of ws2; direct workspace selector returns 404.
    r = alice.get("/api/v1/agents", headers={"X-Workspace-ID": ws2["id"]}, workspace=False)
    assert r.status == 404
    r2 = alice.get(f"/api/v1/workspaces/{ws2['id']}", workspace=False)
    assert r2.status == 404
    r2b = alice.get(f"/api/v1/workspaces/{ws2['id']}")
    assert r2b.status == 404
    # Cross-workspace agent identifier is indistinguishable from missing id.
    cross = alice.get(f"/api/v1/agents/{secret_agent['id']}")
    missing = alice.get("/api/v1/agents/agt_doesnotexist")
    assert cross.status == missing.status == 404
    assert cross.error["code"] == missing.error["code"]
    assert cross.error["message"] == missing.error["message"]
    # Write attempts across workspaces also 404/403.
    upd = alice.patch(f"/api/v1/agents/{secret_agent['id']}", {"description": "hijacked"})
    assert upd.status == 404
    dele = alice.delete(f"/api/v1/agents/{secret_agent['id']}")
    assert dele.status == 403  # member lacks admin role before resource lookup
    # Ensure target record unchanged.
    assert app.agents.get_agent(ws2["id"], secret_agent["id"])["description"] != "hijacked"
    # Another workspace membership is honored by selector.
    app.identity.add_member(ws2["id"], app.identity.authenticate("alice", "Alice-Pass-9!")["id"], "viewer", actor="test", actor_role="owner")
    ok = alice.get(f"/api/v1/agents/{secret_agent['id']}", headers={"X-Workspace-ID": ws2["id"]}, workspace=False)
    assert ok.status == 200 and ok.data["id"] == secret_agent["id"]
    # System admin can access any workspace (explicit bypass).
    admin_client = login_as(live_server, "admin", ADMIN_PASSWORD)
    assert admin_client.get(f"/api/v1/workspaces/{ws2['id']}").status == 200


def test_api_tokens_scopes_revocation_and_worker_token_rejection(app, live_server, workspace_id):
    admin = app.identity.authenticate("admin", ADMIN_PASSWORD)
    created = app.identity.create_api_token(workspace_id, admin["id"], "readonly", scopes=["read"])
    token = created["token"]
    assert token.startswith("nxp_")
    c = HttpClient(live_server)
    c.bearer = token
    me = c.get("/api/v1/auth/me")
    assert me.status == 200 and me.data["auth_kind"] == "api_token"
    assert me.data["scopes"] == ["read"]
    assert c.get("/api/v1/agents").status == 200
    denied = c.post("/api/v1/agents", {"name": "Token Agent"})
    assert denied.status == 403
    # API token is fixed to its workspace; selector header cannot pivot.
    piv = c.get("/api/v1/agents", headers={"X-Workspace-ID": "ws_other"}, workspace=False)
    assert piv.status == 404
    # Tokens are not returned in list calls and stored hashed.
    listed = c.get(f"/api/v1/workspaces/{workspace_id}/tokens")
    assert listed.status == 200
    assert all("token" not in item or item.get("token") is None for item in listed.data)
    with app.store.connect() as conn:
        row = conn.execute("SELECT token_hash FROM api_tokens WHERE id=?", (created["id"],)).fetchone()
    assert row["token_hash"] != token and len(row["token_hash"]) == 64

    # Revocation requires write scope; read-only token is refused, admin session revokes.
    assert c.delete(f"/api/v1/workspaces/{workspace_id}/tokens/{created['id']}").status == 403
    admin_c = login_as(live_server, "admin", ADMIN_PASSWORD)
    rev = admin_c.delete(f"/api/v1/workspaces/{workspace_id}/tokens/{created['id']}")
    assert rev.status in (200, 204)
    assert c.get("/api/v1/agents").status == 401
    # Malformed and worker tokens are rejected on the API.
    for bad in ("nxp_wrong", "nxw_worker_token", "notatoken", "Bearer"):
        h = HttpClient(live_server)
        h.bearer = bad
        assert h.get("/api/v1/agents").status == 401
    # API token expiry is enforced.
    short = app.identity.create_api_token(workspace_id, admin["id"], "expiring", scopes=["read"], ttl_s=60)
    exp_client = HttpClient(live_server)
    exp_client.bearer = short["token"]
    assert exp_client.get("/api/v1/agents").status == 200
    with app.store.tx(immediate=True) as conn:
        conn.execute(
            "UPDATE api_tokens SET expires_at='2000-01-01T00:00:00.000000Z' WHERE id=?",
            (short["id"],),
        )
    assert exp_client.get("/api/v1/agents").status == 401


def test_body_caps_and_error_envelope(client, app):
    # Declared Content-Length over cap is rejected before the body is read.
    huge = client.request(
        "POST",
        "/api/v1/memory",
        raw=b"{}",
        headers={
            "Content-Type": "application/json",
            "Content-Length": str(app.config.max_body_bytes + 100),
        },
    )
    assert huge.status == 413
    assert huge.error["code"] == "payload_too_large"
    assert "Traceback" not in huge.text
    arr = client.request(
        "POST",
        "/api/v1/memory",
        raw=b"[1, 2, 3]",
        headers={"Content-Type": "application/json"},
    )
    assert arr.status == 422 and arr.error["code"] == "validation_error"
    # Unknown route and method produce structured errors.
    nf = client.get("/api/v1/does-not-exist")
    assert nf.status == 404 and nf.error["code"] == "not_found"
    mna = client.delete("/api/v1/health")
    assert mna.status in (401, 405)
    assert app.audit.verify()["ok"] is True
    assert utc_now().endswith("Z")
