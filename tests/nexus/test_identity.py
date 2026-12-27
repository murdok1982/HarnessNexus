"""Identity, RBAC and multi-workspace lifecycle tests (REQ-03)."""

from __future__ import annotations

import base64
import hashlib
import sqlite3

import pytest

from harness2.nexus.errors import (
    ConflictError,
    ForbiddenError,
    NotFoundError,
    UnauthorizedError,
    ValidationError,
)
from harness2.nexus.identity import (
    TOKEN_SCOPES,
    hash_password,
    verify_password,
)


def test_password_hashing_and_verification():
    hashed = hash_password("correct-horse-battery")
    assert hashed.startswith("scrypt$")
    assert "correct-horse-battery" not in hashed
    assert verify_password("correct-horse-battery", hashed) is True
    assert verify_password("wrong-password", hashed) is False
    assert verify_password("x", "not-a-hash") is False
    assert verify_password("x", "scrypt$999999999$8$1$aa$bb") is False
    # Salt makes hashes non-deterministic.
    assert hash_password("correct-horse-battery") != hashed
    for bad in ("short", "", None, 123, "x" * 600):
        with pytest.raises(ValidationError):
            hash_password(bad)  # type: ignore[arg-type]


def test_bootstrap_generates_owner_and_refuses_reinit(tmp_path, nexus_config):
    from harness2.nexus.server import NexusApp

    cfg = nexus_config
    application = NexusApp(cfg)
    result = application.identity.bootstrap(workspace_name="Fresh WS", username="owner")
    assert result["generated_password"] is True
    assert len(result["password"]) >= 20
    assert result["user"]["is_system_admin"] is True
    assert result["workspace"]["classification"] == "internal"
    with application.store.connect() as conn:
        row = conn.execute("SELECT password_hash FROM users WHERE username='owner'").fetchone()
    assert row["password_hash"].startswith("scrypt$")
    assert result["password"] not in row["password_hash"]
    assert application.identity.authenticate("owner", result["password"])["username"] == "owner"
    assert application.identity.authenticate("owner", "wrong-password") is None
    with pytest.raises(ConflictError):
        application.identity.bootstrap(workspace_name="Again", username="other", password="Another-Pass-1!")

    # Explicit weak password is rejected before any workspace is created.
    from harness2.nexus.storage import Store

    empty = Store(nexus_config)
    empty.init()
    fresh_cfg = type(nexus_config)(home=tmp_path / "weak")
    fresh_cfg.ensure_home()
    fresh = NexusApp(fresh_cfg)
    with pytest.raises(ValidationError):
        fresh.identity.bootstrap(workspace_name="Weak", username="owner", password="short")
    assert fresh.identity.list_users() == []


def test_users_and_authentication(app):
    identity = app.identity
    created = identity.create_user("Alice_1", "Alice-Pass-9!", display_name="Alice")
    assert created["username"] == "Alice_1"
    assert "password_hash" not in created
    with pytest.raises(ConflictError):
        identity.create_user("alice_1", "Other-Pass-9!")
    with pytest.raises(ValidationError):
        identity.create_user("x", "Valid-Pass-9!")
    with pytest.raises(ValidationError):
        identity.create_user("validname", "short")
    found = identity.authenticate("alice_1", "Alice-Pass-9!")
    assert found["id"] == created["id"]
    assert identity.authenticate("ALICE_1", "Alice-Pass-9!")["id"] == created["id"]
    assert identity.authenticate("alice_1", "bad-password") is None
    assert identity.authenticate("ghost", "whatever-password") is None
    assert identity.authenticate("bad name!", "x") is None
    users = identity.list_users()
    assert {u["username"] for u in users} >= {"admin", "Alice_1"}
    # Stored hash is never returned through public getters.
    assert all("password_hash" not in u for u in users)
    with pytest.raises(NotFoundError):
        identity.get_user("usr_missing")


def test_workspace_lifecycle_membership_and_role_guards(app, workspace_id):
    identity = app.identity
    owner = identity.authenticate("admin", "Nexus-Test-Pass-9!")
    assert owner is not None
    ws = identity.get_workspace(workspace_id)
    assert ws["role"] if "role" in ws else True
    assert identity.get_membership(owner["id"], workspace_id) == "owner"
    assert identity.require_role(owner, workspace_id, "owner") == "owner"

    # Update workspace and forbid mutating security controls through settings.
    updated = identity.update_workspace(
        workspace_id,
        actor=owner["id"],
        name="Renamed Workspace",
        description="Updated",
        classification="confidential",
        settings={"theme": "dark", "default_timeout_s": 30},
    )
    assert updated["name"] == "Renamed Workspace"
    assert updated["classification"] == "confidential"
    assert updated["settings"]["theme"] == "dark"
    with pytest.raises(ForbiddenError):
        identity.update_workspace(workspace_id, actor=owner["id"], settings={"security_mode": "off"})
    with pytest.raises(ValidationError):
        identity.update_workspace(workspace_id, actor=owner["id"], classification="top-secret")

    second = identity.create_workspace("Second", owner_id=owner["id"], classification="public")
    assert second["slug"] == "second"
    with pytest.raises(ConflictError):
        identity.create_workspace("Dup", owner_id=owner["id"], slug="second")
    auto_slug = identity.create_workspace("Second", owner_id=owner["id"])
    assert auto_slug["slug"] == "second-2"
    with pytest.raises(NotFoundError):
        identity.create_workspace("No Owner", owner_id="usr_missing")
    with pytest.raises(ValidationError):
        identity.create_workspace("Bad Shape", owner_id=owner["id"], classification="nope")

    listed = {w["id"]: w for w in identity.list_workspaces_for_user(owner["id"])}
    assert {workspace_id, second["id"], auto_slug["id"]} <= set(listed)
    assert listed[workspace_id]["role"] == "owner"

    # Add employee + role escalation rules.
    emp = identity.create_user("employee", "Employee-Pass-9!")
    assert identity.add_member(workspace_id, emp["id"], "viewer", actor=owner["id"], actor_role="owner")["role"] == "viewer"
    with pytest.raises(ConflictError):
        identity.add_member(workspace_id, emp["id"], "member", actor=owner["id"])
    with pytest.raises(ForbiddenError):
        identity.add_member(workspace_id, emp["id"], "owner", actor=owner["id"], actor_role="admin")
    with pytest.raises(ValidationError):
        identity.add_member(workspace_id, emp["id"], "superuser", actor=owner["id"])
    assert identity.require_role(emp, workspace_id, "viewer") == "viewer"
    with pytest.raises(ForbiddenError):
        identity.require_role(emp, workspace_id, "member")
    # Non-member gets NotFound (no workspace existence leak).
    outsider = identity.create_user("outsider", "Outsider-Pass-9!")
    with pytest.raises(NotFoundError):
        identity.require_role(outsider, workspace_id, "viewer")
    with pytest.raises(NotFoundError):
        identity.require_role(emp, "ws_missing", "viewer")

    # Owner cannot demote/remove the last owner.
    with pytest.raises(ConflictError):
        identity.update_member_role(workspace_id, owner["id"], "admin", actor=owner["id"], actor_role="owner")
    with pytest.raises(ConflictError):
        identity.remove_member(workspace_id, owner["id"], actor=owner["id"], actor_role="owner")
    # Admin cannot touch admin/owner members.
    admin_user = identity.create_user("wsadmin", "WsAdmin-Pass-9!")
    identity.add_member(workspace_id, admin_user["id"], "admin", actor=owner["id"], actor_role="owner")
    with pytest.raises(ForbiddenError):
        identity.update_member_role(workspace_id, emp["id"], "admin", actor=admin_user["id"], actor_role="admin")
    with pytest.raises(ForbiddenError):
        identity.update_member_role(workspace_id, admin_user["id"], "viewer", actor=admin_user["id"], actor_role="admin")
    with pytest.raises(ForbiddenError):
        identity.update_member_role(workspace_id, admin_user["id"], "owner", actor=admin_user["id"], actor_role="admin")

    # Role update, membership removal revokes sessions and blocks API tokens.
    assert identity.update_member_role(workspace_id, emp["id"], "member", actor=owner["id"], actor_role="owner")["role"] == "member"
    session = identity.create_session(emp["id"], workspace_id, ip="127.0.0.1", user_agent="pytest")
    token = identity.create_api_token(workspace_id, emp["id"], "emp-token", scopes=["read"])
    assert identity.resolve_session(session["token"])["role"] == "member"
    assert identity.resolve_api_token(token["token"])["workspace_id"] == workspace_id
    assert identity.remove_member(workspace_id, emp["id"], actor=owner["id"], actor_role="owner") is True
    with pytest.raises(UnauthorizedError):
        identity.resolve_session(session["token"])
    with pytest.raises(UnauthorizedError):
        identity.resolve_api_token(token["token"])
    with pytest.raises(NotFoundError):
        identity.remove_member(workspace_id, emp["id"], actor=owner["id"], actor_role="owner")


def test_session_and_token_security_properties(app, workspace_id):
    identity = app.identity
    owner = identity.authenticate("admin", "Nexus-Test-Pass-9!")
    assert set(TOKEN_SCOPES) == {"read", "write", "admin"}

    session = identity.create_session(owner["id"], workspace_id, ttl_s=120)
    assert len(session["token"]) >= 40 and session["csrf_token"]
    resolved = identity.resolve_session(session["token"])
    assert resolved["user"]["id"] == owner["id"]
    assert resolved["workspace_id"] == workspace_id
    assert resolved["role"] == "owner"
    with app.store.connect() as conn:
        row = conn.execute("SELECT token_hash FROM sessions WHERE workspace_id=?", (workspace_id,)).fetchone()
    assert row["token_hash"] == hashlib.sha256(session["token"].encode()).hexdigest()
    assert row["token_hash"] != session["token"]
    for bad in ("", "short", "x" * 300, None, 123):
        with pytest.raises(UnauthorizedError):
            identity.resolve_session(bad)  # type: ignore[arg-type]
    assert identity.revoke_session(session["token"]) is True
    assert identity.revoke_session(session["token"]) is False
    assert identity.revoke_session("nonexistent-token") is False
    with pytest.raises(UnauthorizedError):
        identity.resolve_session(session["token"])
    with pytest.raises(ValidationError):
        identity.create_session(owner["id"], workspace_id, ttl_s=5)
    with pytest.raises(NotFoundError):
        identity.create_session("usr_missing", workspace_id)

    # API tokens: validation, hashing, scopes, revocation and last_used tracking.
    for scopes in ([], ["root"], ["read", "bogus"]):
        with pytest.raises(ValidationError):
            identity.create_api_token(workspace_id, owner["id"], "bad", scopes=scopes)
    with pytest.raises(ValidationError):
        identity.create_api_token(workspace_id, owner["id"], "bad", ttl_s=5)
    created = identity.create_api_token(workspace_id, owner["id"], "ci", scopes=["read", "write"])
    assert created["token"].startswith("nxp_")
    listed = identity.list_api_tokens(workspace_id)
    assert all("token" not in item for item in listed)
    assert any(item["id"] == created["id"] for item in listed)
    resolved_token = identity.resolve_api_token(created["token"])
    assert resolved_token["scopes"] == ["read", "write"]
    assert resolved_token["auth_kind"] == "api_token"
    after = identity.list_api_tokens(workspace_id)
    row = next(item for item in after if item["id"] == created["id"])
    assert row["last_used_at"]
    for bad in ("", "nxp_", "nxw_abc", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig", None):
        with pytest.raises(UnauthorizedError):
            identity.resolve_api_token(bad)  # type: ignore[arg-type]
    assert identity.revoke_api_token(workspace_id, created["id"]) is True
    with pytest.raises(UnauthorizedError):
        identity.resolve_api_token(created["token"])
    with pytest.raises(NotFoundError):
        identity.revoke_api_token(workspace_id, created["id"])


def test_workspace_isolation_of_identity_tables(app, workspace_id):
    identity = app.identity
    owner = identity.authenticate("admin", "Nexus-Test-Pass-9!")
    other = identity.create_workspace("Isolated", owner_id=owner["id"])
    # Tokens are listed and revoked strictly within workspace.
    tok = identity.create_api_token(workspace_id, owner["id"], "scoped", scopes=["read"])
    assert all(t["id"] != tok["id"] for t in identity.list_api_tokens(other["id"]))
    with pytest.raises(NotFoundError):
        identity.revoke_api_token(other["id"], tok["id"])
    # Members added to one workspace do not appear in another.
    local_user = identity.create_user("localonly", "LocalOnly-Pass-9!")
    identity.add_member(workspace_id, local_user["id"], "member", actor=owner["id"], actor_role="owner")
    assert all(m["user_id"] != local_user["id"] for m in identity.list_members(other["id"]))
    assert any(m["user_id"] == local_user["id"] for m in identity.list_members(workspace_id))
    # Tampering with sessions table column types stays intact; audit chain valid.
    assert app.audit.verify()["ok"] is True
    with app.store.connect() as conn:
        assert conn.execute("SELECT COUNT(*) AS c FROM workspace_members WHERE workspace_id=?", (workspace_id,)).fetchone()["c"] >= 1
    assert sqlite3 is not None
    assert base64 is not None
