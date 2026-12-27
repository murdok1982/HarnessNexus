# Copyright 2026 Google LLC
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

"""Identity, workspaces, RBAC, sessions, CSRF tokens and API tokens.

Passwords use stdlib scrypt (n=2^14, r=8, p=1, 16-byte salt). Session and API
tokens are random 32-byte values stored only as SHA-256 hashes. Every lookup is
scoped to workspace membership; non-members receive NotFound (no existence leak).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from .audit import AuditLedger
from .config import NexusConfig
from .errors import (
    ConflictError,
    ForbiddenError,
    NotFoundError,
    UnauthorizedError,
    ValidationError,
)
from .storage import Store, parse_ts, utc_now
from .validation import (
    ROLE_RANK,
    ROLES,
    ensure_enum,
    ensure_int,
    ensure_str,
    validate_classification,
    validate_id,
    validate_name,
    validate_slug,
    validate_username,
)

_SCRYPT_N = 2**14
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 32
_DUMMY_HASH = (
    "scrypt$16384$8$1$"
    + base64.urlsafe_b64encode(b"0" * 16).decode()
    + "$"
    + base64.urlsafe_b64encode(hashlib.sha256(b"nexus-dummy").digest()).decode()
)
TOKEN_SCOPES = ("read", "write", "admin")


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text.encode("ascii"))


def hash_password(password: str) -> str:
    if not isinstance(password, str) or len(password) < 10 or len(password) > 512:
        raise ValidationError(
            "Password must be between 10 and 512 characters", fields={"password": "min 10 characters"}
        )
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P, dklen=_SCRYPT_DKLEN
    )
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${_b64(salt)}${_b64(digest)}"


def verify_password(password: str, stored: str) -> bool:
    if not isinstance(password, str) or not isinstance(stored, str):
        return False
    try:
        parts = stored.split("$")
        if len(parts) != 6 or parts[0] != "scrypt":
            return False
        n, r, p = int(parts[1]), int(parts[2]), int(parts[3])
        if n > 2**15 or r > 16 or p > 8:
            return False
        salt = _unb64(parts[4])
        expected = _unb64(parts[5])
        actual = hashlib.scrypt(
            password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=len(expected)
        )
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError, MemoryError):
        return False


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _expiry(seconds: int) -> str:
    return (
        (datetime.now(timezone.utc) + timedelta(seconds=int(seconds)))
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


def _expired(value: str | None) -> bool:
    expires = parse_ts(value)
    return bool(expires and expires <= datetime.now(timezone.utc))


def _slugify(name: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:50] or "workspace"
    return base


class IdentityService:
    ROLE_RANK = ROLE_RANK

    def __init__(
        self,
        store: Store,
        config: NexusConfig | None = None,
        audit: AuditLedger | None = None,
        events: Any | None = None,
    ):
        self.store = store
        self.config = config or store.config or NexusConfig.from_env()
        self.audit = audit or AuditLedger(store)
        self.events = events

    # ------------------------------------------------------------------ bootstrap/users
    def bootstrap(
        self,
        *,
        workspace_name: str = "Local Workspace",
        username: str = "admin",
        password: str | None = None,
        display_name: str = "Local Administrator",
        classification: str | None = None,
    ) -> dict[str, Any]:
        """Create first workspace + owner. Generates a random password when omitted."""
        generated = password is None
        pwd = password if password is not None else secrets.token_urlsafe(24)
        with self.store.tx(immediate=True) as conn:
            existing = conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()
            if existing and int(existing["c"]) > 0:
                raise ConflictError("Nexus is already initialized")
            ws_name = validate_name(workspace_name, "workspace_name")
            uname = validate_username(username)
            cls = validate_classification(classification or self.config.workspace_classification)
            hash_value = hash_password(pwd)
            now = utc_now()
            ws_id = "ws_" + uuid.uuid4().hex
            user_id = "usr_" + uuid.uuid4().hex
            slug = _slugify(ws_name)
            suffix = 1
            while conn.execute("SELECT 1 FROM workspaces WHERE slug=?", (slug,)).fetchone():
                suffix += 1
                slug = f"{_slugify(ws_name)}-{suffix}"
            conn.execute(
                "INSERT INTO workspaces(id, name, slug, description, classification, settings_json, created_at) "
                "VALUES (?,?,?,?,?,?,?)",
                (ws_id, ws_name, slug, "", cls, "{}", now),
            )
            conn.execute(
                "INSERT INTO users(id, username, display_name, password_hash, is_system_admin, created_at) "
                "VALUES (?,?,?,?,1,?)",
                (user_id, uname, display_name.strip()[:100] or uname, hash_value, now),
            )
            conn.execute(
                "INSERT INTO workspace_members(workspace_id, user_id, role, created_at) VALUES (?,?,?,?)",
                (ws_id, user_id, "owner", now),
            )
            self.audit.append(
                ws_id,
                actor=user_id,
                action="workspace.bootstrap",
                resource_type="workspace",
                resource_id=ws_id,
                risk="MEDIUM",
                outcome="success",
                metadata={"generated_password": generated},
                conn=conn,
            )
        self._emit(ws_id, "workspace.bootstrap", {"workspace_id": ws_id, "user_id": user_id})
        return {
            "workspace": {
                "id": ws_id,
                "name": ws_name,
                "slug": slug,
                "classification": cls,
            },
            "user": {
                "id": user_id,
                "username": uname,
                "display_name": display_name.strip()[:100] or uname,
                "is_system_admin": True,
            },
            "password": pwd,
            "generated_password": generated,
        }

    def create_user(
        self,
        username: str,
        password: str,
        *,
        display_name: str = "",
        is_system_admin: bool = False,
    ) -> dict[str, Any]:
        uname = validate_username(username)
        pwd_hash = hash_password(password)
        user_id = "usr_" + uuid.uuid4().hex
        now = utc_now()
        with self.store.tx(immediate=True) as conn:
            if conn.execute("SELECT 1 FROM users WHERE lower(username)=lower(?)", (uname,)).fetchone():
                raise ConflictError("Username already exists")
            conn.execute(
                "INSERT INTO users(id, username, display_name, password_hash, is_system_admin, created_at) "
                "VALUES (?,?,?,?,?,?)",
                (user_id, uname, (display_name or uname).strip()[:100], pwd_hash, int(bool(is_system_admin)), now),
            )
        return self.get_user(user_id)

    def get_user(self, user_id: str) -> dict[str, Any]:
        uid = validate_id(user_id, "user_id")
        with self.store.connect() as conn:
            row = conn.execute(
                "SELECT id, username, display_name, is_system_admin, created_at FROM users WHERE id=?",
                (uid,),
            ).fetchone()
        if not row:
            raise NotFoundError("User not found")
        out = dict(row)
        out["is_system_admin"] = bool(out["is_system_admin"])
        return out

    def list_users(self) -> list[dict[str, Any]]:
        with self.store.connect() as conn:
            rows = conn.execute(
                "SELECT id, username, display_name, is_system_admin, created_at FROM users ORDER BY username"
            ).fetchall()
        out = []
        for row in rows:
            item = dict(row)
            item["is_system_admin"] = bool(item["is_system_admin"])
            out.append(item)
        return out

    def authenticate(self, username: str, password: str) -> dict[str, Any] | None:
        try:
            uname = validate_username(username)
        except ValidationError:
            uname = str(username)[:64]
        with self.store.connect() as conn:
            row = conn.execute(
                "SELECT id, username, display_name, password_hash, is_system_admin FROM users WHERE lower(username)=lower(?)",
                (uname,),
            ).fetchone()
        if not row:
            verify_password(password if isinstance(password, str) else "", _DUMMY_HASH)
            return None
        if not verify_password(password if isinstance(password, str) else "", row["password_hash"]):
            return None
        return {
            "id": row["id"],
            "username": row["username"],
            "display_name": row["display_name"],
            "is_system_admin": bool(row["is_system_admin"]),
        }

    # ------------------------------------------------------------------ workspaces/members
    def create_workspace(
        self,
        name: str,
        *,
        owner_id: str,
        description: str = "",
        classification: str = "internal",
        slug: str | None = None,
        actor: str = "system",
    ) -> dict[str, Any]:
        ws_name = validate_name(name, "name")
        cls = validate_classification(classification)
        desc = ensure_str(description, "description", max_len=500, allow_empty=True) if description else ""
        owner = validate_id(owner_id, "owner_id")
        slug_value = validate_slug(slug) if slug else _slugify(ws_name)
        ws_id = "ws_" + uuid.uuid4().hex
        now = utc_now()
        with self.store.tx(immediate=True) as conn:
            if not conn.execute("SELECT 1 FROM users WHERE id=?", (owner,)).fetchone():
                raise NotFoundError("Owner user not found")
            if conn.execute("SELECT 1 FROM workspaces WHERE slug=?", (slug_value,)).fetchone():
                if slug:
                    raise ConflictError("Workspace slug already exists")
                suffix = 1
                base = slug_value
                while conn.execute("SELECT 1 FROM workspaces WHERE slug=?", (slug_value,)).fetchone():
                    suffix += 1
                    slug_value = f"{base}-{suffix}"[:64]
            conn.execute(
                "INSERT INTO workspaces(id, name, slug, description, classification, settings_json, created_at) "
                "VALUES (?,?,?,?,?,?,?)",
                (ws_id, ws_name, slug_value, desc, cls, "{}", now),
            )
            conn.execute(
                "INSERT INTO workspace_members(workspace_id, user_id, role, created_at) VALUES (?,?,?,?)",
                (ws_id, owner, "owner", now),
            )
            self.audit.append(
                ws_id,
                actor=actor,
                action="workspace.created",
                resource_type="workspace",
                resource_id=ws_id,
                risk="MEDIUM",
                metadata={"name": ws_name, "classification": cls},
                conn=conn,
            )
        self._emit(ws_id, "workspace.created", {"workspace_id": ws_id})
        return self.get_workspace(ws_id)

    def get_workspace(self, workspace_id: str) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        with self.store.connect() as conn:
            row = conn.execute("SELECT * FROM workspaces WHERE id=?", (ws,)).fetchone()
        if not row:
            raise NotFoundError("Workspace not found")
        out = dict(row)
        import json

        try:
            out["settings"] = json.loads(out.pop("settings_json"))
        except (ValueError, TypeError):
            out["settings"] = {}
        return out

    def update_workspace(
        self,
        workspace_id: str,
        *,
        actor: str,
        name: str | None = None,
        description: str | None = None,
        classification: str | None = None,
        settings: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        sets: list[str] = []
        params: list[Any] = []
        meta: dict[str, Any] = {}
        if name is not None:
            sets.append("name=?")
            params.append(validate_name(name, "name"))
            meta["name"] = True
        if description is not None:
            sets.append("description=?")
            params.append(ensure_str(description, "description", max_len=500, allow_empty=True))
            meta["description"] = True
        if classification is not None:
            sets.append("classification=?")
            params.append(validate_classification(classification))
            meta["classification"] = classification
        if settings is not None:
            if not isinstance(settings, dict):
                raise ValidationError("settings must be an object", fields={"settings": "must be object"})
            # Security controls are immutable; only safe runtime preferences allowed.
            forbidden = {
                k for k in settings
                if any(word in k.lower() for word in ("security", "sandbox", "audit", "policy", "approval", "risk"))
            }
            if forbidden:
                raise ForbiddenError("Security controls cannot be changed via workspace settings")
            import json

            sets.append("settings_json=?")
            params.append(json.dumps(settings, sort_keys=True))
            meta["settings"] = True
        if not sets:
            return self.get_workspace(ws)
        params.append(ws)
        with self.store.tx(immediate=True) as conn:
            row = conn.execute("SELECT 1 FROM workspaces WHERE id=?", (ws,)).fetchone()
            if not row:
                raise NotFoundError("Workspace not found")
            conn.execute(f"UPDATE workspaces SET {', '.join(sets)} WHERE id=?", params)  # nosec NEX-SEC-009: parameterized query, static column fragments
            self.audit.append(
                ws, actor=actor, action="workspace.updated", resource_type="workspace",
                resource_id=ws, risk="MEDIUM", metadata=meta, conn=conn,
            )
        self._emit(ws, "workspace.updated", {"workspace_id": ws, "fields": sorted(meta)})
        return self.get_workspace(ws)

    def list_workspaces_for_user(self, user_id: str) -> list[dict[str, Any]]:
        uid = validate_id(user_id, "user_id")
        with self.store.connect() as conn:
            rows = conn.execute(
                "SELECT w.id, w.name, w.slug, w.description, w.classification, m.role "
                "FROM workspace_members m JOIN workspaces w ON w.id=m.workspace_id "
                "WHERE m.user_id=? ORDER BY w.name",
                (uid,),
            ).fetchall()
        return [dict(r) for r in rows]

    def list_members(self, workspace_id: str) -> list[dict[str, Any]]:
        ws = validate_id(workspace_id, "workspace_id")
        with self.store.connect() as conn:
            rows = conn.execute(
                "SELECT m.user_id, u.username, u.display_name, m.role, m.created_at "
                "FROM workspace_members m JOIN users u ON u.id=m.user_id "
                "WHERE m.workspace_id=? ORDER BY m.created_at",
                (ws,),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_membership(self, user_id: str, workspace_id: str) -> str | None:
        with self.store.connect() as conn:
            row = conn.execute(
                "SELECT role FROM workspace_members WHERE workspace_id=? AND user_id=?",
                (workspace_id, user_id),
            ).fetchone()
        return str(row["role"]) if row else None

    def add_member(
        self,
        workspace_id: str,
        user_id: str,
        role: str,
        *,
        actor: str = "system",
        actor_role: str = "owner",
    ) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        uid = validate_id(user_id, "user_id")
        role_value = ensure_enum(role, "role", ROLES)
        if actor_role in ("admin", "member", "viewer") and role_value in ("owner", "admin"):
            raise ForbiddenError("Only an owner can grant admin or owner roles")
        now = utc_now()
        with self.store.tx(immediate=True) as conn:
            if not conn.execute("SELECT 1 FROM workspaces WHERE id=?", (ws,)).fetchone():
                raise NotFoundError("Workspace not found")
            if not conn.execute("SELECT 1 FROM users WHERE id=?", (uid,)).fetchone():
                raise NotFoundError("User not found")
            if conn.execute(
                "SELECT 1 FROM workspace_members WHERE workspace_id=? AND user_id=?", (ws, uid)
            ).fetchone():
                raise ConflictError("User is already a workspace member")
            conn.execute(
                "INSERT INTO workspace_members(workspace_id, user_id, role, created_at) VALUES (?,?,?,?)",
                (ws, uid, role_value, now),
            )
            self.audit.append(
                ws, actor=actor, action="member.added", resource_type="member", resource_id=uid,
                risk="MEDIUM", metadata={"role": role_value}, conn=conn,
            )
        self._emit(ws, "member.added", {"user_id": uid, "role": role_value})
        return {"user_id": uid, "workspace_id": ws, "role": role_value}

    def update_member_role(
        self,
        workspace_id: str,
        user_id: str,
        role: str,
        *,
        actor: str,
        actor_role: str = "owner",
    ) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        uid = validate_id(user_id, "user_id")
        role_value = ensure_enum(role, "role", ROLES)
        with self.store.tx(immediate=True) as conn:
            row = conn.execute(
                "SELECT role FROM workspace_members WHERE workspace_id=? AND user_id=?", (ws, uid)
            ).fetchone()
            if not row:
                raise NotFoundError("Membership not found")
            current = str(row["role"])
            if actor_role not in ("owner", "system") and (
                current in ("owner", "admin") or role_value in ("owner", "admin")
            ):
                raise ForbiddenError("Only an owner can change owner/admin roles")
            if current == "owner" and role_value != "owner":
                owners = conn.execute(
                    "SELECT COUNT(*) AS c FROM workspace_members WHERE workspace_id=? AND role='owner'",
                    (ws,),
                ).fetchone()
                if int(owners["c"]) <= 1:
                    raise ConflictError("Workspace must retain at least one owner")
            conn.execute(
                "UPDATE workspace_members SET role=? WHERE workspace_id=? AND user_id=?",
                (role_value, ws, uid),
            )
            self.audit.append(
                ws, actor=actor, action="member.role_updated", resource_type="member", resource_id=uid,
                risk="MEDIUM", metadata={"from": current, "to": role_value}, conn=conn,
            )
        self._emit(ws, "member.role_updated", {"user_id": uid, "role": role_value})
        return {"user_id": uid, "workspace_id": ws, "role": role_value}

    def remove_member(
        self, workspace_id: str, user_id: str, *, actor: str, actor_role: str = "owner"
    ) -> bool:
        ws = validate_id(workspace_id, "workspace_id")
        uid = validate_id(user_id, "user_id")
        with self.store.tx(immediate=True) as conn:
            row = conn.execute(
                "SELECT role FROM workspace_members WHERE workspace_id=? AND user_id=?", (ws, uid)
            ).fetchone()
            if not row:
                raise NotFoundError("Membership not found")
            current = str(row["role"])
            if actor_role not in ("owner", "system") and current in ("owner", "admin"):
                raise ForbiddenError("Only an owner can remove owner/admin members")
            if current == "owner":
                owners = conn.execute(
                    "SELECT COUNT(*) AS c FROM workspace_members WHERE workspace_id=? AND role='owner'",
                    (ws,),
                ).fetchone()
                if int(owners["c"]) <= 1:
                    raise ConflictError("Workspace must retain at least one owner")
            conn.execute(
                "DELETE FROM workspace_members WHERE workspace_id=? AND user_id=?", (ws, uid)
            )
            conn.execute(
                "UPDATE sessions SET revoked=1 WHERE workspace_id=? AND user_id=?", (ws, uid)
            )
            self.audit.append(
                ws, actor=actor, action="member.removed", resource_type="member", resource_id=uid,
                risk="MEDIUM", conn=conn,
            )
        self._emit(ws, "member.removed", {"user_id": uid})
        return True

    # ------------------------------------------------------------------ access checks
    def require_role(
        self,
        user: dict[str, Any],
        workspace_id: str,
        required_role: str = "viewer",
    ) -> str:
        ws = validate_id(workspace_id, "workspace_id")
        with self.store.connect() as conn:
            ws_row = conn.execute("SELECT 1 FROM workspaces WHERE id=?", (ws,)).fetchone()
            if not ws_row:
                raise NotFoundError("Workspace not found")
            if user.get("is_system_admin"):
                return "owner"
            row = conn.execute(
                "SELECT role FROM workspace_members WHERE workspace_id=? AND user_id=?",
                (ws, user.get("id", "")),
            ).fetchone()
        if not row:
            # Non-members must not learn whether the workspace/resource exists.
            raise NotFoundError("Workspace not found")
        role = str(row["role"])
        if ROLE_RANK.get(role, 0) < ROLE_RANK.get(required_role, 0):
            raise ForbiddenError(f"Role '{role}' cannot perform this action")
        return role

    # ------------------------------------------------------------------ sessions
    def create_session(
        self,
        user_id: str,
        workspace_id: str,
        *,
        ip: str = "",
        user_agent: str = "",
        ttl_s: int | None = None,
    ) -> dict[str, Any]:
        uid = validate_id(user_id, "user_id")
        ws = validate_id(workspace_id, "workspace_id")
        ttl = self.config.session_ttl_s if ttl_s is None else ensure_int(ttl_s, "ttl_s", minimum=30, maximum=30 * 24 * 3600)
        user = self.get_user(uid)
        self.require_role(user, ws, "viewer")
        raw = secrets.token_urlsafe(48)
        csrf = secrets.token_urlsafe(32)
        now = utc_now()
        expires = _expiry(ttl)
        with self.store.tx(immediate=True) as conn:
            conn.execute("DELETE FROM sessions WHERE expires_at <= ? OR revoked=1", (now,))
            conn.execute(
                "INSERT INTO sessions(token_hash, user_id, workspace_id, csrf_token, expires_at, created_at, ip, user_agent) "
                "VALUES (?,?,?,?,?,?,?,?)",
                (_token_hash(raw), uid, ws, csrf, expires, now, str(ip)[:64], str(user_agent)[:200]),
            )
            self.audit.append(
                ws, actor=uid, action="auth.login", resource_type="session", resource_id="",
                risk="LOW", metadata={"ip": str(ip)[:64]}, conn=conn,
            )
        return {
            "token": raw,
            "csrf_token": csrf,
            "expires_at": expires,
            "workspace_id": ws,
            "user_id": uid,
        }

    def resolve_session(self, token: str) -> dict[str, Any]:
        if not isinstance(token, str) or len(token) < 20 or len(token) > 256:
            raise UnauthorizedError("Invalid session")
        digest = _token_hash(token)
        with self.store.connect() as conn:
            row = conn.execute(
                "SELECT s.*, u.username, u.display_name, u.is_system_admin, u.created_at AS user_created_at "
                "FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?",
                (digest,),
            ).fetchone()
            if not row:
                raise UnauthorizedError("Invalid session")
            if row["revoked"] or _expired(row["expires_at"]):
                raise UnauthorizedError("Session expired")
            member = conn.execute(
                "SELECT role FROM workspace_members WHERE workspace_id=? AND user_id=?",
                (row["workspace_id"], row["user_id"]),
            ).fetchone()
        if not member and not row["is_system_admin"]:
            raise UnauthorizedError("Session is no longer valid")
        return {
            "user": {
                "id": row["user_id"],
                "username": row["username"],
                "display_name": row["display_name"],
                "is_system_admin": bool(row["is_system_admin"]),
            },
            "workspace_id": row["workspace_id"],
            "role": str(member["role"]) if member else "owner",
            "csrf_token": row["csrf_token"],
            "expires_at": row["expires_at"],
        }

    def revoke_session(self, token: str) -> bool:
        if not isinstance(token, str) or not token:
            return False
        with self.store.tx(immediate=True) as conn:
            cur = conn.execute(
                "UPDATE sessions SET revoked=1 WHERE token_hash=? AND revoked=0", (_token_hash(token),)
            )
            return cur.rowcount > 0

    # ------------------------------------------------------------------ API tokens
    def create_api_token(
        self,
        workspace_id: str,
        user_id: str,
        name: str,
        *,
        scopes: list[str] | None = None,
        ttl_s: int | None = None,
        actor: str = "system",
    ) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        uid = validate_id(user_id, "user_id")
        token_name = ensure_str(name, "name", min_len=1, max_len=100)
        scope_list = ["read", "write"] if scopes is None else list(scopes)
        if not scope_list or any(s not in TOKEN_SCOPES for s in scope_list):
            raise ValidationError(
                "Invalid token scopes", fields={"scopes": f"subset of {', '.join(TOKEN_SCOPES)}"}
            )
        user = self.get_user(uid)
        self.require_role(user, ws, "viewer")
        ttl = self.config.api_token_ttl_s if ttl_s is None else ensure_int(ttl_s, "ttl_s", minimum=60, maximum=365 * 24 * 3600)
        raw = "nxp_" + secrets.token_urlsafe(36)
        token_id = "tok_" + uuid.uuid4().hex
        now = utc_now()
        expires = _expiry(ttl)
        import json

        with self.store.tx(immediate=True) as conn:
            conn.execute(
                "INSERT INTO api_tokens(id, workspace_id, user_id, name, token_hash, scopes_json, expires_at, created_at) "
                "VALUES (?,?,?,?,?,?,?,?)",
                (token_id, ws, uid, token_name, _token_hash(raw), json.dumps(scope_list), expires, now),
            )
            self.audit.append(
                ws, actor=actor, action="token.created", resource_type="api_token", resource_id=token_id,
                risk="MEDIUM", metadata={"name": token_name, "scopes": scope_list}, conn=conn,
            )
        return {
            "id": token_id,
            "workspace_id": ws,
            "user_id": uid,
            "name": token_name,
            "scopes": scope_list,
            "expires_at": expires,
            "created_at": now,
            "token": raw,
        }

    def list_api_tokens(self, workspace_id: str) -> list[dict[str, Any]]:
        ws = validate_id(workspace_id, "workspace_id")
        import json

        with self.store.connect() as conn:
            rows = conn.execute(
                "SELECT id, workspace_id, user_id, name, scopes_json, expires_at, created_at, last_used_at, revoked_at "
                "FROM api_tokens WHERE workspace_id=? ORDER BY created_at DESC",
                (ws,),
            ).fetchall()
        out = []
        for row in rows:
            item = dict(row)
            item["scopes"] = json.loads(item.pop("scopes_json") or "[]")
            out.append(item)
        return out

    def revoke_api_token(self, workspace_id: str, token_id: str, *, actor: str = "system") -> bool:
        ws = validate_id(workspace_id, "workspace_id")
        tid = validate_id(token_id, "token_id")
        now = utc_now()
        with self.store.tx(immediate=True) as conn:
            cur = conn.execute(
                "UPDATE api_tokens SET revoked_at=? WHERE workspace_id=? AND id=? AND revoked_at IS NULL",
                (now, ws, tid),
            )
            if cur.rowcount == 0:
                raise NotFoundError("API token not found")
            self.audit.append(
                ws, actor=actor, action="token.revoked", resource_type="api_token",
                resource_id=tid, risk="MEDIUM", conn=conn,
            )
        return True

    def resolve_api_token(self, token: str) -> dict[str, Any]:
        if not isinstance(token, str) or not token.startswith("nxp_") or len(token) > 256:
            raise UnauthorizedError("Invalid API token")
        digest = _token_hash(token)
        with self.store.connect() as conn:
            row = conn.execute(
                "SELECT t.*, u.username, u.display_name, u.is_system_admin FROM api_tokens t "
                "JOIN users u ON u.id=t.user_id WHERE t.token_hash=?",
                (digest,),
            ).fetchone()
            if not row or row["revoked_at"] or _expired(row["expires_at"]):
                raise UnauthorizedError("API token is invalid or expired")
            member = conn.execute(
                "SELECT role FROM workspace_members WHERE workspace_id=? AND user_id=?",
                (row["workspace_id"], row["user_id"]),
            ).fetchone()
        if not member and not row["is_system_admin"]:
            raise UnauthorizedError("API token membership revoked")
        import json

        try:
            scopes = json.loads(row["scopes_json"] or "[]")
        except (ValueError, TypeError):
            scopes = ["read"]
        with self.store.tx(immediate=True) as conn:
            conn.execute("UPDATE api_tokens SET last_used_at=? WHERE id=?", (utc_now(), row["id"]))
        return {
            "user": {
                "id": row["user_id"],
                "username": row["username"],
                "display_name": row["display_name"],
                "is_system_admin": bool(row["is_system_admin"]),
            },
            "workspace_id": row["workspace_id"],
            "role": str(member["role"]) if member else "owner",
            "scopes": scopes,
            "token_id": row["id"],
            "auth_kind": "api_token",
        }

    def _emit(self, workspace_id: str, event_type: str, payload: dict[str, Any]) -> None:
        if self.events is None:
            return
        try:
            self.events.publish(workspace_id, event_type, payload, actor="identity")
        except Exception:
            pass


__all__ = ["IdentityService", "hash_password", "verify_password", "TOKEN_SCOPES"]
