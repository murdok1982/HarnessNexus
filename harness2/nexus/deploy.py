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

"""Hybrid deployment: local-first mode, optional signed remote workers, backups.

Local mode needs no cloud, Docker, Node or credentials. Remote workers are
strictly opt-in: endpoints require TLS unless an explicit loopback opt-in is
configured, credentials are short-lived and revocable, jobs are HMAC-signed
with expiry and replay protection, and confidential/secret workspace data is
never selected for automatic sync.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from .audit import AuditLedger
from .config import NexusConfig
from .errors import (
    ConflictError,
    NotFoundError,
    PolicyError,
    UnauthorizedError,
    ValidationError,
)
from .events import EventBus
from .security.policy import PolicyEngine
from .security.secrets import SecretManager
from .storage import Store, parse_ts, utc_now
from .validation import (
    canonical_json,
    ensure_bool,
    ensure_dict,
    ensure_int,
    ensure_list,
    ensure_str,
    validate_classification,
    validate_id,
)

SYNC_CLASSIFICATIONS = ("public", "internal", "confidential", "secret")
AUTO_SYNC_ALLOWED = ("public", "internal")
MIN_WORKER_TTL_S = 60
MAX_WORKER_TTL_S = 24 * 3600
MAX_JOB_AGE_S = 300
CLOCK_SKEW_S = 60
_LOCAL_LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "::1")


def _b64url(data: bytes) -> str:
    import base64

    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


class HybridDeployer:
    def __init__(
        self,
        store: Store,
        config: NexusConfig | None = None,
        audit: AuditLedger | None = None,
        events: EventBus | None = None,
        secrets: SecretManager | None = None,
        policy: PolicyEngine | None = None,
    ):
        self.store = store
        self.config = config or store.config or NexusConfig.from_env()
        self.audit = audit or AuditLedger(store)
        self.events = events
        self.secrets = secrets or SecretManager(store, self.config)
        self.policy = policy or PolicyEngine(store, self.config, self.audit)
        self._seen_nonces: set[str] = set()
        self._loopback_opt_in = False

    def _emit(self, ws: str, event_type: str, payload: dict[str, Any], actor: str) -> None:
        if self.events is not None:
            try:
                self.events.publish(ws, event_type, payload, actor=actor)
            except Exception:
                pass

    # ------------------------------------------------------------------ endpoint policy
    def _validate_endpoint(self, endpoint: str) -> str:
        import urllib.parse

        text = ensure_str(endpoint, "endpoint", min_len=8, max_len=500)
        try:
            parsed = urllib.parse.urlsplit(text)
        except ValueError as exc:
            raise ValidationError("Invalid worker endpoint", fields={"endpoint": "invalid URL"}) from exc
        if not parsed.hostname or parsed.username or parsed.password:
            raise ValidationError(
                "Worker endpoint must be a plain URL without credentials",
                fields={"endpoint": "host required, no credentials"},
            )
        if parsed.query or parsed.fragment:
            raise ValidationError(
                "Worker endpoint must not include query or fragment",
                fields={"endpoint": "no query/fragment"},
            )
        host = parsed.hostname.lower()
        if parsed.scheme == "https":
            return text.rstrip("/")
        if parsed.scheme == "http" and host in _LOCAL_LOOPBACK_HOSTS:
            # Loopback HTTP is only valid for an explicit test/local worker opt-in.
            if not (self.config.allow_remote_insecure_loopback or self._loopback_opt_in):
                raise ValidationError(
                    "Remote worker endpoints require TLS (set explicit loopback opt-in for tests)",
                    fields={"endpoint": "https required"},
                )
            return text.rstrip("/")
        raise ValidationError(
            "Remote worker endpoints require HTTPS",
            fields={"endpoint": "https required"},
        )

    def register_worker(
        self,
        workspace_id: str,
        name: str,
        endpoint: str,
        *,
        ttl_s: int = 600,
        loopback_opt_in: bool = False,
        actor: str = "system",
        actor_role: str = "admin",
    ) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        clean_name = ensure_str(name, "name", min_len=1, max_len=64)
        clean_ttl = ensure_int(ttl_s, "ttl_s", minimum=MIN_WORKER_TTL_S, maximum=MAX_WORKER_TTL_S)
        clean_loopback = ensure_bool(loopback_opt_in, "loopback_opt_in")
        if actor_role not in ("admin", "owner", "system"):
            raise PolicyError("Only workspace admins or owners may register remote workers")
        self._loopback_opt_in = clean_loopback
        try:
            clean_endpoint = self._validate_endpoint(endpoint)
        finally:
            self._loopback_opt_in = False
        decision = self.policy.authorize(
            ws, actor=actor, action="deploy.worker.register", actor_kind="user",
            actor_role=actor_role, resource_type="worker", resource_id=clean_name,
        )
        if not decision.allowed:
            raise PolicyError(decision.reason)
        token = "nxw_" + secrets.token_urlsafe(36)
        hmac_key = secrets.token_bytes(32)
        worker_id = "wrk_" + uuid.uuid4().hex
        now = utc_now()
        expires = (
            datetime.now(timezone.utc) + timedelta(seconds=clean_ttl)
        ).isoformat(timespec="microseconds").replace("+00:00", "Z")
        ciphertext, nonce = self.secrets._seal(hmac_key.hex())
        with self.store.tx(immediate=True) as conn:
            if not conn.execute("SELECT 1 FROM workspaces WHERE id=?", (ws,)).fetchone():
                raise NotFoundError("Workspace not found")
            if conn.execute(
                "SELECT 1 FROM worker_credentials WHERE workspace_id=? AND worker_name=? AND revoked=0",
                (ws, clean_name),
            ).fetchone():
                raise ConflictError("An active worker with this name already exists")
            conn.execute(
                "INSERT INTO worker_credentials(id, workspace_id, worker_name, token_hash, "
                "hmac_key_ciphertext, expires_at, revoked, created_at) VALUES (?,?,?,?,?,?,?,?)",
                (
                    worker_id, ws, clean_name, hashlib.sha256(token.encode()).hexdigest(),
                    json.dumps({"ciphertext": ciphertext, "nonce": nonce}), expires, 0, now,
                ),
            )
            self.audit.append(
                ws, actor=actor, action="worker.registered", resource_type="worker",
                resource_id=worker_id, risk="MEDIUM",
                metadata={"endpoint": clean_endpoint, "ttl_s": clean_ttl, "tls": clean_endpoint.startswith("https://")},
                conn=conn,
            )
        self._emit(ws, "worker.registered", {"worker_id": worker_id, "name": clean_name}, actor)
        return {
            "id": worker_id,
            "workspace_id": ws,
            "name": clean_name,
            "endpoint": clean_endpoint,
            "token": token,
            "hmac_key": hmac_key.hex(),
            "expires_at": expires,
            "ttl_s": clean_ttl,
        }

    def list_workers(self, workspace_id: str, *, include_revoked: bool = False) -> list[dict[str, Any]]:
        ws = validate_id(workspace_id, "workspace_id")
        sql = (
            "SELECT id, workspace_id, worker_name, expires_at, revoked, created_at "
            "FROM worker_credentials WHERE workspace_id=?"
        )
        if not include_revoked:
            sql += " AND revoked=0"
        sql += " ORDER BY created_at DESC"
        with self.store.connect() as conn:
            rows = conn.execute(sql, (ws,)).fetchall()
        out = []
        for row in rows:
            item = dict(row)
            item["expired"] = bool(self._is_expired(str(item["expires_at"])))
            item["revoked"] = bool(item["revoked"])
            out.append(item)
        return out

    @staticmethod
    def _is_expired(value: str, *, now: datetime | None = None) -> bool:
        parsed = parse_ts(value)
        if parsed is None:
            return True
        return parsed <= (now or datetime.now(timezone.utc))

    def _resolve_worker_row(self, conn: Any, ws: str, worker_id: str) -> Any:
        row = conn.execute(
            "SELECT * FROM worker_credentials WHERE workspace_id=? AND id=?", (ws, worker_id)
        ).fetchone()
        if not row:
            raise NotFoundError("Worker not found")
        return row

    def revoke_worker(self, workspace_id: str, worker_id: str, *, actor: str = "system") -> bool:
        ws = validate_id(workspace_id, "workspace_id")
        wid = validate_id(worker_id, "worker_id")
        with self.store.tx(immediate=True) as conn:
            row = self._resolve_worker_row(conn, ws, wid)
            conn.execute("UPDATE worker_credentials SET revoked=1 WHERE id=?", (wid,))
            self.audit.append(
                ws, actor=actor, action="worker.revoked", resource_type="worker",
                resource_id=wid, risk="MEDIUM", metadata={"name": row["worker_name"]}, conn=conn,
            )
        return True

    def _worker_key(self, workspace_id: str, worker_id: str) -> bytes:
        ws = validate_id(workspace_id, "workspace_id")
        wid = validate_id(worker_id, "worker_id")
        with self.store.connect() as conn:
            row = self._resolve_worker_row(conn, ws, wid)
        if row["revoked"]:
            raise UnauthorizedError("Worker credential revoked")
        if self._is_expired(str(row["expires_at"])):
            raise UnauthorizedError("Worker credential expired")
        stored = json.loads(row["hmac_key_ciphertext"])
        return bytes.fromhex(self.secrets._open(stored["ciphertext"], stored["nonce"]))

    def authenticate_token(self, token: str) -> dict[str, Any]:
        if not isinstance(token, str) or not token.startswith("nxw_") or len(token) > 256:
            raise UnauthorizedError("Invalid worker token")
        digest = hashlib.sha256(token.encode()).hexdigest()
        with self.store.connect() as conn:
            row = conn.execute(
                "SELECT * FROM worker_credentials WHERE token_hash=?", (digest,)
            ).fetchone()
        if not row or row["revoked"] or self._is_expired(str(row["expires_at"])):
            raise UnauthorizedError("Worker credential invalid or expired")
        return dict(row)

    # ------------------------------------------------------------------ sync policy
    def sync_plan(
        self,
        workspace_id: str,
        *,
        items: list[dict[str, Any]] | None = None,
        requested: list[str] | None = None,
    ) -> dict[str, Any]:
        """Classification-based selective sync. Confidential/secret are never auto-synced."""
        ws = validate_id(workspace_id, "workspace_id")
        with self.store.connect() as conn:
            row = conn.execute(
                "SELECT classification FROM workspaces WHERE id=?", (ws,)
            ).fetchone()
        if not row:
            raise NotFoundError("Workspace not found")
        ws_cls = validate_classification(row["classification"])
        entries = ensure_list(items or [], "items", max_items=500)
        eligible: list[dict[str, Any]] = []
        blocked: list[dict[str, Any]] = []
        for entry in entries:
            obj = ensure_dict(entry, "items[]")
            item_cls = validate_classification(obj.get("classification", ws_cls))
            if item_cls in AUTO_SYNC_ALLOWED and ws_cls in AUTO_SYNC_ALLOWED:
                eligible.append({**obj, "classification": item_cls})
            else:
                blocked.append({
                    "id": str(obj.get("id", ""))[:100],
                    "classification": item_cls,
                    "reason": "confidential/secret data is never auto-synced",
                })
        if requested is not None:
            for cls in ensure_list(requested, "requested", max_items=10, item_type=str):
                validate_classification(cls)
        return {
            "workspace_id": ws,
            "workspace_classification": ws_cls,
            "mode": "selective",
            "items": eligible,
            "eligible_count": len(eligible),
            "blocked": blocked,
            "blocked_count": len(blocked),
            "auto_sync_allowed": ws_cls in AUTO_SYNC_ALLOWED,
            "confidential_blocked": any(b["classification"] in ("confidential", "secret") for b in blocked),
        }

    # ------------------------------------------------------------------ signed jobs
    def sign_job(
        self, worker_id: str, workspace_id: str, job: dict[str, Any], *, hmac_key_hex: str,
        ttl_s: int = MAX_JOB_AGE_S,
    ) -> dict[str, Any]:
        payload = ensure_dict(job, "job")
        clean_ws = validate_id(workspace_id, "workspace_id")
        clean_worker = validate_id(worker_id, "worker_id")
        clean_ttl = ensure_int(ttl_s, "ttl_s", minimum=1, maximum=MAX_JOB_AGE_S)
        now = datetime.now(timezone.utc)
        envelope = {
            "worker_id": clean_worker,
            "workspace_id": clean_ws,
            "job": json.loads(json.dumps(payload, sort_keys=True)),
            "nonce": secrets.token_urlsafe(16),
            "issued_at": now.isoformat(timespec="microseconds").replace("+00:00", "Z"),
            "expires_at": (now + timedelta(seconds=clean_ttl))
            .isoformat(timespec="microseconds")
            .replace("+00:00", "Z"),
        }
        key = bytes.fromhex(str(hmac_key_hex))
        signature = hmac.new(
            key, canonical_json(envelope).encode("utf-8"), hashlib.sha256
        ).hexdigest()
        return {**envelope, "signature": signature}

    def verify_job(
        self,
        envelope: dict[str, Any],
        *,
        hmac_key_hex: str,
        worker_id: str | None = None,
        workspace_id: str | None = None,
        now: datetime | None = None,
        enforce_replay: bool = False,
    ) -> dict[str, Any]:
        if not isinstance(envelope, dict):
            raise UnauthorizedError("Job envelope must be an object")
        for field in ("worker_id", "workspace_id", "job", "nonce", "issued_at", "expires_at", "signature"):
            if field not in envelope:
                raise UnauthorizedError(f"Job envelope missing {field}")
        if worker_id is not None and envelope["worker_id"] != worker_id:
            raise UnauthorizedError("Job worker mismatch")
        if workspace_id is not None and envelope["workspace_id"] != workspace_id:
            raise UnauthorizedError("Job workspace mismatch")
        key = bytes.fromhex(str(hmac_key_hex))
        unsigned = {k: v for k, v in envelope.items() if k != "signature"}
        expected = hmac.new(
            key, canonical_json(unsigned).encode("utf-8"), hashlib.sha256
        ).hexdigest()
        if not isinstance(envelope["signature"], str) or not hmac.compare_digest(
            expected, envelope["signature"]
        ):
            raise UnauthorizedError("Job signature verification failed")
        current = now or datetime.now(timezone.utc)
        issued = parse_ts(str(envelope["issued_at"]))
        expires = parse_ts(str(envelope["expires_at"]))
        if issued is None or expires is None:
            raise UnauthorizedError("Job timestamps are invalid")
        if expires <= current:
            raise UnauthorizedError("Job has expired")
        if issued > current + timedelta(seconds=CLOCK_SKEW_S):
            raise UnauthorizedError("Job issued-at is in the future")
        if (expires - issued) > timedelta(seconds=MAX_JOB_AGE_S + CLOCK_SKEW_S):
            raise UnauthorizedError("Job lifetime exceeds policy")
        nonce = str(envelope["nonce"])
        if not nonce or len(nonce) > 128:
            raise UnauthorizedError("Job nonce invalid")
        if enforce_replay:
            if nonce in self._seen_nonces:
                raise UnauthorizedError("Job replay detected")
            self._seen_nonces.add(nonce)
            if len(self._seen_nonces) > 10_000:
                self._seen_nonces = set(list(self._seen_nonces)[-5000:])
        return dict(envelope["job"])

    def submit_job(
        self,
        workspace_id: str,
        worker_id: str,
        job: dict[str, Any],
        *,
        classification: str = "internal",
        worker: Callable[[dict[str, Any]], Any] | None = None,
        actor: str = "system",
        actor_role: str = "member",
    ) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        wid = validate_id(worker_id, "worker_id")
        item_cls = validate_classification(classification)
        if item_cls not in AUTO_SYNC_ALLOWED:
            raise PolicyError(
                "Confidential/secret jobs cannot be dispatched to remote workers",
                details={"classification": item_cls},
            )
        decision = self.policy.authorize(
            ws, actor=actor, action="deploy.worker.job", actor_kind="user",
            actor_role=actor_role, resource_type="worker", resource_id=wid,
            payload={"classification": item_cls},
        )
        if not decision.allowed:
            raise PolicyError(decision.reason)
        key = self._worker_key(ws, wid)
        clean_job = ensure_dict(job, "job")
        envelope = self.sign_job(wid, ws, clean_job, hmac_key_hex=key.hex())
        # Local loopback handler simulates the authenticated worker verifying the envelope.
        verified = self.verify_job(
            envelope, hmac_key_hex=key.hex(), worker_id=wid, workspace_id=ws, enforce_replay=True
        )
        result: Any = None
        if worker is not None:
            result = worker(verified)
        else:
            result = {"echo": verified, "worker_id": wid}
        job_id = "job_" + uuid.uuid4().hex
        self.audit.append(
            ws, actor=actor, action="worker.job_completed", resource_type="worker_job",
            resource_id=job_id, risk="LOW",
            metadata={"worker_id": wid, "classification": item_cls},
        )
        self._emit(ws, "worker.job_completed", {"job_id": job_id, "worker_id": wid}, actor)
        return {
            "job_id": job_id,
            "workspace_id": ws,
            "worker_id": wid,
            "classification": item_cls,
            "verified": True,
            "result": result,
            "envelope": envelope,
        }

    # ------------------------------------------------------------------ backups
    def create_backup(self, *, label: str = "") -> dict[str, Any]:
        self.config.ensure_home()
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        safe_label = "".join(c for c in str(label or "") if c.isalnum() or c in "-_")[:32]
        name = f"nexus-{stamp}" + (f"-{safe_label}" if safe_label else "") + ".sqlite3"
        dest = self.config.backups_dir / name
        path = self.store.backup(dest)
        return {
            "path": str(path),
            "size_bytes": path.stat().st_size,
            "integrity": "ok",
            "created_at": utc_now(),
        }

    def list_backups(self) -> list[dict[str, Any]]:
        self.config.ensure_home()
        out = []
        for path in sorted(self.config.backups_dir.glob("*.sqlite3"), reverse=True):
            try:
                stat = path.stat()
            except OSError:
                continue
            out.append({"path": str(path), "name": path.name, "size_bytes": stat.st_size})
        return out

    def verify_backup(self, backup_path: Path | str) -> dict[str, Any]:
        from .storage import Store as _Store

        path = Path(backup_path)
        if not path.is_file():
            raise NotFoundError("Backup not found")
        temp = _Store(path)
        integrity = temp.integrity_check()
        audit = AuditLedger(temp).verify()
        return {
            "path": str(path),
            "integrity": integrity,
            "audit": audit,
            "ok": bool(integrity == "ok" and audit.get("ok")),
        }

    def restore_backup(self, backup_path: Path | str, *, actor: str = "system") -> dict[str, Any]:
        source = Path(backup_path)
        if not source.is_file():
            raise NotFoundError("Backup not found")
        check = self.verify_backup(source)
        if not check["ok"]:
            raise ValidationError(
                "Backup failed integrity or audit verification",
                fields={"backup": "integrity/audit check failed"},
            )
        self.store.restore(source)
        return {"restored_from": str(source), "integrity": "ok", "audit": check["audit"]}


class LocalDeployment:
    """Local-first deployment helper: no cloud, Docker, Node or credentials."""

    def __init__(self, config: NexusConfig):
        self.config = config

    def prepare(self) -> dict[str, Any]:
        self.config.ensure_home()
        offline_no_deps = True
        return {
            "mode": "local",
            "home": str(self.config.home),
            "database": str(self.config.db_path),
            "offline_no_deps": offline_no_deps,
            "requires_docker": False,
            "requires_node": False,
            "requires_cloud_credentials": False,
            "host": self.config.host,
            "port": self.config.port,
        }


__all__ = [
    "AUTO_SYNC_ALLOWED",
    "CLOCK_SKEW_S",
    "HybridDeployer",
    "LocalDeployment",
    "MAX_JOB_AGE_S",
    "MAX_WORKER_TTL_S",
    "MIN_WORKER_TTL_S",
    "SYNC_CLASSIFICATIONS",
]
