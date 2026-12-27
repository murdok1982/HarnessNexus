"""Hybrid deployment tests: TLS workers, HMAC jobs, selective sync, backups (AC-33)."""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from harness2.nexus.deploy import (
    AUTO_SYNC_ALLOWED,
    CLOCK_SKEW_S,
    MAX_JOB_AGE_S,
    HybridDeployer,
    LocalDeployment,
)
from harness2.nexus.errors import (
    ConflictError,
    NotFoundError,
    PolicyError,
    UnauthorizedError,
    ValidationError,
)
from harness2.nexus.validation import canonical_json


def _new_ws(app, name: str, classification: str = "internal") -> str:
    owner = app.identity.authenticate("admin", "Nexus-Test-Pass-9!")
    return app.identity.create_workspace(name, owner_id=owner["id"], classification=classification)["id"]


def test_local_deployment_is_offline_and_dependency_free(nexus_config):
    prepared = LocalDeployment(nexus_config).prepare()
    assert prepared["mode"] == "local"
    assert prepared["offline_no_deps"] is True
    assert prepared["requires_docker"] is False
    assert prepared["requires_node"] is False
    assert prepared["requires_cloud_credentials"] is False
    assert prepared["database"] == str(nexus_config.db_path)
    assert prepared["home"] == str(nexus_config.home)


def test_worker_registration_tls_credentials_and_revocation(app):
    deployer = app.deployer
    ws = _new_ws(app, "Hybrid Workers WS")
    # Remote endpoints must use TLS; loopback HTTP only with explicit opt-in.
    for endpoint, kwargs in (
        ("http://worker.example.com", {}),
        ("ftp://worker.example.com", {}),
        ("https://user:pass@worker.example.com", {}),
        ("https://worker.example.com/?token=x", {}),
        ("https://worker.example.com/#frag", {}),
        ("http://127.0.0.1:9000", {}),
        ("not a url", {}),
    ):
        with pytest.raises(ValidationError):
            deployer.register_worker(ws, "bad-worker", endpoint, **kwargs)
    with pytest.raises(ValidationError):
        deployer.register_worker(ws, "bad-ttl", "https://worker.example.com", ttl_s=10)
    with pytest.raises(ValidationError):
        deployer.register_worker(ws, "bad-ttl", "https://worker.example.com", ttl_s=10 * 86400)
    with pytest.raises(PolicyError):
        deployer.register_worker(
            ws, "noperm", "https://worker.example.com", actor="member_1", actor_role="member"
        )

    remote = deployer.register_worker(ws, "tls-worker", "https://worker.example.com/", ttl_s=600)
    assert remote["endpoint"] == "https://worker.example.com"
    assert remote["token"].startswith("nxw_")
    assert len(remote["hmac_key"]) == 64
    assert remote["ttl_s"] == 600
    with app.store.connect() as conn:
        row = conn.execute(
            "SELECT * FROM worker_credentials WHERE id=?", (remote["id"],)
        ).fetchone()
    assert row["token_hash"] == hashlib.sha256(remote["token"].encode()).hexdigest()
    assert remote["token"] not in json.dumps(dict(row))
    stored_key = json.loads(row["hmac_key_ciphertext"])
    assert remote["hmac_key"] not in json.dumps(stored_key)
    listed = deployer.list_workers(ws)
    assert any(w["id"] == remote["id"] for w in listed)
    assert all("token" not in w and "hmac_key" not in w for w in listed)
    with pytest.raises(ConflictError):
        deployer.register_worker(ws, "tls-worker", "https://other.example.com")

    loopback = deployer.register_worker(
        ws, "loop-worker", "http://127.0.0.1:9100", loopback_opt_in=True
    )
    assert loopback["endpoint"] == "http://127.0.0.1:9100"
    with pytest.raises(UnauthorizedError):
        deployer.authenticate_token("nxw_wrong-token")
    with pytest.raises(UnauthorizedError):
        deployer.authenticate_token("not-a-token")
    auth = deployer.authenticate_token(remote["token"])
    assert auth["id"] == remote["id"] and auth["workspace_id"] == ws

    # Revocation is immediate for token auth jobs and keys.
    deployer.revoke_worker(ws, remote["id"], actor="admin")
    with pytest.raises(UnauthorizedError):
        deployer.authenticate_token(remote["token"])
    assert all(w["id"] != remote["id"] for w in deployer.list_workers(ws))
    revoked = deployer.list_workers(ws, include_revoked=True)
    assert next(w for w in revoked if w["id"] == remote["id"])["revoked"] is True
    with pytest.raises(UnauthorizedError):
        deployer.submit_job(ws, remote["id"], {"task": "after-revoke"}, actor="admin", actor_role="admin")
    with pytest.raises(NotFoundError):
        deployer.revoke_worker(ws, "wrk_missing")

    # Expired credentials are rejected and flagged as expired.
    with app.store.tx(immediate=True) as conn:
        conn.execute(
            "UPDATE worker_credentials SET expires_at='2000-01-01T00:00:00.000000Z' WHERE id=?",
            (loopback["id"],),
        )
    with pytest.raises(UnauthorizedError):
        deployer.authenticate_token(loopback["token"])
    with pytest.raises(UnauthorizedError):
        deployer.submit_job(ws, loopback["id"], {"task": "expired"}, actor="admin", actor_role="admin")
    expired_list = deployer.list_workers(ws)
    assert next(w for w in expired_list if w["id"] == loopback["id"])["expired"] is True
    # Cross-workspace worker ID cannot be revoked.
    other_ws = _new_ws(app, "Hybrid Other WS")
    with pytest.raises(NotFoundError):
        deployer.revoke_worker(other_ws, loopback["id"])


def test_signed_job_envelope_verification_and_replay(app):
    deployer: HybridDeployer = app.deployer
    ws = _new_ws(app, "Hybrid Jobs WS")
    key_hex = "ab" * 32
    job = {"task": "summarize", "payload": {"items": [1, 2, 3]}}
    envelope = deployer.sign_job("wrk_1", ws, job, hmac_key_hex=key_hex, ttl_s=60)
    for field in ("worker_id", "workspace_id", "job", "nonce", "issued_at", "expires_at", "signature"):
        assert field in envelope
    # Signature is deterministic HMAC over canonical envelope without signature.
    unsigned = {k: v for k, v in envelope.items() if k != "signature"}
    expected = hmac.new(bytes.fromhex(key_hex), canonical_json(unsigned).encode(), hashlib.sha256).hexdigest()
    assert envelope["signature"] == expected
    verified = deployer.verify_job(
        envelope, hmac_key_hex=key_hex, worker_id="wrk_1", workspace_id=ws, enforce_replay=True
    )
    assert verified == job
    with pytest.raises(UnauthorizedError, match="replay"):
        deployer.verify_job(
            envelope, hmac_key_hex=key_hex, worker_id="wrk_1", workspace_id=ws, enforce_replay=True
        )
    # Tampering fields or signature fails HMAC.
    tampered = {**envelope, "job": {"task": "exfiltrate"}}
    with pytest.raises(UnauthorizedError, match="signature"):
        deployer.verify_job(tampered, hmac_key_hex=key_hex)
    bad_sig = {**envelope, "signature": "0" * 64}
    with pytest.raises(UnauthorizedError, match="signature"):
        deployer.verify_job(bad_sig, hmac_key_hex=key_hex)
    with pytest.raises(UnauthorizedError, match="signature"):
        deployer.verify_job(envelope, hmac_key_hex="cd" * 32)
    with pytest.raises(UnauthorizedError, match="worker mismatch"):
        deployer.verify_job(envelope, hmac_key_hex=key_hex, worker_id="wrk_other")
    with pytest.raises(UnauthorizedError, match="workspace mismatch"):
        deployer.verify_job(envelope, hmac_key_hex=key_hex, workspace_id="ws_other")
    with pytest.raises(UnauthorizedError, match="missing"):
        deployer.verify_job({k: v for k, v in envelope.items() if k != "nonce"}, hmac_key_hex=key_hex)
    with pytest.raises(UnauthorizedError):
        deployer.verify_job("not-an-object", hmac_key_hex=key_hex)  # type: ignore[arg-type]
    # Unsigned envelope rejected.
    with pytest.raises(UnauthorizedError):
        deployer.verify_job({"task": "unsigned"}, hmac_key_hex=key_hex)

    # Expired / future / overlong envelopes rejected even if correctly signed.
    past = datetime.now(timezone.utc) - timedelta(seconds=10)
    expired_env = dict(envelope)
    expired_env.pop("signature")
    expired_env["issued_at"] = (past - timedelta(seconds=30)).isoformat().replace("+00:00", "Z")
    expired_env["expires_at"] = past.isoformat().replace("+00:00", "Z")
    expired_env["signature"] = hmac.new(
        bytes.fromhex(key_hex), canonical_json(expired_env).encode(), hashlib.sha256
    ).hexdigest()
    with pytest.raises(UnauthorizedError, match="expired"):
        deployer.verify_job(expired_env, hmac_key_hex=key_hex)

    future_env = dict(envelope)
    future_env.pop("signature")
    future_env["issued_at"] = (
        datetime.now(timezone.utc) + timedelta(seconds=CLOCK_SKEW_S + 60)
    ).isoformat().replace("+00:00", "Z")
    future_env["expires_at"] = (
        datetime.now(timezone.utc) + timedelta(seconds=CLOCK_SKEW_S + 120)
    ).isoformat().replace("+00:00", "Z")
    future_env["signature"] = hmac.new(
        bytes.fromhex(key_hex), canonical_json(future_env).encode(), hashlib.sha256
    ).hexdigest()
    with pytest.raises(UnauthorizedError, match="future"):
        deployer.verify_job(future_env, hmac_key_hex=key_hex)

    long_env = dict(envelope)
    long_env.pop("signature")
    now = datetime.now(timezone.utc)
    long_env["issued_at"] = now.isoformat().replace("+00:00", "Z")
    long_env["expires_at"] = (now + timedelta(seconds=MAX_JOB_AGE_S + CLOCK_SKEW_S + 30)).isoformat().replace("+00:00", "Z")
    long_env["signature"] = hmac.new(
        bytes.fromhex(key_hex), canonical_json(long_env).encode(), hashlib.sha256
    ).hexdigest()
    with pytest.raises(UnauthorizedError, match="lifetime"):
        deployer.verify_job(long_env, hmac_key_hex=key_hex)
    with pytest.raises(ValidationError):
        deployer.sign_job("wrk_1", ws, {"x": 1}, hmac_key_hex=key_hex, ttl_s=MAX_JOB_AGE_S + 1)


def test_selective_sync_and_submit_job(app, workspace_id):
    deployer: HybridDeployer = app.deployer
    items = [
        {"id": "a", "classification": "public"},
        {"id": "b", "classification": "internal"},
        {"id": "c", "classification": "confidential"},
        {"id": "d", "classification": "secret"},
    ]
    plan = deployer.sync_plan(workspace_id, items=items)
    assert plan["mode"] == "selective"
    assert plan["auto_sync_allowed"] is True
    assert plan["eligible_count"] == 2
    assert [i["id"] for i in plan["items"]] == ["a", "b"]
    assert plan["blocked_count"] == 2
    assert {b["id"] for b in plan["blocked"]} == {"c", "d"}
    assert plan["confidential_blocked"] is True
    with pytest.raises(ValidationError):
        deployer.sync_plan(workspace_id, items=[{"id": "x", "classification": "top-secret"}])
    with pytest.raises(ValidationError):
        deployer.sync_plan(workspace_id, items=[], requested=["classified"])
    # Confidential workspace never auto-syncs anything.
    secret_ws = _new_ws(app, "Confidential WS", classification="confidential")
    restricted = deployer.sync_plan(secret_ws, items=[{"id": "a", "classification": "public"}])
    assert restricted["eligible_count"] == 0 and restricted["auto_sync_allowed"] is False
    assert restricted["blocked_count"] == 1

    assert AUTO_SYNC_ALLOWED == ("public", "internal")
    worker = deployer.register_worker(
        workspace_id, "job-worker", "https://worker.example.com", actor="admin", actor_role="owner"
    )
    received: list[dict] = []

    def callback(job: dict) -> dict:
        received.append(job)
        return {"processed": job["task"], "count": len(job.get("items", []))}

    submitted = deployer.submit_job(
        workspace_id, worker["id"], {"task": "echo", "items": [1, 2]}, classification="internal",
        worker=callback, actor="admin", actor_role="admin",
    )
    assert submitted["verified"] is True
    assert received == [{"task": "echo", "items": [1, 2]}]
    assert submitted["result"] == {"processed": "echo", "count": 2}
    assert submitted["classification"] == "internal"
    assert submitted["envelope"]["signature"]
    # Echo callback default.
    echoed = deployer.submit_job(
        workspace_id, worker["id"], {"task": "ping"}, classification="public",
        actor="admin", actor_role="admin",
    )
    assert echoed["result"]["echo"] == {"task": "ping"}
    # Confidential/secret job dispatch rejected by classification policy.
    for cls in ("confidential", "secret", "invalid"):
        with pytest.raises((PolicyError, ValidationError)):
            deployer.submit_job(
                workspace_id, worker["id"], {"task": "secret"}, classification=cls,
                actor="admin", actor_role="admin",
            )
    # Member lacks admin registration rights but can be blocked by policy? register denied.
    with pytest.raises(PolicyError):
        deployer.register_worker(
            workspace_id, "member-worker", "https://worker.example.com", actor="m", actor_role="member"
        )


def test_worker_backup_creation_listing_verification(app, workspace_id):
    deployer: HybridDeployer = app.deployer
    backup = deployer.create_backup(label="hybrid-test")
    assert backup["integrity"] == "ok" and backup["size_bytes"] > 0
    path = backup["path"]
    listed = deployer.list_backups()
    assert any(item["path"] == path for item in listed)
    verified = deployer.verify_backup(path)
    assert verified["ok"] is True and verified["integrity"] == "ok"
    assert verified["audit"]["ok"] is True
    with pytest.raises(NotFoundError):
        deployer.verify_backup(path + ".missing")
    # Tampered backup audit row fails verification and restore is blocked.
    tampered = path + ".tampered"
    import shutil

    shutil.copyfile(path, tampered)
    conn = sqlite3.connect(tampered)
    try:
        conn.execute("DROP TRIGGER audit_log_no_update")
        conn.execute("UPDATE audit_log SET actor='evil' WHERE seq=(SELECT MIN(seq) FROM audit_log)")
        conn.commit()
    finally:
        conn.close()
    bad = deployer.verify_backup(tampered)
    assert bad["ok"] is False and bad["audit"]["ok"] is False
    with pytest.raises(ValidationError):
        deployer.restore_backup(tampered)
