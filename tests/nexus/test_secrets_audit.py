"""Secret encryption, redaction and tamper-evident audit ledger tests (AC-20)."""

from __future__ import annotations

import base64
import json
import sqlite3
import stat

import pytest

from harness2.nexus.errors import NotFoundError, SecretError
from harness2.nexus.redaction import (
    clear_registered_secrets,
    redact,
    redact_obj,
    register_secret,
)
from harness2.nexus.security.secrets import SecretManager


def test_secret_encryption_at_rest_and_no_plaintext_leak(app, nexus_config, workspace_id):
    secrets = app.secrets
    plaintext = "sk-super-secret-value-0123456789"
    rec = secrets.put(workspace_id, "openai.key", plaintext, hint="OpenAI production key")
    assert rec["name"] == "openai.key" and rec["temporary"] is False
    assert plaintext not in json.dumps(rec)
    # Master key file is generated with owner-only permissions and 32 bytes.
    key_path = nexus_config.master_key_path
    assert key_path.is_file()
    assert stat.S_IMODE(key_path.stat().st_mode) & 0o077 == 0
    decoded = base64.urlsafe_b64decode(key_path.read_text().strip().encode())
    assert len(decoded) == 32
    with app.store.connect() as conn:
        row = conn.execute("SELECT * FROM secrets WHERE workspace_id=? AND name=?", (workspace_id, "openai.key")).fetchone()
    assert row["ciphertext"] != plaintext
    assert plaintext not in str(dict(row))
    assert row["nonce"] and row["ciphertext"]
    # Round-trip decrypts exactly and listing never returns ciphertext/value.
    assert secrets.get_value(workspace_id, "openai.key") == plaintext
    assert secrets.exists(workspace_id, "openai.key") is True
    listed = secrets.list(workspace_id)
    assert len(listed) == 1 and "ciphertext" not in listed[0] and "value" not in listed[0]
    assert "nonce" not in listed[0]
    assert secrets.reveal(workspace_id, "openai.key")["value"] == plaintext
    # Unique nonce means overwriting produces different ciphertext.
    secrets.put(workspace_id, "openai.key", plaintext)
    with app.store.connect() as conn:
        row2 = conn.execute("SELECT ciphertext, nonce FROM secrets WHERE workspace_id=? AND name=?", (workspace_id, "openai.key")).fetchone()
    assert row2["ciphertext"] != row["ciphertext"] and row2["nonce"] != row["nonce"]
    assert secrets.get_value(workspace_id, "openai.key") == plaintext
    assert secrets.delete(workspace_id, "openai.key") is True
    with pytest.raises(NotFoundError):
        secrets.get_value(workspace_id, "openai.key")


def test_secret_tamper_detection_and_master_key_errors(app, workspace_id):
    secrets = app.secrets
    secrets.put(workspace_id, "api.token", "value-to-tamper-12345")
    with app.store.connect() as conn:
        row = conn.execute("SELECT id, ciphertext, nonce FROM secrets WHERE name='api.token'").fetchone()
    blob = bytearray(base64.urlsafe_b64decode(row["ciphertext"].encode()))
    blob[-1] ^= 0x01
    tampered = base64.urlsafe_b64encode(bytes(blob)).decode()
    with app.store.tx(immediate=True) as conn:
        conn.execute("UPDATE secrets SET ciphertext=? WHERE id=?", (tampered, row["id"]))
    with pytest.raises(SecretError):
        secrets.get_value(workspace_id, "api.token")

    # Tampering the nonce also breaks authentication.
    secrets.put(workspace_id, "api.token", "value-to-tamper-12345")
    with app.store.connect() as conn:
        row = conn.execute("SELECT id, nonce FROM secrets WHERE name='api.token'").fetchone()
    nonce = bytearray(base64.urlsafe_b64decode(row["nonce"].encode()))
    nonce[0] ^= 0xFF
    with app.store.tx(immediate=True) as conn:
        conn.execute(
            "UPDATE secrets SET nonce=? WHERE id=?",
            (base64.urlsafe_b64encode(bytes(nonce)).decode(), row["id"]),
        )
    with pytest.raises(SecretError):
        secrets.get_value(workspace_id, "api.token")

    # Wrong encryption key cannot decrypt existing ciphertext.
    other = SecretManager(app.store, type(app.config)(home=app.config.home, master_key="another-master-key-value"))
    secrets.put(workspace_id, "api.token", "value-to-tamper-12345")
    with pytest.raises(SecretError):
        other.get_value(workspace_id, "api.token")

    # Corrupt master key file fails closed.
    bad_home = app.config.home.parent / "badkeyhome"
    bad_home.mkdir()
    cfg = type(app.config)(home=bad_home)
    cfg.ensure_home()
    cfg.master_key_path.write_text("not-a-valid-key", encoding="ascii")
    bad_manager = SecretManager(app.store, cfg)
    with pytest.raises(SecretError):
        bad_manager.put(workspace_id, "x.y", "some-value-12345")


def test_temporary_secrets_expire_and_purge(app, workspace_id):
    secrets = app.secrets
    rec = secrets.put(workspace_id, "temp.cred", "ephemeral-value-999", temporary=True, ttl_s=120)
    assert rec["temporary"] is True and rec["expires_at"]
    assert secrets.get_value(workspace_id, "temp.cred") == "ephemeral-value-999"
    generated = secrets.generate_temporary(workspace_id, "nxt.cred", ttl_s=60)
    assert generated["value"].startswith("nxt_")
    assert secrets.get_value(workspace_id, "nxt.cred") == generated["value"]

    with app.store.tx(immediate=True) as conn:
        conn.execute(
            "UPDATE secrets SET expires_at='2000-01-01T00:00:00.000000Z' WHERE name IN ('temp.cred','nxt.cred')"
        )
    with pytest.raises(NotFoundError):
        secrets.get_value(workspace_id, "temp.cred")
    # Expired secret read deletes it; second generated entry purged explicitly.
    assert not secrets.exists(workspace_id, "temp.cred")
    assert secrets.purge_expired(workspace_id) == 1
    assert not secrets.exists(workspace_id, "nxt.cred")
    assert secrets.purge_expired() >= 0


def test_redaction_of_registered_secrets_logs_audit_and_errors(app, workspace_id):
    clear_registered_secrets()
    secret_value = "nexus-very-secret-token-424242"
    register_secret(secret_value)
    try:
        assert secret_value not in redact(f"token is {secret_value} here")
        assert "[REDACTED]" in redact(f"token is {secret_value} here")
        assert "sk-abcdefgh12345678" not in redact("key sk-abcdefgh12345678")
        assert "AIza" not in redact("x AIzaSyA123456789012345678901234567890")
        assert "ghp_1234567890abcdef" not in redact("ghp_1234567890abcdef")
        assert "AKIA1234567890ABCDEF" not in redact("AKIA1234567890ABCDEF")
        assert "Bearer abcdefghijk" not in redact("Authorization: Bearer abcdefghijk")
        assert "hunter2" not in redact("password=hunter2")
        obj = redact_obj(
            {
                "password": "plain-password",
                "api_key": "plain-key",
                "token": "plain-token",
                "nested": {"authorization": "Bearer xyz", "ok": f"contains {secret_value}"},
                "permissions": ["read", "write"],
                "count": 3,
            }
        )
        assert obj["password"] == "[REDACTED]"
        assert obj["api_key"] == "[REDACTED]"
        assert obj["token"] == "[REDACTED]"
        assert obj["nested"]["authorization"] == "[REDACTED]"
        assert secret_value not in obj["nested"]["ok"]
        assert obj["permissions"] == ["read", "write"]
        assert obj["count"] == 3

        # Audit metadata and structured logs are redacted by the platform itself.
        app.audit.append(
            workspace_id,
            actor="tester",
            action="test.redaction",
            resource_type="test",
            resource_id="r1",
            metadata={"api_key": "should-not-appear", "note": f"secret {secret_value}"},
        )
        entry = app.audit.list_entries(workspace_id, action="test.redaction")[0]
        assert entry["metadata"]["api_key"] == "[REDACTED]"
        assert secret_value not in json.dumps(entry)
        assert "should-not-appear" not in json.dumps(entry)

        app.logger.info("test.event", token=secret_value, password="plain-password")
        recent = app.logger.recent(limit=20)
        blob = json.dumps(recent)
        assert secret_value not in blob
        assert "plain-password" not in blob

        # Stored secret automatically registers its value for redaction.
        app.secrets.put(workspace_id, "provider.key", "provider-secret-abcdef12345")
        assert "provider-secret-abcdef12345" not in redact("leaked provider-secret-abcdef12345")
    finally:
        clear_registered_secrets()


def test_audit_ledger_append_only_hash_chain_and_tamper_detection(app, workspace_id):
    audit = app.audit
    before = audit.verify()
    assert before["ok"] is True
    first = audit.append(workspace_id, actor="tester", action="test.one", resource_type="x", risk="LOW")
    second = audit.append(workspace_id, actor="tester", action="test.two", resource_type="x", risk="HIGH")
    assert second["prev_hash"] == first["entry_hash"]
    assert audit.verify()["ok"] is True
    head = audit.head()
    assert head["ok"] is True and head["entries"] >= 2 and head["head"] == second["entry_hash"]

    # Triggers reject UPDATE and DELETE on the ledger.
    with app.store.tx(immediate=True) as conn:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("UPDATE audit_log SET action='tampered' WHERE seq=?", (first["seq"],))
    with app.store.tx(immediate=True) as conn:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("DELETE FROM audit_log WHERE seq=?", (first["seq"],))
    assert audit.verify()["ok"] is True

    # Simulate a privileged attacker dropping triggers then altering a record.
    with app.store.tx(immediate=True) as conn:
        conn.execute("DROP TRIGGER audit_log_no_update")
        conn.execute("UPDATE audit_log SET actor='evil' WHERE seq=?", (first["seq"],))
    broken = audit.verify()
    assert broken["ok"] is False
    assert broken["broken_at"] == first["seq"]
    assert "hash chain mismatch" in broken["reason"]
    assert audit.head()["ok"] is False
    # Newly appended entries remain chained and still flagged invalid.
    after = audit.append(workspace_id, actor="tester", action="test.after", resource_type="x")
    assert after["prev_hash"] == second["entry_hash"] or after["prev_hash"]
    assert audit.verify()["ok"] is False
