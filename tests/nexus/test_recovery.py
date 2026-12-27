"""Recovery tests: backup/restore, restart persistence, audit tamper detection (AC-34)."""

from __future__ import annotations

import shutil
import sqlite3

import pytest

from harness2.nexus.errors import NotFoundError, ValidationError
from harness2.nexus.server import NexusApp


def test_backup_restore_and_restart_preserve_state_and_audit(app, workspace_id, nexus_config):
    agent = app.agents.create_agent(workspace_id, "Backup Agent", template="security")
    memory = app.memory.add(workspace_id, kind="strategic", content="Backup before risky change.")
    app.secrets.put(workspace_id, "backup.key", "backup-secret-value-123")
    app.secrets.get_value(workspace_id, "backup.key")  # decrypts fine
    backup = app.deployer.create_backup(label="recovery")
    backup_path = backup["path"]
    assert app.deployer.verify_backup(backup_path)["ok"] is True
    audit_before = app.audit.head()
    assert audit_before["ok"] is True

    # Mutate state after the backup snapshot.
    after_agent = app.agents.create_agent(workspace_id, "After Backup", template="general")
    app.memory.add(workspace_id, kind="episodic", content="Created after backup")
    app.secrets.put(workspace_id, "after.key", "after-secret-value-456")
    assert app.audit.verify()["ok"] is True

    # Restore snapshot into live store; post-backup records disappear, snapshot survives.
    restored = app.deployer.restore_backup(backup_path, actor="admin")
    assert restored["integrity"] == "ok" and restored["audit"]["ok"] is True
    assert app.agents.get_agent(workspace_id, agent["id"])["name"] == "Backup Agent"
    with pytest.raises(NotFoundError):
        app.agents.get_agent(workspace_id, after_agent["id"])
    assert app.memory.get(workspace_id, memory["id"])["content"].startswith("Backup before")
    assert app.secrets.get_value(workspace_id, "backup.key") == "backup-secret-value-123"
    assert not app.secrets.exists(workspace_id, "after.key")
    assert app.audit.head() == audit_before
    assert app.audit.verify()["ok"] is True
    diagnostics = app.diagnostics.report()
    assert diagnostics["ok"] is True and diagnostics["database"]["integrity_check"] == "ok"

    # Simulate a process restart: new NexusApp on the same home preserves everything.
    restarted = NexusApp(nexus_config)
    assert restarted.identity.authenticate("admin", "Nexus-Test-Pass-9!") is not None
    assert restarted.agents.get_agent(workspace_id, agent["id"])["content_hash"] == agent["content_hash"]
    assert restarted.memory.get(workspace_id, memory["id"])["id"] == memory["id"]
    assert restarted.secrets.get_value(workspace_id, "backup.key") == "backup-secret-value-123"
    assert restarted.audit.verify()["ok"] is True
    assert restarted.diagnostics.report()["ok"] is True
    assert restarted.audit.list_entries(workspace_id, limit=500)


def test_tampered_backup_detected_and_blocked(app, workspace_id, tmp_path):
    backup_path = app.deployer.create_backup(label="tamper")["path"]
    copy_path = tmp_path / "tampered.sqlite3"
    shutil.copyfile(backup_path, copy_path)
    # SQLite integrity remains ok after semantic tampering of audit row.
    conn = sqlite3.connect(str(copy_path))
    try:
        conn.execute("DROP TRIGGER audit_log_no_update")
        conn.execute("UPDATE audit_log SET actor='attacker' WHERE seq=(SELECT MIN(seq) FROM audit_log)")
        conn.commit()
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    finally:
        conn.close()
    verified = app.deployer.verify_backup(copy_path)
    assert verified["ok"] is False
    assert verified["integrity"] == "ok"
    assert verified["audit"]["ok"] is False
    with pytest.raises(ValidationError, match="integrity"):
        app.deployer.restore_backup(copy_path)

    # Restoring missing path and corrupt non-SQLite file handled safely.
    with pytest.raises(NotFoundError):
        app.deployer.restore_backup(tmp_path / "missing.sqlite3")
    garbage = tmp_path / "garbage.sqlite3"
    garbage.write_bytes(b"not a sqlite database at all")
    with pytest.raises(Exception):
        app.deployer.verify_backup(garbage)


def test_live_audit_tampering_detected_by_diagnostics(app, workspace_id):
    app.audit.append(
        workspace_id, actor="tester", action="recovery.entry", resource_type="test", risk="LOW"
    )
    assert app.diagnostics.report()["ok"] is True
    with app.store.tx(immediate=True) as conn:
        conn.execute("DROP TRIGGER audit_log_no_update")
        conn.execute(
            "UPDATE audit_log SET metadata_json='{\"tampered\":true}' WHERE action='recovery.entry'"
        )
    report = app.diagnostics.report()
    assert report["ok"] is False
    assert report["audit"]["ok"] is False
    tampered_live = app.deployer.create_backup(label="tampered-live")["path"]
    with pytest.raises(ValidationError):
        app.deployer.restore_backup(tampered_live)
