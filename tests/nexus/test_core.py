"""Core config, storage, event bus, workflow engine and execution registry tests."""

from __future__ import annotations

import threading

import pytest

from harness2.nexus.config import NexusConfig
from harness2.nexus.errors import NotFoundError, ValidationError
from harness2.nexus.storage import Store


def test_config_defaults_and_environment(tmp_path, monkeypatch):
    home = tmp_path / "custom-home"
    monkeypatch.setenv("HARNESS_NEXUS_HOME", str(home))
    monkeypatch.setenv("HARNESS_NEXUS_PORT", "9100")
    monkeypatch.setenv("HARNESS_NEXUS_RATE_LIMIT", "450")
    monkeypatch.setenv("HARNESS_NEXUS_SESSION_TTL", "7200")
    monkeypatch.setenv("HARNESS_NEXUS_ALLOW_WORKBUDDY", "0")
    monkeypatch.setenv("HARNESS_NEXUS_CLASSIFICATION", "confidential")
    cfg = NexusConfig.from_env()
    assert cfg.home == home.resolve()
    assert cfg.port == 9100
    assert cfg.rate_limit_per_min == 450
    assert cfg.session_ttl_s == 7200
    assert cfg.allow_workbuddy is False
    assert cfg.workspace_classification == "confidential"
    assert cfg.db_path == home.resolve() / "nexus.sqlite3"
    cfg.ensure_home()
    assert cfg.home.is_dir()
    assert cfg.logs_dir.is_dir() and cfg.backups_dir.is_dir() and cfg.artifacts_dir.is_dir()


def test_config_rejects_bad_env(monkeypatch, tmp_path):
    monkeypatch.setenv("HARNESS_NEXUS_PORT", "99999")
    with pytest.raises(ValidationError) as exc:
        NexusConfig.from_env(home=tmp_path / "h")
    assert "HARNESS_NEXUS_PORT" in exc.value.fields
    monkeypatch.setenv("HARNESS_NEXUS_PORT", "8765")
    monkeypatch.setenv("HARNESS_NEXUS_CLASSIFICATION", "top-secret")
    with pytest.raises(ValidationError):
        NexusConfig.from_env(home=tmp_path / "h")
    monkeypatch.setenv("HARNESS_NEXUS_CLASSIFICATION", "internal")
    monkeypatch.setenv("HARNESS_NEXUS_HOST", "bad host/name")
    with pytest.raises(ValidationError):
        NexusConfig.from_env(home=tmp_path / "h")


def test_store_wal_and_persistence(nexus_config):
    store = Store.from_config(nexus_config)
    store.init()
    assert store.journal_mode().lower() == "wal"
    assert store.schema_version() >= 2
    assert store.integrity_check() == "ok"

    # Legacy/audit tables are protected by triggers (append-only).
    with store.tx(immediate=True) as conn:
        conn.execute(
            "INSERT INTO workspaces(id, name, slug, description, classification, settings_json, created_at) "
            "VALUES (?,?,?,?,?,?,?)",
            ("ws_persist", "Persist", "persist", "", "internal", "{}", "2026-01-01T00:00:00.000000Z"),
        )
    store2 = Store(nexus_config)
    with store2.connect() as conn:
        row = conn.execute("SELECT name FROM workspaces WHERE id='ws_persist'").fetchone()
    assert row["name"] == "Persist"
    # Re-init is idempotent.
    store2.init()
    assert store2.schema_version() >= 2


def test_event_bus_persists_and_notifies(app, workspace_id):
    seen: list[dict] = []
    unsub = app.events.subscribe("memory.*", lambda event: seen.append(event))
    event = app.events.publish(
        workspace_id, "memory.added", {"id": "mem_1", "token": "super-secret-value"}, actor="tester"
    )
    assert event["type"] == "memory.added"
    assert seen and seen[0]["id"] == event["id"]
    assert app.events.publish(workspace_id, "other.event", {"x": 1})["type"] == "other.event"
    assert len(seen) == 1
    unsub()
    app.events.publish(workspace_id, "memory.added", {"id": "mem_2"})
    assert len(seen) == 1
    stored = app.events.list_events(workspace_id, event_type="memory.added")
    assert [e["payload"]["id"] for e in stored] == ["mem_1", "mem_2"]
    assert stored[0]["payload"]["token"] == "[REDACTED]"
    assert app.events.latest_id(workspace_id) >= event["id"]


def test_workflow_engine_dag_cycle_retry_cancel(app, workspace_id):
    definition = {
        "tasks": [
            {"id": "fetch", "title": "Fetch data", "kind": "fetch"},
            {"id": "analyze", "title": "Analyze", "kind": "analyze", "deps": ["fetch"]},
            {"id": "report", "title": "Report", "kind": "report", "deps": ["analyze"], "retries": 1},
        ]
    }
    wf = app.workflows.create_workflow(workspace_id, "Pipeline", definition, actor="tester")
    assert [t["id"] for t in wf["tasks"]] == ["fetch", "analyze", "report"]

    order: list[str] = []
    calls = {"report": 0}
    lock = threading.Lock()

    def handler(task):
        with lock:
            order.append(task["id"])
            if task["id"] == "report":
                calls["report"] += 1
                if calls["report"] == 1:
                    raise RuntimeError("transient failure")
        return {"task": task["id"], "attempt": task["attempt"]}

    result = app.workflows.run_workflow(workspace_id, wf["id"], handler, actor="tester", parallel=True)
    assert result["status"] == "completed"
    assert result["output"]["status"] == "completed"
    assert result["output"]["tasks"]["report"]["status"] == "done"
    assert result["output"]["tasks"]["fetch"]["output"]["task"] == "fetch"
    assert order.index("fetch") < order.index("analyze")
    assert calls["report"] == 2
    assert all(t["status"] == "done" for t in result["tasks"])
    executions = app.executions.list(workspace_id, workflow_id=wf["id"], limit=100)
    assert len(executions) >= 5  # workflow + task attempts incl. retry
    assert app.events.list_events(workspace_id, event_type="workflow.finished")

    # Persistent task failure marks workflow failed.
    failing = app.workflows.create_workflow(
        workspace_id,
        "Failing",
        {"tasks": [{"id": "explode", "title": "Explode", "retries": 1}]},
        actor="tester",
    )
    failed = app.workflows.run_workflow(
        workspace_id, failing["id"], lambda task: (_ for _ in ()).throw(ValueError("boom")),
        actor="tester",
    )
    assert failed["status"] == "failed"
    assert "ValueError" in failed["error"]
    assert failed["tasks"][0]["status"] == "failed"

    # Cycle detection rejects cyclic/self/unknown dependency definitions.
    with pytest.raises(ValidationError) as cycle:
        app.workflows.create_workflow(
            workspace_id,
            "Cycle",
            {"tasks": [{"id": "a", "deps": ["b"]}, {"id": "b", "deps": ["a"]}]},
        )
    assert "cycle" in str(cycle.value).lower()
    with pytest.raises(ValidationError):
        app.workflows.create_workflow(workspace_id, "Self", {"tasks": [{"id": "a", "deps": ["a"]}]})
    with pytest.raises(ValidationError):
        app.workflows.create_workflow(workspace_id, "Unknown", {"tasks": [{"id": "a", "deps": ["z"]}]})
    with pytest.raises(ValidationError):
        app.workflows.create_workflow(workspace_id, "Empty", {"tasks": []})

    # Manual task cycle across workspace tasks is rejected.
    task_a = app.tasks.create_task(workspace_id, "A")
    task_b = app.tasks.create_task(workspace_id, "B", dependencies=[task_a["id"]])
    with pytest.raises(ValidationError):
        app.tasks.create_task(workspace_id, "C", dependencies=[task_b["id"]], task_id=task_a["id"])

    # Cancellation after finishing is a no-op; pending workflow cancellation sticks.
    pending = app.workflows.create_workflow(
        workspace_id, "Cancel me", {"tasks": [{"id": "only"}]}
    )
    cancelled = app.workflows.cancel_workflow(workspace_id, pending["id"], actor="tester")
    assert cancelled["status"] == "cancelled"
    assert cancelled["tasks"][0]["status"] == "cancelled"
    ran = app.workflows.run_workflow(workspace_id, pending["id"], lambda task: {"unexpected": True})
    assert ran["status"] == "cancelled"

    # Task manager cancel and lookup failures.
    cancelled_task = app.tasks.cancel_task(workspace_id, task_a["id"], actor="tester")
    assert cancelled_task["status"] == "cancelled"
    with pytest.raises(NotFoundError):
        app.tasks.get_task(workspace_id, "tsk_missing")
