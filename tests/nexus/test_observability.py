"""Observability tests: structured logs, traces, metrics, timeline, costs, diagnostics (AC-28)."""

from __future__ import annotations

import json
from dataclasses import replace

import pytest

from harness2.nexus.errors import NotFoundError
from harness2.nexus.observability import (
    RequestContext,
    current_request_id,
    current_span_id,
    current_trace_id,
    timeline,
)
from harness2.nexus.redaction import clear_registered_secrets, register_secret


def test_structured_logs_are_json_redacted_and_correlated(app, workspace_id):
    secret_value = "obs-super-secret-token-987654"
    clear_registered_secrets()
    register_secret(secret_value)
    try:
        with RequestContext(request_id="req_test_123", workspace_id=workspace_id):
            record = app.logger.info(
                "test.event",
                api_key="should-be-redacted",
                token=secret_value,
                note=f"contains {secret_value}",
                nested={"authorization": "Bearer abcdef", "count": 2},
            )
        assert record["event"] == "test.event" and record["level"] == "INFO"
        assert record["request_id"] == "req_test_123"
        assert record["workspace_id"] == workspace_id
        assert record["api_key"] == "[REDACTED]"
        assert record["token"] == "[REDACTED]"
        assert secret_value not in record["note"]
        assert record["nested"]["authorization"] == "[REDACTED]"
        assert record["nested"]["count"] == 2
        assert not current_request_id() and current_workspace_id_none()
        # File contains valid JSON lines with redaction applied.
        assert app.logger.path.is_file()
        lines = app.logger.path.read_text(encoding="utf-8").splitlines()
        assert lines
        parsed = [json.loads(line) for line in lines]
        assert any(item["event"] == "test.event" for item in parsed)
        assert secret_value not in "\n".join(lines)
        assert "should-be-redacted" not in "\n".join(lines)
        recent = app.logger.recent(limit=5)
        assert recent and len(recent) <= 5
        assert all("ts" in item and "level" in item and "event" in item for item in recent)
        # Threshold filtering: WARNING logger drops info.
        warning_logger = type(app.logger)(replace(app.config, log_level="WARNING"), path=app.config.logs_dir / "warn.jsonl")
        assert warning_logger.info("dropped") == {}
        emitted = warning_logger.warning("kept", value=1)
        assert emitted["level"] == "WARNING"
        assert warning_logger.recent(limit=10)[-1]["event"] == "kept"
        # Default INFO threshold drops DEBUG records.
        assert app.logger.debug("debug.detail", detail="x") == {}
        debug_logger = type(app.logger)(replace(app.config, log_level="DEBUG"), path=app.config.logs_dir / "debug.jsonl")
        assert debug_logger.debug("debug.detail", detail="x")["level"] == "DEBUG"
    finally:
        clear_registered_secrets()


def current_workspace_id_none() -> bool:
    from harness2.nexus.observability import _workspace_id

    return _workspace_id.get() in (None, "")


def test_tracer_spans_hierarchy_errors_and_redaction(app, workspace_id):
    tracer = app.tracer
    with tracer.span(workspace_id, "root.operation", attributes={"password": "hunter2", "ok": True}) as root:
        assert current_trace_id() == root["trace_id"]
        assert current_span_id() == root["span_id"]
        with tracer.span(workspace_id, "child.operation", attributes={"step": 1}) as child:
            assert child["trace_id"] == root["trace_id"]
            assert child["parent_id"] == root["span_id"]
            assert current_span_id() == child["span_id"]
        assert current_span_id() == root["span_id"]
    assert not current_trace_id() and not current_span_id()

    spans = tracer.list_spans(workspace_id, trace_id=root["trace_id"])
    assert [s["name"] for s in spans] == ["root.operation", "child.operation"]
    parent, kid = spans
    assert parent["span_id"] == root["span_id"] and parent["parent_id"] == ""
    assert kid["parent_id"] == root["span_id"]
    assert parent["status"] == "ok" and kid["status"] == "ok"
    assert parent["attributes"]["password"] == "[REDACTED]"
    assert "duration_ms" in parent["attributes"]
    fetched = tracer.get_trace(workspace_id, root["trace_id"])
    assert fetched["trace_id"] == root["trace_id"]
    assert len(fetched["spans"]) == 2 and fetched["executions"] == []
    missing_trace = tracer.get_trace(workspace_id, "trace_missing")
    assert missing_trace["spans"] == [] and missing_trace["executions"] == []

    # Failed span records error status and re-raises.
    with pytest.raises(RuntimeError, match="boom"):
        with tracer.span(workspace_id, "failing.span") as failing:
            raise RuntimeError("boom")
    failed_trace = tracer.get_trace(workspace_id, failing["trace_id"])
    assert failed_trace["spans"][0]["status"] == "error"
    assert failed_trace["spans"][0]["events"][0]["type"] == "RuntimeError"
    # Explicit parent/trace can be passed for cross-context correlation.
    with tracer.span(workspace_id, "explicit.child", trace_id=root["trace_id"], parent_id=kid["span_id"]) as explicit:
        assert explicit["parent_id"] == kid["span_id"]
    assert len(tracer.list_spans(workspace_id, trace_id=root["trace_id"])) == 3
    # Workspace isolation.
    owner = app.identity.authenticate("admin", "Nexus-Test-Pass-9!")
    other = app.identity.create_workspace("Obs Other WS", owner_id=owner["id"])
    assert tracer.list_spans(other["id"]) == []
    assert tracer.get_trace(other["id"], root["trace_id"])["spans"] == []


def test_metrics_cost_monitor_timeline_and_diagnostics(app, workspace_id):
    metrics = app.metrics
    metrics.record(workspace_id, "requests", 1, kind="counter", labels={"route": "/agents", "token": "secret"})
    metrics.record(workspace_id, "requests", 3, kind="counter", labels={"route": "/agents"})
    metrics.record(workspace_id, "queue_depth", 7, kind="gauge")
    metrics.record(workspace_id, "latency_ms", 12.5, kind="histogram")
    metrics.record(workspace_id, "latency_ms", 7.5, kind="histogram")
    listed = metrics.list(workspace_id, name="requests")
    assert len(listed) == 2
    assert all(item["labels"].get("token") != "secret" for item in listed)
    agg = metrics.aggregate(workspace_id)
    assert agg["requests"]["count"] == 2 and agg["requests"]["total"] == 4.0
    assert agg["requests"]["avg"] == 2.0 and agg["requests"]["min"] == 1.0
    assert agg["requests"]["max"] == 3.0
    assert agg["latency_ms"]["count"] == 2 and agg["latency_ms"]["avg"] == 10.0
    assert agg["queue_depth"]["kind"] == "gauge"

    # Executions with costs/tokens feed the cost monitor and timeline.
    e1 = app.executions.start(workspace_id, "model", agent_id="agt_1", objective="planner call", actor="tester")
    app.executions.finish(
        workspace_id, e1["id"], status="completed", output={"ok": True},
        cost_usd=0.12, latency_ms=250.0, tokens_in=100, tokens_out=50, actor="tester",
    )
    e2 = app.executions.start(workspace_id, "tool", agent_id="agt_2", objective="hash call", actor="tester")
    app.executions.finish(
        workspace_id, e2["id"], status="failed", error="bad input",
        cost_usd=0.03, latency_ms=50.0, tokens_in=10, tokens_out=0, actor="tester",
    )
    with app.tracer.span(workspace_id, "timeline.span") as span:
        pass
    app.events.publish(workspace_id, "custom.event", {"n": 1}, actor="tester")

    summary = app.costs.summary(workspace_id)
    assert summary["totals"]["runs"] >= 2
    assert summary["totals"]["cost_usd"] == pytest.approx(0.15)
    assert summary["totals"]["tokens_in"] == 110 and summary["totals"]["tokens_out"] == 50
    assert summary["totals"]["avg_latency_ms"] == pytest.approx(150.0)
    kinds = {row["kind"]: row for row in summary["by_kind"]}
    assert kinds["model"]["cost"] == pytest.approx(0.12) and kinds["tool"]["runs"] == 1
    agents = {row["agent_id"]: row for row in summary["by_agent"]}
    assert "agt_1" in agents and "agt_2" in agents
    assert summary["by_day"] and summary["by_day"][0]["runs"] >= 2

    items = timeline(app.store, workspace_id, limit=200)
    kinds = {item["kind"] for item in items}
    assert {"event", "execution", "span", "audit"} <= kinds
    assert any(item["id"] == e1["id"] for item in items)
    assert any(item["title"] == "custom.event" for item in items)
    assert any(item["id"] == span["span_id"] for item in items)
    timestamps = [str(item["ts"]) for item in items]
    assert timestamps == sorted(timestamps, reverse=True)
    assert len(timeline(app.store, workspace_id, limit=2)) == 2
    # Execution get/list and trace linkage via server-independent registry.
    fetched = app.executions.get(workspace_id, e1["id"])
    assert fetched["status"] == "completed" and fetched["output"] == {"ok": True}
    assert fetched["cost_usd"] == pytest.approx(0.12)
    with pytest.raises(NotFoundError):
        app.executions.get(workspace_id, "exe_missing")

    diagnostics = app.diagnostics.report()
    assert diagnostics["ok"] is True
    assert diagnostics["database"]["journal_mode"].lower() == "wal"
    assert diagnostics["database"]["integrity_check"] == "ok"
    assert diagnostics["audit"]["ok"] is True
    assert diagnostics["counts"]["executions"] >= 2
    assert diagnostics["counts"]["spans"] >= 1
    assert diagnostics["home"] == str(app.config.home)

    # Workspace isolation for observability queries.
    owner = app.identity.authenticate("admin", "Nexus-Test-Pass-9!")
    other = app.identity.create_workspace("Obs Isolated WS", owner_id=owner["id"])
    assert app.metrics.list(other["id"]) == []
    assert app.metrics.aggregate(other["id"]) == {}
    other_cost = app.costs.summary(other["id"])
    assert other_cost["totals"]["runs"] == 0 and other_cost["totals"]["cost_usd"] == 0
    other_timeline = timeline(app.store, other["id"])
    assert all(item["id"] != e1["id"] for item in other_timeline)
    assert all(item["title"] != "custom.event" for item in other_timeline)
    # Audit chain remains valid after all observability writes.
    assert app.audit.verify()["ok"] is True
