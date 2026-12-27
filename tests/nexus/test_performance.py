"""Performance budget tests (AC-38): local API, memory retrieval, forge, evaluator, audit."""

from __future__ import annotations

import time
from pathlib import Path

from harness2.nexus.audit import AuditLedger
from harness2.nexus.config import NexusConfig
from harness2.nexus.evaluators import IndependentEvaluator
from harness2.nexus.harness import NexusSurface
from harness2.nexus.server import NexusApp
from harness2.nexus.storage import Store


def test_http_request_latency_budget(client):
    # Warm-up.
    assert client.get("/api/v1/health").status == 200
    started = time.monotonic()
    count = 30
    for _ in range(count):
        res = client.get("/api/v1/health")
        assert res.status == 200
    elapsed = time.monotonic() - started
    average = elapsed / count
    assert average < 0.25, f"average health latency {average * 1000:.1f}ms exceeds budget"
    assert elapsed < 8.0


def test_memory_retrieval_and_graph_budget(app, workspace_id):
    memory = app.memory
    started = time.monotonic()
    for i in range(120):
        memory.add(
            workspace_id,
            kind=("episodic", "semantic", "procedural", "strategic", "negative")[i % 5],
            content=f"Performance entry {i} covering SQLite WAL and evaluation topic {i % 7}",
            key=f"perf:{i}",
            importance=(i % 10) / 10.0,
            tags=["perf", f"bucket-{i % 4}"],
            actor="perf",
        )
    write_elapsed = time.monotonic() - started
    assert write_elapsed < 6.0, f"120 memory writes took {write_elapsed:.2f}s"
    started = time.monotonic()
    for _ in range(10):
        results = memory.search(workspace_id, "SQLite WAL evaluation topic 3", limit=10)
        assert results
    search_elapsed = time.monotonic() - started
    assert search_elapsed < 2.0, f"10 searches took {search_elapsed:.2f}s"
    started = time.monotonic()
    graph = memory.graph(workspace_id)
    assert len(graph["nodes"]) == 120
    assert time.monotonic() - started < 1.0


def test_evaluator_and_forge_budget(app, workspace_id):
    surface = NexusSurface()
    evaluator = IndependentEvaluator()
    harness = surface.template("security")
    config = {
        "allowed_tools": ["text_stats"],
        "permissions": ["tool:use"],
        "budget_usd": 1.0,
        "max_steps": 20,
        "temperature": 0.2,
    }
    started = time.monotonic()
    for seed in range(10):
        result = evaluator.evaluate(harness, config, seed=seed)
        assert result["metrics"]["quality"] > 0
    eval_elapsed = time.monotonic() - started
    assert eval_elapsed < 2.5, f"10 evaluations took {eval_elapsed:.2f}s"

    minimal = {"AGENTS.md": "# Perf Agent\n\nYou are a careful autonomous agent. Plan and act.\n"}
    agent = app.agents.create_agent(workspace_id, "Perf Agent", harness=minimal)
    started = time.monotonic()
    experiment = app.forge.run(
        workspace_id, agent["id"], mode="parallel", k=2, generations=2, seed=1, actor="perf"
    )
    forge_elapsed = time.monotonic() - started
    assert experiment["status"] == "completed"
    assert len(experiment["candidates"]) == 5
    assert forge_elapsed < 5.0, f"forge run took {forge_elapsed:.2f}s"


def test_audit_append_and_verify_and_startup_budget(tmp_path):
    started = time.monotonic()
    cfg = NexusConfig(home=tmp_path / "perf-home")
    cfg.ensure_home()
    app = NexusApp(cfg)
    app.identity.bootstrap(workspace_name="Perf WS", username="admin", password="Perf-Pass-9!")
    startup_elapsed = time.monotonic() - started
    assert startup_elapsed < 5.0, f"startup took {startup_elapsed:.2f}s"

    store = Store(cfg)
    ledger = AuditLedger(store)
    started = time.monotonic()
    for i in range(100):
        ledger.append(
            "ws_perf", actor="perf", action="perf.entry", resource_type="perf",
            resource_id=str(i), risk="LOW", metadata={"i": i},
        )
    append_elapsed = time.monotonic() - started
    started = time.monotonic()
    verification = ledger.verify()
    verify_elapsed = time.monotonic() - started
    assert verification["ok"] is True and verification["checked"] >= 100
    assert append_elapsed < 5.0, f"100 audit appends took {append_elapsed:.2f}s"
    assert verify_elapsed < 2.0, f"audit verify took {verify_elapsed:.2f}s"
    # Pagination limits stay bounded.
    assert len(app.agents.list_agents(app.identity.list_workspaces_for_user(
        app.identity.list_users()[0]["id"]
    )[0]["id"], limit=200)) == 0
    assert Path(cfg.db_path).is_file()
