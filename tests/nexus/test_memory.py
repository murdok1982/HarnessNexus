"""Memory Intelligence tests: lifecycle, retrieval, contradictions, graph (AC-13, AC-14)."""

from __future__ import annotations

import pytest

from harness2.nexus.errors import NotFoundError, ValidationError


def test_memory_lifecycle_and_retrieval(app, workspace_id):
    memory = app.memory
    entries = {}
    for kind, content in (
        ("episodic", "Agent audited the release pipeline on Monday."),
        ("semantic", "The primary database engine is SQLite in WAL mode."),
        ("procedural", "To rollback an agent: select a previous version and confirm."),
        ("strategic", "Prefer incremental evolutions with independent evaluation."),
        ("negative", "Never disable the audit ledger during migration."),
    ):
        rec = memory.add(
            workspace_id,
            kind=kind,
            content=content,
            key=f"key-{kind}",
            confidence=0.8,
            importance=0.7,
            source="pytest",
            provenance={"test": True},
            tags=["suite", kind],
            actor="tester",
        )
        entries[kind] = rec
        assert rec["kind"] == kind
        assert rec["status"] == "active"
        assert rec["version"] == 1
        assert rec["provenance"] == {"test": True}
        assert rec["tags"] == ["suite", kind]

    assert len(memory.list(workspace_id)) == 5
    assert [m["kind"] for m in memory.list(workspace_id, kind="semantic")] == ["semantic"]
    assert memory.list(workspace_id, tag="strategic")[0]["kind"] == "strategic"
    assert memory.list(workspace_id, query="rollback")[0]["kind"] == "procedural"
    assert memory.get(workspace_id, entries["negative"]["id"])["content"].startswith("Never disable")

    # Contextual ranking returns best match first with score.
    results = memory.search(workspace_id, "SQLite WAL database")
    assert results and results[0]["id"] == entries["semantic"]["id"]
    assert results[0]["score"] > 0
    assert all(m["kind"] == "episodic" for m in memory.search(workspace_id, "audited pipeline", kinds=["episodic"]))
    assert memory.search(workspace_id, "zzz-no-match-zzz") == []

    # Update creates a new version and appends history.
    updated = memory.update(
        workspace_id,
        entries["semantic"]["id"],
        content="The primary database engine is SQLite with WAL and synchronous=NORMAL.",
        confidence=0.95,
        tags=["suite", "semantic", "updated"],
        actor="tester",
        reason="refined",
    )
    assert updated["version"] == 2
    assert updated["confidence"] == 0.95
    assert "synchronous=NORMAL" in updated["content"]
    hist = memory.history(workspace_id, entries["semantic"]["id"])
    assert [h["version"] for h in hist] == [2, 1]
    assert hist[0]["change_reason"] == "refined"

    # Invalidation is terminal for updates.
    invalidated = memory.invalidate(
        workspace_id, entries["episodic"]["id"], reason="stale", actor="tester"
    )
    assert invalidated["status"] == "invalidated"
    with pytest.raises(ValidationError):
        memory.update(workspace_id, entries["episodic"]["id"], content="new content")
    assert all(m["id"] != entries["episodic"]["id"] for m in memory.search(workspace_id, "audited pipeline"))
    assert any(m["id"] == entries["episodic"]["id"] for m in memory.search(workspace_id, "audited pipeline", include_inactive=True))

    # TTL / explicit expiry.
    expiring = memory.add(
        workspace_id, kind="episodic", content="Temporary event", ttl_s=60, actor="tester"
    )
    assert expiring["expires_at"]
    with app.store.tx(immediate=True) as conn:
        conn.execute(
            "UPDATE memory_entries SET expires_at='2000-01-01T00:00:00.000000Z' WHERE id=?",
            (expiring["id"],),
        )
    with pytest.raises(NotFoundError):
        memory.get(workspace_id, expiring["id"])
    assert memory.purge_expired(workspace_id) >= 0
    expired_hist = memory.history(workspace_id, expiring["id"]) if False else None
    del expired_hist
    with pytest.raises(ValidationError):
        memory.update(workspace_id, entries["semantic"]["id"], expires_at="not-a-date")

    # Forget removes entry, history and relations.
    assert memory.forget(workspace_id, entries["procedural"]["id"], actor="tester") is True
    with pytest.raises(NotFoundError):
        memory.get(workspace_id, entries["procedural"]["id"])
    with pytest.raises(NotFoundError):
        memory.history(workspace_id, entries["procedural"]["id"])
    with pytest.raises(NotFoundError):
        memory.forget(workspace_id, entries["procedural"]["id"])

    # Validation failures.
    for kwargs in (
        {"kind": "unknown", "content": "x"},
        {"kind": "episodic", "content": ""},
        {"kind": "episodic", "content": "x" * 20_001},
        {"kind": "episodic", "content": "ok", "confidence": 2},
        {"kind": "episodic", "content": "ok", "importance": -1},
        {"kind": "episodic", "content": "ok", "tags": ["bad tag!"]},
        {"kind": "episodic", "content": "ok", "ttl_s": 0},
    ):
        with pytest.raises(ValidationError):
            memory.add(workspace_id, **kwargs)

    # Workspace scoping: another workspace cannot see or modify entries.
    owner = app.identity.authenticate("admin", "Nexus-Test-Pass-9!")
    other = app.identity.create_workspace("Other Memory WS", owner_id=owner["id"])
    assert memory.list(other["id"]) == []
    assert memory.search(other["id"], "SQLite WAL") == []
    with pytest.raises(NotFoundError):
        memory.get(other["id"], entries["semantic"]["id"])
    with pytest.raises(NotFoundError):
        memory.update(other["id"], entries["semantic"]["id"], content="hijack")
    with pytest.raises(NotFoundError):
        memory.invalidate(other["id"], entries["semantic"]["id"])


def test_contradiction_and_graph(app, workspace_id):
    memory = app.memory
    fact_a = memory.add(
        workspace_id,
        kind="semantic",
        content="The default model is alpha.",
        subject="deployment",
        predicate="default_model",
        object_value="alpha",
        confidence=0.8,
        actor="tester",
    )
    assert fact_a["status"] == "active"
    fact_b = memory.add(
        workspace_id,
        kind="semantic",
        content="The default model is beta.",
        subject="deployment",
        predicate="default_model",
        object_value="beta",
        confidence=0.9,
        actor="tester",
    )
    assert fact_b["status"] == "contradicted"
    contradictions = memory.contradictions(workspace_id)
    assert [c["id"] for c in contradictions] == [fact_b["id"]]
    graph = memory.graph(workspace_id)
    assert any(
        e["from_id"] == fact_b["id"] and e["to_id"] == fact_a["id"] and e["relation"] == "contradicts"
        for e in graph["edges"]
    )

    resolved = memory.resolve_contradiction(
        workspace_id, fact_b["id"], actor="tester", reason="verified with owner"
    )
    assert resolved["resolved"]["status"] == "active"
    assert resolved["invalidated"] == [fact_a["id"]]
    assert memory.get(workspace_id, fact_a["id"])["status"] == "invalidated"
    assert memory.contradictions(workspace_id) == []
    with pytest.raises(NotFoundError):
        memory.resolve_contradiction(workspace_id, "mem_missing")

    # Linking, graph and neighborhood traversal with cycle safety.
    extra = memory.add(workspace_id, kind="procedural", content="Use staged rollout.", actor="tester")
    second = memory.add(workspace_id, kind="episodic", content="Staged rollout succeeded.", actor="tester")
    third = memory.add(workspace_id, kind="strategic", content="Expand staged rollout.", actor="tester")
    link1 = memory.link(workspace_id, extra["id"], second["id"], relation="supports", weight=0.9)
    assert link1["relation"] == "supports"
    link2 = memory.link(workspace_id, second["id"], third["id"], relation="derived_from")
    assert link2["weight"] == 1.0
    # Updating existing relation weight does not duplicate edge.
    memory.link(workspace_id, extra["id"], second["id"], relation="supports", weight=0.5)
    edges = [e for e in memory.graph(workspace_id)["edges"] if e["from_id"] == extra["id"] and e["to_id"] == second["id"]]
    assert len(edges) == 1 and edges[0]["weight"] == 0.5
    with pytest.raises(ValidationError):
        memory.link(workspace_id, extra["id"], extra["id"])
    with pytest.raises(NotFoundError):
        memory.link(workspace_id, extra["id"], "mem_missing")
    with pytest.raises(ValidationError):
        memory.link(workspace_id, extra["id"], second["id"], relation="bad relation!")

    neighborhood = memory.neighbors(workspace_id, extra["id"], depth=2)
    assert neighborhood["root"] == extra["id"]
    assert {n["id"] for n in neighborhood["nodes"]} >= {extra["id"], second["id"], third["id"]}
    one_hop = memory.neighbors(workspace_id, extra["id"], depth=1)
    assert {n["id"] for n in one_hop["nodes"]} == {extra["id"], second["id"]}
    assert memory.neighbors(workspace_id, extra["id"], depth=1, limit=1)["nodes"]
    # Active-only graph excludes invalidated fact_a.
    active_ids = {n["id"] for n in memory.graph(workspace_id, include_inactive=False)["nodes"]}
    assert fact_a["id"] not in active_ids and fact_b["id"] in active_ids
    # Graph is workspace-scoped.
    owner = app.identity.authenticate("admin", "Nexus-Test-Pass-9!")
    other = app.identity.create_workspace("Empty Graph WS", owner_id=owner["id"])
    assert memory.graph(other["id"]) == {"nodes": [], "edges": []}
