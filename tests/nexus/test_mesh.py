"""Multi-Agent Mesh tests: hierarchy, permissions, budgets, cycles (AC-15, AC-16)."""

from __future__ import annotations

import pytest

from harness2.nexus.errors import NotFoundError, PolicyError, ValidationError
from harness2.nexus.mesh import MESH_ROLES, ROLE_PERMISSIONS, validate_dag


def test_validate_dag_order_and_cycle_rejection():
    order = validate_dag({"a": [], "b": ["a"], "c": ["a", "b"]})
    assert order.index("a") < order.index("b") < order.index("c")
    assert validate_dag({"solo": []}) == ["solo"]
    for bad in (
        {"a": ["b"], "b": ["a"]},
        {"a": ["a"]},
        {"a": ["missing"]},
        {},
        [],
        {"": []},
        {"a": "not-a-list"},
    ):
        with pytest.raises(ValidationError):
            validate_dag(bad)  # type: ignore[arg-type]


def test_mesh_hierarchy_permissions_budgets(app, workspace_id):
    mesh = app.mesh
    assert set(MESH_ROLES) == {
        "planner", "researcher", "executor", "reviewer",
        "security-auditor", "evaluator", "supervisor",
    }

    # Full mesh run covers all seven roles with delegation, messages, workflow and memories.
    result = mesh.run(
        workspace_id,
        "Evaluate release readiness for Nexus",
        roles=list(MESH_ROLES),
        budget_usd=5.0,
        actor="tester",
        actor_role="member",
    )
    assert result["status"] == "completed"
    assert result["roles"] == list(MESH_ROLES)
    assert set(result["results"]) == set(MESH_ROLES)
    assert result["results"]["planner"]["plan"]
    assert result["results"]["reviewer"]["verdict"] == "pass"
    assert result["results"]["security-auditor"]["verdict"] == "pass"
    assert result["results"]["evaluator"]["scores"]["quality"] > 0
    assert "Mesh completed" in result["results"]["supervisor"]["summary"]
    assert result["message_count"] == len(MESH_ROLES)
    assert result["delegation_count"] == len(MESH_ROLES) - 1
    assert result["spent_usd"] > 0 and not result["budget_exhausted"]
    assert len(result["memory_ids"]) == len(MESH_ROLES)
    workflow_id = result["workflow_id"]
    assert result["workflow"]["status"] == "completed"
    wf = app.workflows.get_workflow(workspace_id, workflow_id)
    assert wf["status"] == "completed"
    assert len(app.executions.list(workspace_id, workflow_id=workflow_id, limit=100)) >= len(MESH_ROLES)
    messages = mesh.list_messages(workspace_id, workflow_id=workflow_id)
    assert len(messages) == len(MESH_ROLES)
    assert {m["to_role"] for m in messages} == {"supervisor"}
    delegations = mesh.list_delegations(workspace_id, workflow_id=workflow_id)
    assert len(delegations) == len(MESH_ROLES) - 1
    assert all(d["status"] == "completed" for d in delegations)
    # Child permissions never exceed the parent's permissions.
    by_child = {d["child_role"]: d for d in delegations}
    for child, parent in (
        ("planner", "supervisor"), ("researcher", "planner"), ("executor", "planner"),
        ("reviewer", "supervisor"), ("security-auditor", "supervisor"), ("evaluator", "supervisor"),
    ):
        parent_perms = set(ROLE_PERMISSIONS[parent])
        child_perms = set(by_child[child]["permissions"])
        assert child_perms <= parent_perms
        assert by_child[child]["parent_role"] == parent
    # Memory integration persisted episodic outputs tagged with mesh role.
    memories = app.memory.list(workspace_id, tag="planner")
    assert any(
        (m.get("provenance") or {}).get("workflow_id") == workflow_id for m in memories
    )
    assert any(e["action"] == "mesh.completed" for e in app.audit.list_entries(workspace_id, limit=500))

    # Direct delegation enforces privilege attenuation and depth limits.
    with pytest.raises(PolicyError):
        mesh.delegate(workspace_id, parent_role="researcher", child_role="executor",
                      permissions=["forge.run"])
    dlg = mesh.delegate(workspace_id, parent_role="planner", child_role="executor")
    assert set(dlg["permissions"]) <= set(ROLE_PERMISSIONS["planner"])
    with pytest.raises(ValidationError) as depth_exc:
        mesh.delegate(workspace_id, parent_role="planner", child_role="researcher", depth=5, max_depth=3)
    assert "depth" in depth_exc.value.fields
    with pytest.raises(ValidationError) as cycle_exc:
        mesh.delegate(
            workspace_id, parent_role="researcher", child_role="planner",
            path=["supervisor", "planner", "researcher"],
        )
    assert "cycle" in cycle_exc.value.fields["child_role"]
    with pytest.raises(ValidationError):
        mesh.delegate(workspace_id, parent_role="planner", child_role="invalid")
    with pytest.raises(ValidationError):
        mesh.delegate(workspace_id, parent_role="planner", child_role="executor", budget_usd=-1)

    # Budget exhaustion cancels child work with a controlled failure.
    exhausted = mesh.run(
        workspace_id, "Too expensive", roles=["planner", "executor"], budget_usd=0.04,
        actor="tester", actor_role="member",
    )
    assert exhausted["status"] == "failed"
    assert exhausted["budget_exhausted"] is True
    assert any(e["action"] == "mesh.failed" for e in app.audit.list_entries(workspace_id, limit=500))

    # Depth limit enforced on run.
    with pytest.raises(ValidationError) as md:
        mesh.run(workspace_id, "Too deep", roles=["supervisor", "researcher"], max_depth=1,
                 actor="tester", actor_role="member")
    assert "max_depth" in md.value.fields
    # Empty / invalid roles rejected.
    with pytest.raises(ValidationError):
        mesh.run(workspace_id, "No roles", roles=[], actor="tester", actor_role="member")
    with pytest.raises(ValidationError):
        mesh.run(workspace_id, "Bad role", roles=["wizard"], actor="tester", actor_role="member")
    with pytest.raises(ValidationError):
        mesh.run(workspace_id, "x", roles=["planner"], budget_usd=-5, actor="tester", actor_role="member")


def test_cycle_and_deadlock_prevention(app, workspace_id):
    mesh = app.mesh
    with pytest.raises(ValidationError) as exc:
        mesh.run(
            workspace_id,
            "Cyclic plan",
            roles=["planner", "executor"],
            task_plan=[
                {"id": "a", "role": "planner", "deps": ["b"]},
                {"id": "b", "role": "executor", "deps": ["a"]},
            ],
            actor="tester",
            actor_role="member",
        )
    assert "cycle" in str(exc.value).lower()
    # Nothing was persisted for rejected cyclic plans.
    assert app.workflows.list_workflows(workspace_id, limit=200) == []
    with pytest.raises(ValidationError):
        mesh.wait_graph({"x": ["y"], "y": ["x"]})
    assert mesh.wait_graph({"x": [], "y": ["x"]}) == ["x", "y"]

    # Custom acyclic plan executes in dependency order.
    result = mesh.run(
        workspace_id,
        "Custom plan",
        roles=["planner", "executor"],
        task_plan=[
            {"id": "write", "role": "executor", "deps": ["plan"]},
            {"id": "plan", "role": "planner", "deps": []},
        ],
        actor="tester",
        actor_role="member",
    )
    assert result["status"] == "completed"
    assert set(result["results"]) >= {"planner", "executor"}

    # Message bus validation: invalid roles and oversized payloads.
    with pytest.raises(ValidationError):
        mesh.send_message(workspace_id, from_role="planner", to_role="unknown", content="x")
    with pytest.raises(ValidationError):
        mesh.send_message(workspace_id, from_role="planner", to_role="executor", content="x" * 20_000)
    msg = mesh.send_message(
        workspace_id, from_role="planner", to_role="executor", content={"task": "step 1"},
        kind="request", correlation_id="corr-1", actor="tester",
    )
    assert msg["id"].startswith("msg_")
    assert msg["content"] == {"task": "step 1"}
    assert any(m["id"] == msg["id"] for m in mesh.list_messages(workspace_id))

    # Unknown workspace / cross-workspace isolation.
    owner = app.identity.authenticate("admin", "Nexus-Test-Pass-9!")
    other = app.identity.create_workspace("Level:Other", owner_id=owner["id"]) if False else None
    del other
    other_ws = app.identity.create_workspace("Other Mesh WS", owner_id=owner["id"])
    assert mesh.list_messages(other_ws["id"]) == []
    assert mesh.list_delegations(other_ws["id"]) == []
    with pytest.raises(NotFoundError):
        mesh.send_message("ws_missing", from_role="planner", to_role="executor", content="x")
