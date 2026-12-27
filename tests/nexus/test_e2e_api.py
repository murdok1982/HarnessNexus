"""End-to-end HTTP API flow over the real local server (AC-31, AC-32)."""

from __future__ import annotations

from conftest import create_member, login_as

MINIMAL_HARNESS = {
    "AGENTS.md": (
        "# Minimal Agent\n\n"
        "You are a careful autonomous agent. State the goal clearly, inspect context, act and report.\n"
    )
}


def test_full_platform_flow_over_http(client, app, live_server, workspace_id):
    # 1. Health, identity and dashboard baseline.
    anon_health = client.get("/api/v1/health")
    assert anon_health.status == 200 and anon_health.data["status"] == "ok"
    me = client.get("/api/v1/auth/me")
    assert me.status == 200 and me.data["user"]["username"] == "admin"
    ws_id = workspace_id

    # 2. Create agent from validated template + custom harness.
    created = client.post(
        "/api/v1/agents",
        {"name": "E2E Agent", "template": "general", "description": "End-to-end", "harness": MINIMAL_HARNESS},
    )
    assert created.status == 201, created.text
    agent = created.data
    agent_id = agent["id"]
    assert agent["current_version"] == 1 and agent["harness"] == MINIMAL_HARNESS

    # 3. Edit harness/config -> immutable version 2.
    edited_harness = {
        **MINIMAL_HARNESS,
        "tools.md": "# Tool Guidance\n\nUse only allowlisted tools and validate arguments.\n",
    }
    patched = client.patch(
        f"/api/v1/agents/{agent_id}",
        {"harness": edited_harness, "config": {"max_steps": 24}, "message": "Add tool guidance"},
    )
    assert patched.status == 200, patched.text
    assert patched.data["current_version"] == 2 and patched.data["harness"] == edited_harness
    versions = client.get(f"/api/v1/agents/{agent_id}/versions")
    assert versions.status == 200 and [v["version"] for v in versions.data] == [2, 1]

    # 4. Run Recursive Forge experiment -> promote -> rollback.
    experiment_res = client.post(
        "/api/v1/experiments",
        {"agent_id": agent_id, "name": "e2e-forge", "mode": "parallel", "k": 2, "generations": 2, "seed": 2},
    )
    assert experiment_res.status == 201, experiment_res.text
    experiment = experiment_res.data
    assert experiment["status"] == "completed"
    assert experiment["result"]["improved"] is True
    assert experiment["result"]["best_label"] not in (None, "baseline")
    assert len(experiment["candidates"]) == 5
    assert experiment["config"]["parameters"]["seed"] == 2
    fetched_exp = client.get(f"/api/v1/experiments/{experiment['id']}")
    assert fetched_exp.status == 200 and fetched_exp.data["id"] == experiment["id"]
    promoted = client.post(f"/api/v1/experiments/{experiment['id']}/promote", {})
    assert promoted.status == 200, promoted.text
    assert promoted.data["result"]["promoted"] is True
    promoted_agent = client.get(f"/api/v1/agents/{agent_id}").data
    assert promoted_agent["current_version"] == 3
    rolled = client.post(
        f"/api/v1/experiments/{experiment['id']}/rollback", {"reason": "e2e rollback"}
    )
    assert rolled.status == 200, rolled.text
    assert rolled.data["result"]["rolled_back"] is True
    assert rolled.data["restored_agent"]["current_version"] == 4
    assert rolled.data["restored_agent"]["harness"] == edited_harness

    # 5. Run benchmark, inspect run/report, compare two runs.
    bench_run = client.post(
        "/api/v1/benchmarks/runs", {"benchmark": "nexus-full", "agent_id": agent_id, "seed": 11}
    )
    assert bench_run.status == 201, bench_run.text
    run = bench_run.data
    assert run["status"] == "completed" and "quality" in run["metrics"]
    assert "| quality |" in run["report_md"]
    detail = client.get(f"/api/v1/benchmarks/runs/{run['id']}")
    assert detail.status == 200
    assert detail.data["run"]["id"] == run["id"]
    assert detail.data["report"]["json"]["run_id"] == run["id"]
    second_run = client.post(
        "/api/v1/benchmarks/runs", {"benchmark": "nexus-full", "agent_id": agent_id, "seed": 11}
    )
    assert second_run.status == 201 and second_run.data["metrics"] == run["metrics"]
    comparison = client.post(
        "/api/v1/benchmarks/compare",
        {"baseline_run_id": run["id"], "candidate_run_id": second_run.data["id"]},
    )
    assert comparison.status == 200 and comparison.data["regression_detected"] is False

    # 6. Memory: add/search/update, contradiction detection + resolution, graph.
    mem_res = client.post(
        "/api/v1/memory",
        {
            "kind": "semantic", "content": "The engine uses SQLite WAL persistence.",
            "subject": "nexus", "predicate": "storage", "object": "sqlite", "tags": ["e2e", "arch"],
        },
    )
    assert mem_res.status == 201, mem_res.text
    memory = mem_res.data
    rival_res = client.post(
        "/api/v1/memory",
        {
            "kind": "semantic", "content": "The engine uses an in-memory store.",
            "subject": "nexus", "predicate": "storage", "object": "memory",
        },
    )
    assert rival_res.status == 201 and rival_res.data["status"] == "contradicted"
    contradictions = client.get("/api/v1/memory/contradictions")
    assert contradictions.status == 200
    assert any(item["id"] == rival_res.data["id"] for item in contradictions.data)
    search = client.get("/api/v1/memory?q=SQLite%20WAL")
    assert search.status == 200 and search.data and search.data[0]["id"] == memory["id"]
    resolved = client.post(
        f"/api/v1/memory/{memory['id']}/resolve", {"reason": "verified with architecture"}
    )
    assert resolved.status == 200
    assert resolved.data["resolved"]["status"] == "active"
    assert rival_res.data["id"] in resolved.data["invalidated"]
    updated_mem = client.patch(
        f"/api/v1/memory/{memory['id']}", {"confidence": 0.95, "reason": "confirmed"}
    )
    assert updated_mem.status == 200 and updated_mem.data["version"] >= 2
    graph = client.get("/api/v1/memory/graph")
    assert graph.status == 200 and any(n["id"] == memory["id"] for n in graph.data["nodes"])
    history = client.get(f"/api/v1/memory/{memory['id']}/history")
    assert history.status == 200 and len(history.data) >= 2

    # 7. Mesh run, messages and delegations.
    mesh_res = client.post(
        "/api/v1/mesh/run",
        {
            "objective": "Assess release readiness end to end",
            "roles": ["supervisor", "planner", "executor", "reviewer", "security-auditor", "evaluator"],
            "budget_usd": 2.0,
        },
    )
    assert mesh_res.status == 201, mesh_res.text
    mesh = mesh_res.data
    assert mesh["status"] == "completed"
    workflow_id = mesh["workflow_id"]
    mesh_detail = client.get(f"/api/v1/mesh/runs/{workflow_id}")
    assert mesh_detail.status == 200
    assert mesh_detail.data["run"]["id"] == workflow_id
    assert len(mesh_detail.data["messages"]) >= 6
    assert len(mesh_detail.data["delegations"]) >= 5
    runs_list = client.get("/api/v1/mesh/run")
    assert runs_list.status == 200 and any(r["id"] == workflow_id for r in runs_list.data)
    messages = client.get(f"/api/v1/mesh/messages?workflow_id={workflow_id}")
    assert messages.status == 200 and messages.data

    # 8. Security overview/scan, approvals workflow and audit verification.
    overview = client.get("/api/v1/security/overview")
    assert overview.status == 200
    assert overview.data["policy"]["agent_self_authorization"] == "forbidden"
    assert overview.data["workbuddy"]["restricted"] is True
    assert overview.data["sandbox"]["network_default"] == "deny"
    scan = client.post("/api/v1/security/scan", {"agent_id": agent_id})
    assert scan.status == 200 and scan.data["summary"]["by_severity"]["HIGH"] >= 0
    repo_scan = client.post("/api/v1/security/scan", {})
    assert repo_scan.status == 200
    assert repo_scan.data["summary"]["by_severity"]["CRITICAL"] == 0
    assert repo_scan.data["summary"]["by_severity"]["HIGH"] == 0
    approval_res = client.post(
        "/api/v1/security/approvals",
        {"action": "deploy.production", "risk": "HIGH", "payload": {"change": "e2e-1"}, "reason": "test"},
    )
    assert approval_res.status == 201, approval_res.text
    approval_id = approval_res.data["id"]
    # Requester cannot self approve.
    self_approve = client.post(
        "/api/v1/security/approvals",
        {"approval_id": approval_id, "decision": "approved", "reason": "self"},
    )
    assert self_approve.status == 403
    create_member(app, ws_id, "approver", "Approver-Pass-9!", "admin")
    approver = login_as(live_server, "approver", "Approver-Pass-9!")
    approved = approver.post(
        "/api/v1/security/approvals",
        {"approval_id": approval_id, "decision": "approved", "reason": "looks good"},
    )
    assert approved.status == 200, approved.text
    assert approved.data["status"] == "approved" and approved.data["approval_token"].startswith("nxappr_")
    approvals = client.get("/api/v1/security/approvals?status=approved")
    assert approvals.status == 200 and any(a["id"] == approval_id for a in approvals.data)
    audit_verify = client.post("/api/v1/audit", {"op": "verify"})
    assert audit_verify.status == 200 and audit_verify.data["verify"]["ok"] is True
    audit_list = client.get("/api/v1/audit?limit=20&full=true")
    assert audit_list.status == 200 and audit_list.data["verified"] is True
    assert audit_list.data["entries"]

    # 9. Timeline, costs, dashboard, observability, config, deploy/local, tools, models.
    timeline = client.get("/api/v1/timeline?limit=50")
    assert timeline.status == 200 and len(timeline.data) >= 5
    assert {item["kind"] for item in timeline.data} & {"event", "execution", "audit", "span"}
    costs = client.get("/api/v1/costs")
    assert costs.status == 200 and "totals" in costs.data
    dashboard = client.get("/api/v1/dashboard")
    assert dashboard.status == 200
    assert dashboard.data["counts"]["agents"] == 1
    assert dashboard.data["counts"]["experiments"] >= 1
    assert dashboard.data["counts"]["benchmark_runs"] >= 2
    assert dashboard.data["counts"]["memories"] >= 2
    diag = client.get("/api/v1/diagnostics")
    assert diag.status == 200 and diag.data["ok"] is True
    config_res = client.get("/api/v1/config")
    assert config_res.status == 200 and config_res.data["workspace"]["id"] == ws_id
    patch_cfg = client.patch("/api/v1/config", {"description": "E2E workspace", "settings": {"theme": "graphite"}})
    assert patch_cfg.status == 200 and patch_cfg.data["workspace"]["settings"]["theme"] == "graphite"
    local = client.get("/api/v1/deploy/local")
    assert local.status == 200
    assert local.data["mode"] == "local" and local.data["offline_no_deps"] is True
    assert local.data["requires_docker"] is False and local.data["requires_node"] is False
    tools_list = client.get("/api/v1/tools")
    assert tools_list.status == 200 and any(t["name"] == "text_stats" for t in tools_list.data)
    invoke = client.post("/api/v1/tools/text_stats/invoke", {"arguments": {"text": "one two three"}})
    assert invoke.status == 200 and invoke.data["result"]["words"] == 3
    providers = client.get("/api/v1/models/providers")
    assert providers.status == 200 and providers.data == []
    budget = client.patch("/api/v1/models/budget", {"budget_usd": 25.0})
    assert budget.status == 200 and budget.data["budget_usd"] == 25.0
    assert client.get("/api/v1/models/budget").data["budget_usd"] == 25.0
    workbuddy = client.get("/api/v1/workbuddy/status")
    assert workbuddy.status == 200 and workbuddy.data["restricted"] is True
    assert workbuddy.data["allowed"] is False and workbuddy.data["bundled"] is False

    # 10. Hybrid worker API + selective sync + backup create/verify/list.
    worker_res = client.post(
        "/api/v1/workers",
        {"name": "e2e-worker", "endpoint": "https://worker.example.com", "ttl_s": 600},
    )
    assert worker_res.status == 201, worker_res.text
    worker = worker_res.data
    assert worker["token"].startswith("nxw_")
    worker_list = client.get("/api/v1/workers")
    assert worker_list.status == 200 and all("token" not in w for w in worker_list.data)
    job_res = client.post(
        f"/api/v1/workers/{worker['id']}/jobs",
        {"classification": "internal", "job": {"task": "echo", "value": 7}},
    )
    assert job_res.status == 201 and job_res.data["verified"] is True
    blocked_job = client.post(
        f"/api/v1/workers/{worker['id']}/jobs",
        {"classification": "secret", "job": {"task": "leak"}},
    )
    assert blocked_job.status == 403
    sync = client.post(
        "/api/v1/deploy/sync-plan",
        {
            "items": [
                {"id": "pub", "classification": "public"},
                {"id": "int", "classification": "internal"},
                {"id": "conf", "classification": "confidential"},
                {"id": "sec", "classification": "secret"},
            ]
        },
    )
    assert sync.status == 200 and sync.data["eligible_count"] == 2 and sync.data["blocked_count"] == 2
    backup_res = client.post("/api/v1/backups", {"label": "e2e"})
    assert backup_res.status == 201 and backup_res.data["integrity"] == "ok"
    backup_path = backup_res.data["path"]
    verify_res = client.post("/api/v1/backups/verify", {"path": backup_path})
    assert verify_res.status == 200 and verify_res.data["ok"] is True
    backups = client.get("/api/v1/backups")
    assert backups.status == 200 and any(b["path"] == backup_path for b in backups.data)
    # Path outside backups dir rejected.
    escape = client.post("/api/v1/backups/verify", {"path": "/etc/passwd"})
    assert escape.status == 422

    # 11. Export agent and admin users/workspaces overview.
    exported = client.post(f"/api/v1/agents/{agent_id}/export", {})
    assert exported.status == 200, exported.text
    assert exported.data["format"] == "harness-nexus.agent/v1"
    assert exported.data["name"] == "E2E Agent" and exported.data["export_hash"]
    users = client.get("/api/v1/users")
    assert users.status == 200 and {u["username"] for u in users.data} >= {"admin", "approver"}
    workspaces = client.get("/api/v1/workspaces")
    assert workspaces.status == 200 and any(w["id"] == ws_id for w in workspaces.data)
    members = client.get(f"/api/v1/workspaces/{ws_id}/members")
    assert members.status == 200 and len(members.data) == 2
    # Every step audited and chain valid at the end.
    assert app.audit.verify()["ok"] is True
    actions = {e["action"] for e in app.audit.list_entries(ws_id, limit=1000)}
    for expected_action in ("agent.created", "agent.updated", "forge.completed", "forge.promoted",
                            "forge.rollback", "benchmark.run", "mesh.completed", "memory.created",
                            "approval.approved", "worker.registered", "worker.job_completed"):
        assert expected_action in actions, expected_action
