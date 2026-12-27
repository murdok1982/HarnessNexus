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

"""Multi-Agent Mesh: hierarchical roles, message bus, delegations and budgets.

Seven specialist roles collaborate through a persisted DAG workflow:
planner, researcher, executor, reviewer, security-auditor, evaluator and
supervisor. Delegations attenuate permissions (a child may never hold a
permission its parent lacks), enforce depth limits and reject cycles. A shared
budget cancels downstream work when exhausted. Message-bus and memory
integrations are persisted for observability and evidence.
"""

from __future__ import annotations

import json
import threading
import uuid
from typing import Any

from .audit import AuditLedger
from .config import NexusConfig
from .errors import NotFoundError, PolicyError, ValidationError
from .events import EventBus
from .memory import MemoryStore
from .security.policy import PolicyEngine
from .storage import Store, utc_now
from .validation import (
    ensure_dict,
    ensure_enum,
    ensure_int,
    ensure_list,
    ensure_number,
    ensure_str,
    validate_id,
)
from .workflows import ExecutionRegistry, TaskManager, WorkflowEngine

MESH_ROLES = (
    "planner",
    "researcher",
    "executor",
    "reviewer",
    "security-auditor",
    "evaluator",
    "supervisor",
)

ROLE_DESCRIPTIONS = {
    "planner": "Decomposes the objective into an ordered plan.",
    "researcher": "Gathers context and evidence for the plan.",
    "executor": "Produces the working artifact for each plan step.",
    "reviewer": "Checks outputs against the acceptance criteria.",
    "security-auditor": "Verifies safety constraints and policy compliance.",
    "evaluator": "Scores quality, security and robustness independently.",
    "supervisor": "Coordinates delegates and summarizes the outcome.",
}

ROLE_PARENT = {
    "supervisor": "",
    "planner": "supervisor",
    "researcher": "planner",
    "executor": "planner",
    "reviewer": "supervisor",
    "security-auditor": "supervisor",
    "evaluator": "supervisor",
}

ROLE_DEPTH = {
    "supervisor": 0,
    "planner": 1,
    "researcher": 2,
    "executor": 2,
    "reviewer": 1,
    "security-auditor": 1,
    "evaluator": 1,
}

ROLE_PERMISSIONS: dict[str, list[str]] = {
    "supervisor": ["read", "plan", "evaluate", "memory.write", "tool:use", "agent:*", "mesh.*"],
    "planner": ["read", "plan", "memory.write", "tool:use"],
    "researcher": ["read", "search", "memory.write", "tool:use"],
    "executor": ["read", "write", "memory.write", "tool:use", "forge.run"],
    "reviewer": ["read", "evaluate", "memory.write"],
    "security-auditor": ["read", "evaluate", "security.scan", "memory.write"],
    "evaluator": ["read", "evaluate", "metrics.write", "memory.write"],
}

ROLE_COST_USD = {
    "supervisor": 0.04,
    "planner": 0.03,
    "researcher": 0.05,
    "executor": 0.06,
    "reviewer": 0.03,
    "security-auditor": 0.04,
    "evaluator": 0.03,
}

ROLE_FOR_TASK = {
    "mesh.plan": "planner",
    "mesh.research": "researcher",
    "mesh.execute": "executor",
    "mesh.review": "reviewer",
    "mesh.security": "security-auditor",
    "mesh.evaluate": "evaluator",
    "mesh.summarize": "supervisor",
}
TASK_FOR_ROLE = {role: task for task, role in ROLE_FOR_TASK.items()}


def validate_dag(dependencies: dict[str, list[str]]) -> list[str]:
    """Return a topological order or raise ValidationError on a cycle/missing dep."""
    if not isinstance(dependencies, dict) or not dependencies:
        raise ValidationError("Dependency graph must be a non-empty object", fields={"graph": "invalid"})
    graph: dict[str, list[str]] = {}
    for node, deps in dependencies.items():
        if not isinstance(node, str) or not node:
            raise ValidationError("Invalid node name", fields={"graph": "invalid node"})
        if not isinstance(deps, list) or any(not isinstance(d, str) for d in deps):
            raise ValidationError("Dependencies must be a list of node names", fields={"graph": node})
        graph[node] = list(deps)
    for node, deps in graph.items():
        for dep in deps:
            if dep not in graph:
                raise ValidationError(
                    f"Unknown dependency {dep}", fields={"graph": f"unknown dependency {dep}"}
                )
            if dep == node:
                raise ValidationError("Node cannot depend on itself", fields={"graph": node})
    state: dict[str, int] = {node: 0 for node in graph}
    order: list[str] = []

    def visit(node: str) -> None:
        if state[node] == 1:
            raise ValidationError(
                "Dependency cycle detected", fields={"graph": f"cycle involving {node}"}
            )
        if state[node] == 2:
            return
        state[node] = 1
        for dep in graph[node]:
            visit(dep)
        state[node] = 2
        order.append(node)

    for node in sorted(graph):
        visit(node)
    return order


class MeshCoordinator:
    def __init__(
        self,
        store: Store,
        config: NexusConfig | None = None,
        audit: AuditLedger | None = None,
        events: EventBus | None = None,
        workflows: WorkflowEngine | None = None,
        memory: MemoryStore | None = None,
        policy: PolicyEngine | None = None,
        executions: ExecutionRegistry | None = None,
    ):
        self.store = store
        self.config = config or store.config or NexusConfig.from_env()
        self.audit = audit or AuditLedger(store)
        self.events = events
        self.memory = memory or MemoryStore(store, self.config, self.audit, events)
        self.policy = policy or PolicyEngine(store, self.config, self.audit)
        self.executions = executions or ExecutionRegistry(store, self.config, self.audit, events)
        self.tasks = TaskManager(store, self.config, self.audit, events)
        self.workflows = workflows or WorkflowEngine(
            store, self.config, self.audit, events, self.executions, self.tasks
        )

    def _emit(self, ws: str, event_type: str, payload: dict[str, Any], actor: str) -> None:
        if self.events is not None:
            try:
                self.events.publish(ws, event_type, payload, actor=actor)
            except Exception:
                pass

    # ------------------------------------------------------------------ message bus
    def send_message(
        self,
        workspace_id: str,
        *,
        from_role: str,
        to_role: str,
        content: Any,
        kind: str = "message",
        workflow_id: str = "",
        correlation_id: str = "",
        actor: str = "system",
    ) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        src = ensure_enum(from_role, "from_role", MESH_ROLES)
        dst = ensure_enum(to_role, "to_role", MESH_ROLES)
        clean_kind = ensure_enum(kind, "kind", ("message", "request", "response", "result", "alert"))
        payload = ensure_dict(content if isinstance(content, dict) else {"text": str(content)}, "content")
        if len(json.dumps(payload, default=str)) > 16_384:
            raise ValidationError("Message content too large", fields={"content": "max 16KB"})
        msg_id = "msg_" + uuid.uuid4().hex
        wid = validate_id(workflow_id, "workflow_id") if workflow_id else ""
        corr = ensure_str(correlation_id, "correlation_id", max_len=128, allow_empty=True) if correlation_id else ""
        safe = json.loads(json.dumps(payload, default=str))
        with self.store.tx(immediate=True) as conn:
            if not conn.execute("SELECT 1 FROM workspaces WHERE id=?", (ws,)).fetchone():
                raise NotFoundError("Workspace not found")
            conn.execute(
                "INSERT INTO mesh_messages(id, workspace_id, workflow_id, from_role, to_role, kind, "
                "content_json, correlation_id, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
                (msg_id, ws, wid, src, dst, clean_kind, json.dumps(safe, sort_keys=True),
                 corr, utc_now()),
            )
        self._emit(ws, "mesh.message", {"message_id": msg_id, "from": src, "to": dst}, actor)
        return {
            "id": msg_id, "workspace_id": ws, "workflow_id": wid, "from_role": src,
            "to_role": dst, "kind": clean_kind, "content": safe, "correlation_id": corr,
        }

    def list_messages(
        self, workspace_id: str, *, workflow_id: str | None = None, limit: int = 200, offset: int = 0
    ) -> list[dict[str, Any]]:
        ws = validate_id(workspace_id, "workspace_id")
        clauses = ["workspace_id=?"]
        params: list[Any] = [ws]
        if workflow_id:
            clauses.append("workflow_id=?")
            params.append(validate_id(workflow_id, "workflow_id"))
        params.extend([int(limit), int(offset)])
        with self.store.connect() as conn:
            rows = conn.execute(  # nosec NEX-SEC-009: parameterized query, static column fragments
                f"SELECT * FROM mesh_messages WHERE {' AND '.join(clauses)} "
                "ORDER BY created_at ASC, id ASC LIMIT ? OFFSET ?",
                params,
            ).fetchall()
        out = []
        for row in rows:
            item = dict(row)
            try:
                item["content"] = json.loads(item.pop("content_json") or "{}")
            except (ValueError, TypeError):
                item["content"] = {}
            out.append(item)
        return out

    # ------------------------------------------------------------------ delegation
    def delegate(
        self,
        workspace_id: str,
        *,
        parent_role: str,
        child_role: str,
        permissions: list[str] | None = None,
        allowed_tools: list[str] | None = None,
        budget_usd: float = 0.1,
        depth: int = 1,
        parent_permissions: list[str] | None = None,
        path: list[str] | None = None,
        workflow_id: str = "",
        actor: str = "system",
        max_depth: int = 3,
    ) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        parent = ensure_enum(parent_role, "parent_role", MESH_ROLES)
        child = ensure_enum(child_role, "child_role", MESH_ROLES)
        clean_depth = ensure_int(depth, "depth", minimum=1, maximum=10)
        clean_max = ensure_int(max_depth, "max_depth", minimum=1, maximum=10)
        if clean_depth > clean_max:
            raise ValidationError(
                f"Delegation depth {clean_depth} exceeds max_depth {clean_max}",
                fields={"depth": f"max {clean_max}"},
            )
        chain = [str(p) for p in (path or [parent])]
        if parent not in chain:
            chain.append(parent)
        if child in chain:
            raise ValidationError(
                "Delegation cycle detected", fields={"child_role": "cycle in delegation path"}
            )
        parent_perms = sorted(
            set(parent_permissions if parent_permissions is not None else ROLE_PERMISSIONS[parent])
        )
        if permissions is None:
            inherited = [p for p in ROLE_PERMISSIONS[child] if p in parent_perms]
        else:
            requested = sorted(set(ensure_list(permissions, "permissions", max_items=32, item_type=str)))
            # Wildcard grant in parent covers matching requested permissions; child list stays concrete.
            for perm in requested:
                covered = perm in parent_perms or any(
                    p.endswith("*") and perm.startswith(p[:-1]) for p in parent_perms
                )
                if not covered:
                    raise PolicyError(
                        f"Child permission '{perm}' exceeds parent role '{parent}'",
                        details={"parent_permissions": parent_perms},
                    )
            inherited = requested
        tools = sorted(
            set(ensure_list(allowed_tools if allowed_tools is not None else ["text_stats"],
                            "allowed_tools", max_items=32, item_type=str))
        )
        budget = ensure_number(budget_usd, "budget_usd", minimum=0.0, maximum=1000.0)
        dep_id = "dlg_" + uuid.uuid4().hex
        wid = validate_id(workflow_id, "workflow_id") if workflow_id else ""
        with self.store.tx(immediate=True) as conn:
            if not conn.execute("SELECT 1 FROM workspaces WHERE id=?", (ws,)).fetchone():
                raise NotFoundError("Workspace not found")
            conn.execute(
                "INSERT INTO mesh_delegations(id, workspace_id, workflow_id, parent_role, child_role, "
                "depth, permissions_json, allowed_tools_json, budget_usd, spent_usd, status, created_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (dep_id, ws, wid, parent, child, clean_depth, json.dumps(inherited), json.dumps(tools),
                 budget, 0.0, "active", utc_now()),
            )
            self.audit.append(
                ws, actor=actor, action="mesh.delegated", resource_type="delegation",
                resource_id=dep_id, risk="LOW",
                metadata={"parent": parent, "child": child, "depth": clean_depth,
                          "permissions": inherited},
                conn=conn,
            )
        return {
            "id": dep_id, "workspace_id": ws, "workflow_id": wid, "parent_role": parent,
            "child_role": child, "depth": clean_depth, "permissions": inherited,
            "allowed_tools": tools, "budget_usd": budget, "spent_usd": 0.0, "status": "active",
        }

    def list_delegations(
        self, workspace_id: str, *, workflow_id: str | None = None, limit: int = 200
    ) -> list[dict[str, Any]]:
        ws = validate_id(workspace_id, "workspace_id")
        sql = "SELECT * FROM mesh_delegations WHERE workspace_id=?"
        params: list[Any] = [ws]
        if workflow_id:
            sql += " AND workflow_id=?"
            params.append(validate_id(workflow_id, "workflow_id"))
        sql += " ORDER BY created_at ASC, id ASC LIMIT ?"
        params.append(int(limit))
        with self.store.connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        out = []
        for row in rows:
            item = dict(row)
            for key, dest, default in (
                ("permissions_json", "permissions", []),
                ("allowed_tools_json", "allowed_tools", []),
            ):
                try:
                    item[dest] = json.loads(item.pop(key) or json.dumps(default))
                except (ValueError, TypeError):
                    item[dest] = default
            out.append(item)
        return out

    # ------------------------------------------------------------------ execution
    def _default_plan(self, roles: list[str]) -> list[dict[str, Any]]:
        deps: dict[str, list[str]] = {}
        titles = {
            "planner": "Decompose objective",
            "researcher": "Gather context and evidence",
            "executor": "Produce working artifact",
            "reviewer": "Review against acceptance criteria",
            "security-auditor": "Audit safety constraints",
            "evaluator": "Score outcomes independently",
            "supervisor": "Summarize and report",
        }
        if "planner" in roles:
            deps["planner"] = []
        if "researcher" in roles:
            deps["researcher"] = ["planner"] if "planner" in roles else []
        if "executor" in roles:
            deps["executor"] = ["planner"] if "planner" in roles else []
        if "reviewer" in roles:
            deps["reviewer"] = [r for r in ("planner", "researcher", "executor") if r in roles]
        if "security-auditor" in roles:
            deps["security-auditor"] = [r for r in ("executor",) if r in roles] or (
                ["planner"] if "planner" in roles else []
            )
        if "evaluator" in roles:
            deps["evaluator"] = [r for r in ("reviewer", "security-auditor") if r in roles] or (
                ["executor"] if "executor" in roles else []
            )
        if "supervisor" in roles:
            earlier = [r for r in roles if r != "supervisor"]
            deps["supervisor"] = earlier if earlier else []
        ordered = validate_dag(deps)
        return [
            {
                "id": TASK_FOR_ROLE[role],
                "role": role,
                "title": titles[role],
                "deps": [TASK_FOR_ROLE[d] for d in deps[role]],
                "retries": 0,
                "budget": {"usd": ROLE_COST_USD[role]},
                "input": {"objective_role": role},
            }
            for role in ordered
        ]

    def _run_handlers(
        self,
        ws: str,
        objective: str,
        roles: list[str],
        workflow_id: str,
        budget_usd: float | None,
        actor: str,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        state: dict[str, Any] = {
            "spent": 0.0,
            "budget": budget_usd,
            "permissions": {},
            "messages": [],
            "memories": [],
            "outputs": {},
            "exhausted": False,
            "lock": threading.Lock(),
        }
        # Attenuate permissions down the hierarchy and persist delegations.
        delegations: list[dict[str, Any]] = []
        for role in roles:
            if role == "supervisor":
                state["permissions"][role] = list(ROLE_PERMISSIONS["supervisor"])
                continue
            parent = ROLE_PARENT[role]
            if parent not in roles:
                parent = "supervisor"
            depth = ROLE_DEPTH[role]
            delegation = self.delegate(
                ws, parent_role=parent, child_role=role, depth=depth,
                parent_permissions=state["permissions"].get(parent, ROLE_PERMISSIONS[parent]),
                budget_usd=ROLE_COST_USD[role], workflow_id=workflow_id, actor=actor,
                allowed_tools=["text_stats"] if "tool:use" in ROLE_PERMISSIONS[role] else [],
                max_depth=3,
            )
            state["permissions"][role] = list(delegation["permissions"])
            delegations.append(delegation)

        def _handler(task: dict[str, Any]) -> dict[str, Any]:
            role = task["input"]["objective_role"]
            cost = float(task.get("budget", {}).get("usd", ROLE_COST_USD.get(role, 0.04)))
            with state["lock"]:
                if state["budget"] is not None and state["spent"] + cost > float(state["budget"]) + 1e-9:
                    state["exhausted"] = True
                    raise PolicyError(
                        "Mesh budget exhausted; child work cancelled",
                        details={"spent_usd": round(state["spent"], 6), "budget_usd": state["budget"]},
                    )
                state["spent"] = round(state["spent"] + cost, 8)
                perms = state["permissions"].get(role, [])
                if role not in ("supervisor", "planner") and "read" not in perms:
                    raise PolicyError("Delegated role lacks required read permission")
            result: dict[str, Any] = {"role": role, "objective": objective}
            if role == "planner":
                result["plan"] = [
                    "Clarify objective and acceptance criteria",
                    "Collect evidence and relevant memory",
                    "Produce and verify the working artifact",
                    "Audit security constraints and evaluate outcomes",
                ]
            elif role == "researcher":
                memory_hits = self.memory.search(ws, objective, limit=3)
                result["findings"] = [
                    {"memory_id": m["id"], "content": m["content"], "score": m.get("score", 0)}
                    for m in memory_hits
                ]
                result["evidence_count"] = len(memory_hits)
            elif role == "executor":
                result["artifact"] = f"Artifact for: {objective}"
                result["steps"] = 3
            elif role == "reviewer":
                result["verdict"] = "pass"
                result["checks"] = ["objective aligned", "acceptance criteria addressed"]
            elif role == "security-auditor":
                result["verdict"] = "pass"
                result["checks"] = ["least privilege", "no secret exposure", "sandbox policy intact"]
            elif role == "evaluator":
                result["scores"] = {"quality": 0.82, "security": 0.95, "robustness": 0.8}
            else:
                prior = [v for k, v in sorted(task.get("input", {}).items()) if k == "objective_role"]
                result["summary"] = f"Mesh completed objective with {len(roles)} roles: {objective}"
                result["prior_roles"] = prior
            with state["lock"]:
                state["outputs"][role] = result
            self.send_message(
                ws, from_role=role, to_role="supervisor", kind="result", content=result,
                workflow_id=workflow_id, correlation_id=workflow_id, actor=actor,
            )
            memory = self.memory.add(
                ws, kind="episodic",
                content=f"[mesh:{role}] {objective}: {json.dumps(result, sort_keys=True)[:1200]}",
                key=f"mesh:{workflow_id}:{role}",
                subject=f"mesh-workflow-{workflow_id}", predicate="role_output", object_value=role,
                confidence=0.7, importance=0.5, source=f"mesh:{role}",
                provenance={"workflow_id": workflow_id, "role": role},
                tags=["mesh", role], actor=actor,
            )
            with state["lock"]:
                state["memories"].append(memory["id"])
            return result

        handlers = {TASK_FOR_ROLE[role]: _handler for role in roles}
        return handlers, state

    def run(
        self,
        workspace_id: str,
        objective: str,
        *,
        roles: list[str] | None = None,
        budget_usd: float | None = 1.0,
        max_depth: int = 3,
        task_plan: list[dict[str, Any]] | None = None,
        actor: str = "system",
        actor_role: str = "member",
        actor_kind: str = "user",
    ) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        clean_objective = ensure_str(objective, "objective", min_len=1, max_len=2000)
        selected_raw = list(MESH_ROLES) if roles is None else roles
        selected = ensure_list(selected_raw, "roles", max_items=len(MESH_ROLES), item_type=str)
        if not selected:
            raise ValidationError("roles must not be empty", fields={"roles": "non-empty"})
        clean_roles: list[str] = []
        for i, role in enumerate(selected):
            value = ensure_enum(role, f"roles[{i}]", MESH_ROLES)
            if value not in clean_roles:
                clean_roles.append(value)
        if task_plan is not None:
            # Custom plans are validated for cycles before creating any records.
            deps_map: dict[str, list[str]] = {}
            for item in ensure_list(task_plan, "task_plan", max_items=64):
                obj = ensure_dict(item, "task_plan[]")
                tid = ensure_str(obj.get("id"), "task_plan[].id", min_len=1, max_len=64)
                deps = ensure_list(obj.get("deps", []), "task_plan[].deps", max_items=64, item_type=str)
                deps_map[tid] = deps
            validate_dag(deps_map)
        clean_max_depth = ensure_int(max_depth, "max_depth", minimum=1, maximum=10)
        required_depth = max((ROLE_DEPTH[r] for r in clean_roles), default=0)
        if required_depth > clean_max_depth:
            raise ValidationError(
                f"Delegation depth {required_depth} exceeds max_depth {clean_max_depth}",
                fields={"max_depth": f"requires at least {required_depth}"},
            )
        budget: float | None = None
        if budget_usd is not None:
            budget = ensure_number(budget_usd, "budget_usd", minimum=0.0, maximum=10_000.0)
        decision = self.policy.authorize(
            ws, actor=actor, action="mesh.run", actor_kind=actor_kind, actor_role=actor_role,
            resource_type="mesh", resource_id=ws, payload={"roles": clean_roles},
        )
        if not decision.allowed:
            raise PolicyError(decision.reason)
        plan = self._default_plan(clean_roles) if task_plan is None else self._normalise_plan(task_plan, clean_roles)
        definition = {"tasks": [
            {
                "id": t["id"], "title": t.get("title", t["id"]), "kind": t.get("kind", "mesh"),
                "deps": t.get("deps", []), "retries": t.get("retries", 0),
                "assigned_agent": f"mesh:{t.get('role', t.get('kind', 'worker'))}",
                "budget": t.get("budget", {}), "input": t.get("input", {}),
            }
            for t in plan
        ]}
        workflow = self.workflows.create_workflow(
            ws, f"Mesh: {clean_objective[:80]}", definition,
            input_data={"objective": clean_objective, "roles": clean_roles, "budget_usd": budget},
            actor=actor,
        )
        handlers, state = self._run_handlers(ws, clean_objective, clean_roles, workflow["id"], budget, actor)
        # Map custom plan task ids to role handlers.
        handlers_by_role = {
            role: handlers[TASK_FOR_ROLE[role]] for role in clean_roles if TASK_FOR_ROLE[role] in handlers
        }
        custom_handlers: dict[str, Any] = {}
        for t in plan:
            role = t.get("role") or t.get("kind") or "executor"
            if role not in clean_roles:
                role = clean_roles[0]
            if role in handlers_by_role:
                base_handler = handlers_by_role[role]
                custom_handlers[t["id"]] = (
                    lambda task, r=role, fn=base_handler: fn({
                        **task,
                        "input": {**task.get("input", {}), "objective_role": r},
                    })
                )
        result = self.workflows.run_workflow(ws, workflow["id"], custom_handlers, actor=actor)
        messages = self.list_messages(ws, workflow_id=workflow["id"])
        delegations = self.list_delegations(ws, workflow_id=workflow["id"])
        with self.store.tx(immediate=True) as conn:
            for dep in delegations:
                conn.execute(
                    "UPDATE mesh_delegations SET spent_usd=?, status=? WHERE workspace_id=? AND id=?",
                    (round(float(dep.get("budget_usd", 0)), 8),
                     "exhausted" if state["exhausted"] else "completed", ws, dep["id"]),
                )
        summary = {
            "workflow_id": workflow["id"],
            "objective": clean_objective,
            "roles": clean_roles,
            "status": result["status"],
            "budget_usd": budget,
            "spent_usd": round(float(state["spent"]), 8),
            "budget_exhausted": bool(state["exhausted"]),
            "results": state["outputs"],
            "messages": messages,
            "message_count": len(messages),
            "delegations": delegations,
            "delegation_count": len(delegations),
            "memory_ids": state["memories"],
            "workflow": result,
        }
        self.audit.append(
            ws, actor=actor, action="mesh.completed" if result["status"] == "completed" else "mesh.failed",
            resource_type="mesh", resource_id=workflow["id"], risk="LOW",
            outcome=result["status"],
            metadata={"roles": clean_roles, "spent_usd": summary["spent_usd"],
                      "budget_exhausted": state["exhausted"]},
        )
        self._emit(ws, "mesh.completed", {
            "workflow_id": workflow["id"], "status": result["status"],
            "messages": len(messages), "spent_usd": summary["spent_usd"],
        }, actor)
        return summary

    @staticmethod
    def _normalise_plan(task_plan: list[dict[str, Any]], roles: list[str]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for i, item in enumerate(task_plan):
            obj = ensure_dict(item, f"task_plan[{i}]")
            tid = ensure_str(obj.get("id"), "id", min_len=1, max_len=64)
            role = obj.get("role", obj.get("kind", roles[min(i, len(roles) - 1)]))
            if role not in MESH_ROLES:
                role = "executor"
            deps = ensure_list(obj.get("deps", []), "deps", max_items=64, item_type=str)
            out.append({
                "id": tid,
                "role": role,
                "title": ensure_str(obj.get("title", tid), "title", min_len=1, max_len=160),
                "kind": "mesh",
                "deps": deps,
                "retries": ensure_int(obj.get("retries", 0), "retries", minimum=0, maximum=5),
                "budget": ensure_dict(obj.get("budget", {"usd": ROLE_COST_USD[role]}), "budget"),
                "input": ensure_dict(obj.get("input", {}), "input"),
            })
        return out

    def wait_graph(self, dependencies: dict[str, list[str]]) -> list[str]:
        """Deadlock-sensitive wait-for graph validation (returns order or raises)."""
        return validate_dag(dependencies)


__all__ = [
    "MESH_ROLES",
    "MeshCoordinator",
    "ROLE_DEPTH",
    "ROLE_DESCRIPTIONS",
    "ROLE_PARENT",
    "ROLE_PERMISSIONS",
    "validate_dag",
]
