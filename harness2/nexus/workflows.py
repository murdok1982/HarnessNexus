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

"""DAG workflow engine, persistent task manager and execution registry.

Workflows are validated acyclic graphs stored in SQLite. Tasks execute in
dependency order (parallel ready waves are supported), with bounded retries,
cooperative cancellation and per-task execution records. All state transitions
are workspace-scoped and emit events + audit entries.
"""

from __future__ import annotations

import json
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Callable

from .audit import AuditLedger
from .config import NexusConfig
from .errors import ConflictError, NotFoundError, ValidationError
from .events import EventBus
from .storage import Store, utc_now
from .validation import (
    ensure_dict,
    ensure_enum,
    ensure_int,
    ensure_list,
    ensure_str,
    validate_id,
)

TASK_STATUSES = ("pending", "running", "done", "failed", "cancelled")
WORKFLOW_STATUSES = ("pending", "running", "completed", "failed", "cancelled")
EXECUTION_STATUSES = ("running", "completed", "failed", "cancelled")

Handler = Callable[[dict[str, Any]], Any]


def _loads(raw: str | None, default: Any) -> Any:
    if raw in (None, ""):
        return default
    try:
        return json.loads(raw)
    except (ValueError, TypeError):
        return default


def validate_task_definition(raw: Any, index: int) -> dict[str, Any]:
    obj = ensure_dict(raw, f"tasks[{index}]")
    task_id = obj.get("id", f"t{index + 1}")
    if not isinstance(task_id, str):
        raise ValidationError(
            "Task id must be a string", fields={f"tasks[{index}].id": "must be string"}
        )
    tid = validate_id(task_id, f"tasks[{index}].id")
    title = ensure_str(
        obj.get("title", f"Task {tid}"), f"tasks[{index}].title", min_len=1, max_len=160
    )
    kind = ensure_str(obj.get("kind", "generic"), f"tasks[{index}].kind", max_len=64)
    deps_raw = obj.get("deps", [])
    deps_list = ensure_list(deps_raw, f"tasks[{index}].deps", max_items=100, item_type=str)
    deps = [validate_id(dep, f"tasks[{index}].deps[{j}]") for j, dep in enumerate(deps_list)]
    retries = ensure_int(obj.get("retries", 0), f"tasks[{index}].retries", minimum=0, maximum=5)
    assigned = obj.get("assigned_agent", "")
    assigned_agent = (
        validate_id(assigned, f"tasks[{index}].assigned_agent")
        if assigned not in (None, "")
        else ""
    )
    budget = ensure_dict(obj.get("budget", {}), f"tasks[{index}].budget")
    inputs = ensure_dict(obj.get("input", {}), f"tasks[{index}].input")
    return {
        "id": tid,
        "title": title,
        "kind": kind,
        "deps": deps,
        "retries": retries,
        "assigned_agent": assigned_agent,
        "budget": budget,
        "input": inputs,
    }


def validate_workflow_definition(definition: Any) -> list[dict[str, Any]]:
    obj = ensure_dict(definition, "definition")
    unknown = set(obj) - {"tasks", "version", "description", "metadata"}
    if unknown:
        raise ValidationError(
            "Unknown workflow definition fields",
            fields={k: "unknown field" for k in sorted(unknown)},
        )
    raw_tasks = obj.get("tasks", [])
    tasks_list = ensure_list(raw_tasks, "tasks", max_items=100)
    if not tasks_list:
        raise ValidationError("Workflow must contain at least one task", fields={"tasks": "non-empty"})
    tasks = [validate_task_definition(item, i) for i, item in enumerate(tasks_list)]
    ids = [t["id"] for t in tasks]
    if len(set(ids)) != len(ids):
        raise ValidationError("Duplicate task ids", fields={"tasks": "duplicate id"})
    known = set(ids)
    for task in tasks:
        for dep in task["deps"]:
            if dep not in known:
                raise ValidationError(
                    f"Unknown dependency {dep}", fields={"tasks": f"unknown dependency {dep}"}
                )
            if dep == task["id"]:
                raise ValidationError(
                    "Task cannot depend on itself", fields={"tasks": f"self dependency {dep}"}
                )
    topological_order(tasks)
    return tasks


def topological_order(tasks: list[dict[str, Any]]) -> list[str]:
    """Return deterministic dependency order or raise on a cycle."""
    by_id = {t["id"]: t for t in tasks}

    def _deps(task: dict[str, Any]) -> list[str]:
        raw = task.get("deps", task.get("dependencies", []))
        return [str(d) for d in (raw or [])]

    indegree = {t["id"]: len(set(_deps(t))) for t in tasks}
    dependents: dict[str, list[str]] = {t["id"]: [] for t in tasks}
    for task in tasks:
        for dep in sorted(set(_deps(task))):
            if dep not in by_id:
                raise ValidationError(
                    "Task depends on an unknown task", fields={"deps": dep}
                )
            dependents[dep].append(task["id"])
    ready = sorted([tid for tid, deg in indegree.items() if deg == 0])
    order: list[str] = []
    while ready:
        current = ready.pop(0)
        order.append(current)
        for nxt in sorted(dependents[current]):
            indegree[nxt] -= 1
            if indegree[nxt] == 0:
                ready.append(nxt)
                ready.sort()
    if len(order) != len(tasks):
        cycle_nodes = sorted(tid for tid, deg in indegree.items() if deg > 0)
        raise ValidationError(
            "Workflow definition contains a dependency cycle",
            fields={"tasks": "cycle: " + ", ".join(cycle_nodes)},
        )
    return order


class TaskManager:
    def __init__(
        self,
        store: Store,
        config: NexusConfig | None = None,
        audit: AuditLedger | None = None,
        events: EventBus | None = None,
    ):
        self.store = store
        self.config = config or store.config or NexusConfig.from_env()
        self.audit = audit or AuditLedger(store)
        self.events = events

    def _event(self, ws: str, event_type: str, payload: dict[str, Any]) -> None:
        if self.events is not None:
            try:
                self.events.publish(ws, event_type, payload, actor="workflow")
            except Exception:
                pass

    @staticmethod
    def _row_to_task(row: Any) -> dict[str, Any]:
        item = dict(row)
        for key, dest, default in (
            ("dependencies_json", "dependencies", []),
            ("budget_json", "budget", {}),
            ("input_json", "input", {}),
            ("output_json", "output", {}),
        ):
            item[dest] = _loads(item.pop(key, None), default)
        return item

    def create_task(
        self,
        workspace_id: str,
        title: str,
        *,
        kind: str = "generic",
        workflow_id: str | None = None,
        parent_id: str | None = None,
        dependencies: list[str] | None = None,
        assigned_agent: str = "",
        budget: dict[str, Any] | None = None,
        input_data: dict[str, Any] | None = None,
        retries: int = 0,
        task_id: str | None = None,
        status: str = "pending",
        actor: str = "system",
        conn: Any | None = None,
    ) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        clean_title = ensure_str(title, "title", min_len=1, max_len=160)
        clean_kind = ensure_str(kind, "kind", max_len=64)
        deps = []
        for i, dep in enumerate(dependencies or []):
            deps.append(validate_id(dep, f"dependencies[{i}]"))
        if len(set(deps)) != len(deps):
            raise ValidationError("Duplicate dependencies", fields={"dependencies": "duplicates"})
        clean_status = ensure_enum(status, "status", TASK_STATUSES)
        ensure_int(retries, "retries", minimum=0, maximum=5)
        clean_budget = ensure_dict(budget or {}, "budget")
        clean_input = ensure_dict(input_data or {}, "input")
        tid = validate_id(task_id, "task_id") if task_id else "tsk_" + uuid.uuid4().hex
        now = utc_now()

        def _run(tx: Any) -> dict[str, Any]:
            if workflow_id:
                wf = validate_id(workflow_id, "workflow_id")
                if not tx.execute(
                    "SELECT 1 FROM workflows WHERE workspace_id=? AND id=?", (ws, wf)
                ).fetchone():
                    raise NotFoundError("Workflow not found")
            wf_scope = workflow_id or ""
            if parent_id:
                pid = validate_id(parent_id, "parent_id")
                if not tx.execute(
                    "SELECT 1 FROM tasks WHERE workspace_id=? AND workflow_id=? AND id=?",
                    (ws, wf_scope, pid),
                ).fetchone():
                    raise NotFoundError("Parent task not found")
            for dep in deps:
                if not tx.execute(
                    "SELECT 1 FROM tasks WHERE workspace_id=? AND workflow_id=? AND id=?",
                    (ws, wf_scope, dep),
                ).fetchone():
                    raise NotFoundError("Dependency task not found")
            if deps and not workflow_id:
                # Detect cycles across manually created tasks in the workspace.
                rows = tx.execute(
                    "SELECT id, dependencies_json FROM tasks WHERE workspace_id=? AND workflow_id=''",
                    (ws,),
                ).fetchall()
                graph = {r["id"]: list(_loads(r["dependencies_json"], [])) for r in rows}
                graph[tid] = list(deps)
                self._check_cycle(graph, tid)
            tx.execute(
                "INSERT INTO tasks(id, workspace_id, workflow_id, parent_id, title, kind, status, "
                "assigned_agent, dependencies_json, budget_json, input_json, output_json, error, "
                "created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    tid,
                    ws,
                    workflow_id or "",
                    parent_id or "",
                    clean_title,
                    clean_kind,
                    clean_status,
                    assigned_agent or "",
                    json.dumps(deps),
                    json.dumps(clean_budget, sort_keys=True),
                    json.dumps(clean_input, sort_keys=True),
                    "{}",
                    "",
                    now,
                    now,
                ),
            )
            self.audit.append(
                ws,
                actor=actor,
                action="task.created",
                resource_type="task",
                resource_id=tid,
                risk="LOW",
                metadata={"workflow_id": workflow_id or "", "kind": clean_kind},
                conn=tx,
            )
            return {
                "id": tid,
                "workspace_id": ws,
                "workflow_id": workflow_id or "",
                "parent_id": parent_id or "",
                "title": clean_title,
                "kind": clean_kind,
                "status": clean_status,
                "assigned_agent": assigned_agent or "",
                "dependencies": deps,
                "budget": clean_budget,
                "input": clean_input,
                "output": {},
                "error": "",
                "created_at": now,
                "updated_at": now,
            }

        if conn is not None:
            task = _run(conn)
        else:
            with self.store.tx(immediate=True) as tx:
                task = _run(tx)
            self._event(
                ws, "task.created", {"task_id": tid, "workflow_id": task["workflow_id"]}
            )
        return task

    @staticmethod
    def _check_cycle(graph: dict[str, list[str]], start: str) -> None:
        visited: set[str] = set()
        stack: set[str] = set()

        def dfs(node: str) -> None:
            if node in stack:
                raise ValidationError(
                    "Task dependency cycle detected", fields={"dependencies": "cycle"}
                )
            if node in visited:
                return
            stack.add(node)
            for dep in graph.get(node, []):
                dfs(dep)
            stack.remove(node)
            visited.add(node)

        dfs(start)

    def get_task(
        self, workspace_id: str, task_id: str, *, workflow_id: str | None = None
    ) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        tid = validate_id(task_id, "task_id")
        sql = "SELECT * FROM tasks WHERE workspace_id=? AND id=?"
        params: list[Any] = [ws, tid]
        if workflow_id is not None:
            sql += " AND workflow_id=?"
            params.append(workflow_id or "")
        else:
            sql += " ORDER BY created_at DESC, workflow_id ASC LIMIT 1"
        with self.store.connect() as conn:
            row = conn.execute(sql, params).fetchone()
        if not row:
            raise NotFoundError("Task not found")
        return self._row_to_task(row)

    def list_tasks(
        self,
        workspace_id: str,
        *,
        workflow_id: str | None = None,
        parent_id: str | None = None,
        status: str | None = None,
        limit: int = 200,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        ws = validate_id(workspace_id, "workspace_id")
        clauses = ["workspace_id=?"]
        params: list[Any] = [ws]
        if workflow_id:
            clauses.append("workflow_id=?")
            params.append(validate_id(workflow_id, "workflow_id"))
        if parent_id:
            clauses.append("parent_id=?")
            params.append(validate_id(parent_id, "parent_id"))
        if status:
            clauses.append("status=?")
            params.append(ensure_enum(status, "status", TASK_STATUSES))
        params.extend([int(limit), int(offset)])
        with self.store.connect() as conn:
            rows = conn.execute(  # nosec NEX-SEC-009: parameterized query, static column fragments
                f"SELECT * FROM tasks WHERE {' AND '.join(clauses)} ORDER BY created_at, id LIMIT ? OFFSET ?",
                params,
            ).fetchall()
        return [self._row_to_task(r) for r in rows]

    def update_task(
        self,
        workspace_id: str,
        task_id: str,
        *,
        workflow_id: str | None = None,
        status: str | None = None,
        output: Any = None,
        error: str | None = None,
        actor: str = "system",
        conn: Any | None = None,
    ) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        tid = validate_id(task_id, "task_id")
        clean_status = ensure_enum(status, "status", TASK_STATUSES) if status else None
        now = utc_now()

        def _run(tx: Any) -> dict[str, Any]:
            sql = "SELECT * FROM tasks WHERE workspace_id=? AND id=?"
            qparams: list[Any] = [ws, tid]
            if workflow_id is not None:
                sql += " AND workflow_id=?"
                qparams.append(workflow_id or "")
            else:
                sql += " ORDER BY created_at DESC, workflow_id ASC LIMIT 1"
            row = tx.execute(sql, qparams).fetchone()
            if not row:
                raise NotFoundError("Task not found")
            sets = ["updated_at=?"]
            params: list[Any] = [now]
            if clean_status:
                sets.append("status=?")
                params.append(clean_status)
            if output is not None:
                sets.append("output_json=?")
                params.append(json.dumps(output, sort_keys=True, ensure_ascii=False, default=str))
            if error is not None:
                sets.append("error=?")
                params.append(str(error)[:2000])
            params.extend([ws, row["workflow_id"], tid])
            tx.execute(f"UPDATE tasks SET {', '.join(sets)} WHERE workspace_id=? AND workflow_id=? AND id=?", params)  # nosec NEX-SEC-009: parameterized query, static column fragments
            self.audit.append(
                ws,
                actor=actor,
                action="task.updated",
                resource_type="task",
                resource_id=tid,
                risk="LOW",
                metadata={"status": clean_status or row["status"]},
                conn=tx,
            )
            return dict(tx.execute(
                "SELECT * FROM tasks WHERE workspace_id=? AND workflow_id=? AND id=?",
                (ws, row["workflow_id"], tid),
            ).fetchone())

        if conn is not None:
            updated = _run(conn)
        else:
            with self.store.tx(immediate=True) as tx:
                updated = _run(tx)
            self._event(
                ws,
                f"task.{updated['status']}" if updated["status"] != "running" else "task.running",
                {"task_id": tid, "status": updated["status"], "workflow_id": updated["workflow_id"]},
            )
        return self._row_to_task(updated)

    def cancel_task(
        self,
        workspace_id: str,
        task_id: str,
        *,
        workflow_id: str | None = None,
        actor: str = "system",
    ) -> dict[str, Any]:
        task = self.get_task(workspace_id, task_id, workflow_id=workflow_id)
        if task["status"] in ("done", "failed", "cancelled"):
            return task
        return self.update_task(
            workspace_id, task_id, workflow_id=task["workflow_id"], status="cancelled", actor=actor
        )


class ExecutionRegistry:
    def __init__(
        self,
        store: Store,
        config: NexusConfig | None = None,
        audit: AuditLedger | None = None,
        events: EventBus | None = None,
    ):
        self.store = store
        self.config = config or store.config or NexusConfig.from_env()
        self.audit = audit or AuditLedger(store)
        self.events = events
        self._started: dict[str, float] = {}
        self._lock = threading.Lock()

    def start(
        self,
        workspace_id: str,
        kind: str,
        *,
        agent_id: str = "",
        workflow_id: str = "",
        objective: str = "",
        input_data: dict[str, Any] | None = None,
        trace_id: str = "",
        actor: str = "system",
    ) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        clean_kind = ensure_str(kind, "kind", min_len=1, max_len=64)
        clean_objective = ensure_str(
            objective, "objective", max_len=500, allow_empty=True
        ) if objective else ""
        clean_input = ensure_dict(input_data or {}, "input")
        exec_id = "exe_" + uuid.uuid4().hex
        now = utc_now()
        with self.store.tx(immediate=True) as conn:
            conn.execute(
                "INSERT INTO executions(id, workspace_id, kind, agent_id, workflow_id, status, "
                "objective, input_json, output_json, error, cost_usd, latency_ms, tokens_in, "
                "tokens_out, trace_id, created_at, started_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    exec_id,
                    ws,
                    clean_kind,
                    agent_id or "",
                    workflow_id or "",
                    "running",
                    clean_objective,
                    json.dumps(clean_input, sort_keys=True, ensure_ascii=False, default=str),
                    "{}",
                    "",
                    0.0,
                    0.0,
                    0,
                    0,
                    trace_id or "",
                    now,
                    now,
                ),
            )
            self.audit.append(
                ws,
                actor=actor,
                action="execution.started",
                resource_type="execution",
                resource_id=exec_id,
                risk="LOW",
                metadata={"kind": clean_kind, "agent_id": agent_id or ""},
                conn=conn,
            )
        with self._lock:
            self._started[exec_id] = time.monotonic()
        if self.events is not None:
            try:
                self.events.publish(
                    ws,
                    "execution.started",
                    {"execution_id": exec_id, "kind": clean_kind},
                    actor="execution",
                )
            except Exception:
                pass
        return self.get(ws, exec_id)

    def finish(
        self,
        workspace_id: str,
        execution_id: str,
        *,
        status: str = "completed",
        output: Any = None,
        error: str = "",
        cost_usd: float = 0.0,
        latency_ms: float | None = None,
        tokens_in: int = 0,
        tokens_out: int = 0,
        actor: str = "system",
    ) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        eid = validate_id(execution_id, "execution_id")
        clean_status = ensure_enum(status, "status", EXECUTION_STATUSES)
        if clean_status == "running":
            raise ValidationError("Finish status cannot be running")
        with self._lock:
            started_mono = self._started.pop(eid, None)
        if latency_ms is None:
            latency_ms = (
                round((time.monotonic() - started_mono) * 1000, 2) if started_mono is not None else 0.0
            )
        latency_ms = max(0.0, float(latency_ms))
        cost_usd = max(0.0, float(cost_usd))
        tokens_in = max(0, int(tokens_in))
        tokens_out = max(0, int(tokens_out))
        with self.store.tx(immediate=True) as conn:
            if not conn.execute(
                "SELECT 1 FROM executions WHERE workspace_id=? AND id=?", (ws, eid)
            ).fetchone():
                raise NotFoundError("Execution not found")
            conn.execute(
                "UPDATE executions SET status=?, output_json=?, error=?, cost_usd=?, latency_ms=?, "
                "tokens_in=?, tokens_out=?, finished_at=? WHERE workspace_id=? AND id=?",
                (
                    clean_status,
                    json.dumps(output if output is not None else {}, sort_keys=True, ensure_ascii=False, default=str),
                    str(error)[:2000],
                    cost_usd,
                    latency_ms,
                    tokens_in,
                    tokens_out,
                    utc_now(),
                    ws,
                    eid,
                ),
            )
            self.audit.append(
                ws,
                actor=actor,
                action="execution.finished",
                resource_type="execution",
                resource_id=eid,
                risk="LOW",
                outcome=clean_status,
                metadata={"cost_usd": cost_usd, "latency_ms": latency_ms},
                conn=conn,
            )
        if self.events is not None:
            try:
                self.events.publish(
                    ws,
                    "execution.finished",
                    {"execution_id": eid, "status": clean_status},
                    actor="execution",
                )
            except Exception:
                pass
        return self.get(ws, eid)

    @staticmethod
    def _parse(row: Any) -> dict[str, Any]:
        item = dict(row)
        for key, dest in (("input_json", "input"), ("output_json", "output")):
            item[dest] = _loads(item.pop(key, None), {})
        return item

    def get(self, workspace_id: str, execution_id: str) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        eid = validate_id(execution_id, "execution_id")
        with self.store.connect() as conn:
            row = conn.execute(
                "SELECT * FROM executions WHERE workspace_id=? AND id=?", (ws, eid)
            ).fetchone()
        if not row:
            raise NotFoundError("Execution not found")
        return self._parse(row)

    def list(
        self,
        workspace_id: str,
        *,
        kind: str | None = None,
        status: str | None = None,
        workflow_id: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        ws = validate_id(workspace_id, "workspace_id")
        clauses = ["workspace_id=?"]
        params: list[Any] = [ws]
        if kind:
            clauses.append("kind=?")
            params.append(ensure_str(kind, "kind", max_len=64))
        if status:
            clauses.append("status=?")
            params.append(ensure_enum(status, "status", EXECUTION_STATUSES))
        if workflow_id:
            clauses.append("workflow_id=?")
            params.append(validate_id(workflow_id, "workflow_id"))
        params.extend([int(limit), int(offset)])
        with self.store.connect() as conn:
            rows = conn.execute(  # nosec NEX-SEC-009: parameterized query, static column fragments
                f"SELECT * FROM executions WHERE {' AND '.join(clauses)} "
                "ORDER BY created_at DESC LIMIT ? OFFSET ?",
                params,
            ).fetchall()
        return [self._parse(r) for r in rows]


class WorkflowEngine:
    def __init__(
        self,
        store: Store,
        config: NexusConfig | None = None,
        audit: AuditLedger | None = None,
        events: EventBus | None = None,
        executions: ExecutionRegistry | None = None,
        tasks: TaskManager | None = None,
    ):
        self.store = store
        self.config = config or store.config or NexusConfig.from_env()
        self.audit = audit or AuditLedger(store)
        self.events = events
        self.executions = executions or ExecutionRegistry(store, self.config, self.audit, events)
        self.tasks = tasks or TaskManager(store, self.config, self.audit, events)
        self._cancelled: set[str] = set()
        self._lock = threading.RLock()

    @staticmethod
    def _parse_workflow(row: Any, tasks: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        item = dict(row)
        for key, dest in (
            ("definition_json", "definition"),
            ("input_json", "input"),
            ("output_json", "output"),
        ):
            item[dest] = _loads(item.pop(key, None), {})
        if tasks is not None:
            item["tasks"] = tasks
        return item

    def create_workflow(
        self,
        workspace_id: str,
        name: str,
        definition: dict[str, Any],
        *,
        actor: str = "system",
        input_data: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        clean_name = ensure_str(name, "name", min_len=1, max_len=100)
        task_defs = validate_workflow_definition(definition)
        clean_input = ensure_dict(input_data or {}, "input")
        workflow_id = "wf_" + uuid.uuid4().hex
        now = utc_now()
        normalized_definition = {"tasks": task_defs}
        with self.store.tx(immediate=True) as conn:
            if not conn.execute(
                "SELECT 1 FROM workspaces WHERE id=?", (ws,)
            ).fetchone():
                raise NotFoundError("Workspace not found")
            conn.execute(
                "INSERT INTO workflows(id, workspace_id, name, definition_json, status, "
                "input_json, output_json, error, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
                (
                    workflow_id,
                    ws,
                    clean_name,
                    json.dumps(normalized_definition, sort_keys=True),
                    "pending",
                    json.dumps(clean_input, sort_keys=True),
                    "{}",
                    "",
                    now,
                ),
            )
            self.audit.append(
                ws,
                actor=actor,
                action="workflow.created",
                resource_type="workflow",
                resource_id=workflow_id,
                risk="LOW",
                metadata={"name": clean_name, "tasks": len(task_defs)},
                conn=conn,
            )
            created_ids: list[str] = []
            by_id = {t["id"]: t for t in task_defs}
            ordered_defs = [by_id[tid] for tid in topological_order(task_defs)]
            for task_def in ordered_defs:
                created = self.tasks.create_task(
                    ws,
                    task_def["title"],
                    kind=task_def["kind"],
                    workflow_id=workflow_id,
                    dependencies=task_def["deps"],
                    assigned_agent=task_def["assigned_agent"],
                    budget=task_def["budget"],
                    input_data=task_def["input"],
                    retries=task_def["retries"],
                    task_id=task_def["id"],
                    actor=actor,
                    conn=conn,
                )
                created_ids.append(created["id"])
        if self.events is not None:
            try:
                self.events.publish(
                    ws,
                    "workflow.created",
                    {"workflow_id": workflow_id, "name": clean_name},
                    actor=actor,
                )
            except Exception:
                pass
            for created_id in created_ids:
                try:
                    self.events.publish(
                        ws,
                        "task.created",
                        {"task_id": created_id, "workflow_id": workflow_id},
                        actor="workflow",
                    )
                except Exception:
                    pass
        return self.get_workflow(ws, workflow_id)

    def get_workflow(
        self, workspace_id: str, workflow_id: str, *, include_tasks: bool = True
    ) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        wid = validate_id(workflow_id, "workflow_id")
        with self.store.connect() as conn:
            row = conn.execute(
                "SELECT * FROM workflows WHERE workspace_id=? AND id=?", (ws, wid)
            ).fetchone()
        if not row:
            raise NotFoundError("Workflow not found")
        tasks = self.tasks.list_tasks(ws, workflow_id=wid, limit=500) if include_tasks else None
        return self._parse_workflow(row, tasks)

    def list_workflows(
        self, workspace_id: str, *, status: str | None = None, limit: int = 50, offset: int = 0
    ) -> list[dict[str, Any]]:
        ws = validate_id(workspace_id, "workspace_id")
        clauses = ["workspace_id=?"]
        params: list[Any] = [ws]
        if status:
            clauses.append("status=?")
            params.append(ensure_enum(status, "status", WORKFLOW_STATUSES))
        params.extend([int(limit), int(offset)])
        with self.store.connect() as conn:
            rows = conn.execute(  # nosec NEX-SEC-009: parameterized query, static column fragments
                f"SELECT * FROM workflows WHERE {' AND '.join(clauses)} "
                "ORDER BY created_at DESC LIMIT ? OFFSET ?",
                params,
            ).fetchall()
        return [self._parse_workflow(r) for r in rows]

    def cancel_workflow(
        self, workspace_id: str, workflow_id: str, *, actor: str = "system"
    ) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        wid = validate_id(workflow_id, "workflow_id")
        with self._lock:
            self._cancelled.add(wid)
        now = utc_now()
        with self.store.tx(immediate=True) as conn:
            row = conn.execute(
                "SELECT * FROM workflows WHERE workspace_id=? AND id=?", (ws, wid)
            ).fetchone()
            if not row:
                raise NotFoundError("Workflow not found")
            if row["status"] in ("completed", "failed"):
                return self.get_workflow(ws, wid)
            conn.execute(
                "UPDATE workflows SET status='cancelled', error='Cancelled by actor', finished_at=? "
                "WHERE workspace_id=? AND id=?",
                (now, ws, wid),
            )
            conn.execute(
                "UPDATE tasks SET status='cancelled', updated_at=? "
                "WHERE workspace_id=? AND workflow_id=? AND status IN ('pending','running')",
                (now, ws, wid),
            )
            self.audit.append(
                ws,
                actor=actor,
                action="workflow.cancelled",
                resource_type="workflow",
                resource_id=wid,
                risk="LOW",
                outcome="cancelled",
                conn=conn,
            )
        if self.events is not None:
            try:
                self.events.publish(
                    ws, "workflow.cancelled", {"workflow_id": wid}, actor=actor
                )
            except Exception:
                pass
        return self.get_workflow(ws, wid)

    def run_workflow(
        self,
        workspace_id: str,
        workflow_id: str,
        handlers: dict[str, Handler] | Handler | None = None,
        *,
        actor: str = "system",
        max_workers: int = 4,
        parallel: bool = True,
    ) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        wid = validate_id(workflow_id, "workflow_id")
        with self._lock:
            if wid in self._cancelled:
                self._cancelled.discard(wid)
        workflow = self.get_workflow(ws, wid)
        if workflow["status"] == "cancelled":
            return workflow
        if workflow["status"] == "completed":
            return workflow
        if workflow["status"] == "running":
            raise ConflictError("Workflow is already running")
        task_list = workflow.get("tasks", [])
        by_id = {t["id"]: t for t in task_list}
        try:
            order = topological_order(task_list)
        except ValidationError:
            raise
        definition = workflow.get("definition") or {"tasks": task_list}
        retry_map = {
            t["id"]: int(t.get("retries", 0))
            for t in definition.get("tasks", [])
            if isinstance(t, dict) and "id" in t
        }
        exec_record = self.executions.start(
            ws,
            "workflow",
            workflow_id=wid,
            objective=workflow["name"],
            input_data=workflow.get("input", {}),
            actor=actor,
        )
        started_ts = utc_now()
        with self.store.tx(immediate=True) as conn:
            conn.execute(
                "UPDATE workflows SET status='running', started_at=?, error='' "
                "WHERE workspace_id=? AND id=?",
                (started_ts, ws, wid),
            )
            self.audit.append(
                ws,
                actor=actor,
                action="workflow.started",
                resource_type="workflow",
                resource_id=wid,
                risk="LOW",
                conn=conn,
            )
        if self.events is not None:
            try:
                self.events.publish(
                    ws, "workflow.started", {"workflow_id": wid}, actor=actor
                )
            except Exception:
                pass

        outcomes: dict[str, str] = {}
        outputs: dict[str, Any] = {}
        errors: dict[str, str] = {}

        def _is_cancelled() -> bool:
            if wid in self._cancelled:
                return True
            with self.store.connect() as conn:
                row = conn.execute(
                    "SELECT status FROM workflows WHERE workspace_id=? AND id=?", (ws, wid)
                ).fetchone()
            return bool(row and row["status"] == "cancelled")

        def _run_task(tid: str) -> tuple[str, Any, str]:
            task = self.tasks.get_task(ws, tid, workflow_id=wid)
            if _is_cancelled():
                return tid, None, "cancelled"
            deps = task.get("dependencies", [])
            for dep in deps:
                if outcomes.get(dep) != "done":
                    self.tasks.update_task(
                        ws,
                        tid,
                        workflow_id=wid,
                        status="cancelled",
                        error=f"Dependency {dep} did not complete",
                        actor=actor,
                    )
                    outcomes[tid] = "cancelled"
                    return tid, None, "cancelled"
            handler: Handler | None = None
            if callable(handlers):
                handler = handlers
            elif isinstance(handlers, dict):
                handler = handlers.get(tid) or handlers.get(task["kind"])
            attempts = retry_map.get(tid, int(task.get("retries", 0)) if isinstance(task.get("retries"), int) else 0) + 1
            last_error = ""
            self.tasks.update_task(ws, tid, workflow_id=wid, status="running", actor=actor)
            for attempt in range(1, attempts + 1):
                if _is_cancelled():
                    self.tasks.update_task(
                        ws, tid, workflow_id=wid, status="cancelled", error="Workflow cancelled", actor=actor
                    )
                    return tid, None, "cancelled"
                exec_item = self.executions.start(
                    ws,
                    f"task:{task['kind']}",
                    agent_id=task.get("assigned_agent", ""),
                    workflow_id=wid,
                    objective=task["title"],
                    input_data={**task.get("input", {}), "attempt": attempt},
                    actor=actor,
                )
                try:
                    if handler is None:
                        result: Any = {"echo": task.get("input", {})}
                    else:
                        result = handler({**task, "attempt": attempt, "workspace_id": ws})
                    self.executions.finish(
                        ws, exec_item["id"], status="completed", output={"result": result}, actor=actor
                    )
                    self.tasks.update_task(
                        ws, tid, workflow_id=wid, status="done", output=result, error="", actor=actor
                    )
                    outcomes[tid] = "done"
                    outputs[tid] = result
                    return tid, result, ""
                except Exception as exc:  # handler failure -> retry then fail task
                    last_error = f"{type(exc).__name__}: {exc}"
                    self.executions.finish(
                        ws, exec_item["id"], status="failed", error=last_error, actor=actor
                    )
                    if attempt >= attempts:
                        break
            self.tasks.update_task(
                ws, tid, workflow_id=wid, status="failed", error=last_error[:2000], actor=actor
            )
            outcomes[tid] = "failed"
            errors[tid] = last_error
            return tid, None, last_error

        if parallel and max_workers > 1:
            pending = list(order)
            completed: set[str] = set()
            while pending:
                if _is_cancelled():
                    for tid in pending:
                        self.tasks.update_task(
                            ws, tid, workflow_id=wid, status="cancelled", error="Workflow cancelled", actor=actor
                        )
                        outcomes[tid] = "cancelled"
                    break
                ready = [
                    tid
                    for tid in pending
                    if all(dep in completed for dep in by_id[tid].get("dependencies", []))
                ]
                if not ready:
                    break
                with ThreadPoolExecutor(max_workers=min(max_workers, len(ready))) as pool:
                    futures = {pool.submit(_run_task, tid): tid for tid in ready}
                    for future in as_completed(futures):
                        tid = futures[future]
                        try:
                            future.result()
                        except Exception as exc:  # defensive: mark task failed
                            outcomes[tid] = "failed"
                            errors[tid] = str(exc)
                        completed.add(tid)
                        pending.remove(tid)
        else:
            for tid in order:
                if _is_cancelled():
                    for rest in order:
                        if rest not in outcomes:
                            self.tasks.update_task(
                                ws,
                                rest,
                                workflow_id=wid,
                                status="cancelled",
                                error="Workflow cancelled",
                                actor=actor,
                            )
                            outcomes[rest] = "cancelled"
                    break
                _run_task(tid)

        with self._lock:
            was_cancelled = wid in self._cancelled or _is_cancelled()
        statuses = list(outcomes.values())
        if was_cancelled or "cancelled" in statuses:
            final_status = "cancelled"
        elif "failed" in statuses:
            final_status = "failed"
        else:
            final_status = "completed"
        finished_ts = utc_now()
        summary = {
            "tasks": {tid: {"status": outcomes.get(tid, "pending"), "output": outputs.get(tid)}
                      for tid in by_id},
            "errors": errors,
            "status": final_status,
        }
        error_text = "; ".join(f"{k}: {v}" for k, v in sorted(errors.items()))[:2000]
        with self.store.tx(immediate=True) as conn:
            conn.execute(
                "UPDATE workflows SET status=?, output_json=?, error=?, finished_at=? "
                "WHERE workspace_id=? AND id=?",
                (
                    final_status,
                    json.dumps(summary, sort_keys=True, ensure_ascii=False, default=str),
                    error_text,
                    finished_ts,
                    ws,
                    wid,
                ),
            )
            self.audit.append(
                ws,
                actor=actor,
                action="workflow.finished",
                resource_type="workflow",
                resource_id=wid,
                risk="LOW",
                outcome=final_status,
                metadata={"tasks": len(by_id)},
                conn=conn,
            )
        self.executions.finish(
            ws,
            exec_record["id"],
            status="completed" if final_status == "completed" else ("cancelled" if final_status == "cancelled" else "failed"),
            output=summary,
            error=error_text,
            actor=actor,
        )
        if self.events is not None:
            try:
                self.events.publish(
                    ws,
                    "workflow.finished",
                    {"workflow_id": wid, "status": final_status},
                    actor=actor,
                )
            except Exception:
                pass
        return self.get_workflow(ws, wid)


__all__ = [
    "ExecutionRegistry",
    "TaskManager",
    "WorkflowEngine",
    "TASK_STATUSES",
    "WORKFLOW_STATUSES",
    "EXECUTION_STATUSES",
    "topological_order",
    "validate_workflow_definition",
]
