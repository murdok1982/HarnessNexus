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

"""Command line interface for HARNESS NEXUS.

Runs fully local with the Python standard library: ``init`` bootstraps a
workspace and an owner with a generated password, ``serve`` starts the HTTP API
and Control Center, and the remaining commands operate on the same SQLite
database without a running server.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import sys
from dataclasses import replace
from pathlib import Path
from typing import Any

from . import __version__
from .config import NexusConfig
from .deploy import HybridDeployer, LocalDeployment
from .errors import NexusError, ValidationError
from .security.scanner import enforce_workbuddy_allowed
from .server import NexusApp, serve_http
from .storage import utc_now

COMMAND_GROUPS = (
    "init",
    "serve",
    "agent",
    "forge",
    "bench",
    "memory",
    "audit",
    "doctor",
    "sbom",
    "scan",
    "worker",
)


def _add_common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--home", default=argparse.SUPPRESS, help="Nexus home directory")
    parser.add_argument("--root", default=argparse.SUPPRESS, help="Repository root")
    parser.add_argument(
        "--workspace", default=argparse.SUPPRESS, help="Workspace id (defaults to first)"
    )
    parser.add_argument(
        "--actor", default=argparse.SUPPRESS, help="Actor user id for audit entries"
    )
    parser.add_argument(
        "--json", action="store_true", default=argparse.SUPPRESS, help="Emit JSON output"
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="harness-nexus",
        description="HARNESS NEXUS — Autonomous Agent Engineering & Evolution Platform",
    )
    parser.add_argument("--version", action="version", version=f"HARNESS NEXUS {__version__}")
    _add_common(parser)
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    p_init = sub.add_parser("init", help="Initialize a local workspace and owner")
    _add_common(p_init)
    p_init.add_argument("--workspace-name", default="Local Workspace")
    p_init.add_argument("--username", default="admin")
    p_init.add_argument("--display-name", default="Local Administrator")
    p_init.add_argument("--password", default=None, help="Explicit owner password (min 12 chars)")
    p_init.add_argument(
        "--password-env",
        default="HARNESS_NEXUS_ADMIN_PASSWORD",
        help="Environment variable holding the owner password",
    )
    p_init.add_argument(
        "--classification", default=None, choices=["public", "internal", "confidential", "secret"]
    )

    p_serve = sub.add_parser("serve", help="Run the local HTTP API and Control Center")
    _add_common(p_serve)
    p_serve.add_argument("--host", default=None)
    p_serve.add_argument("--port", type=int, default=None)

    p_agent = sub.add_parser("agent", help="Manage agents and harnesses")
    _add_common(p_agent)
    agent_sub = p_agent.add_subparsers(dest="agent_command", metavar="ACTION")
    p_agent_list = agent_sub.add_parser("list", help="List agents")
    _add_common(p_agent_list)
    p_agent_list.add_argument("--include-archived", action="store_true")
    p_agent_list.add_argument("--query", default=None)
    p_agent_list.add_argument("--limit", type=int, default=100)
    p_agent_get = agent_sub.add_parser("get", help="Show one agent")
    _add_common(p_agent_get)
    p_agent_get.add_argument("--agent-id", required=True)
    p_agent_create = agent_sub.add_parser("create", help="Create an agent")
    _add_common(p_agent_create)
    p_agent_create.add_argument("--name", required=True)
    p_agent_create.add_argument("--template", default="general")
    p_agent_create.add_argument("--description", default="")
    p_agent_create.add_argument("--config-json", default=None)
    p_agent_create.add_argument("--harness-json", default=None)
    p_agent_update = agent_sub.add_parser("update", help="Update an agent (new version)")
    _add_common(p_agent_update)
    p_agent_update.add_argument("--agent-id", required=True)
    p_agent_update.add_argument("--name", default=None)
    p_agent_update.add_argument("--description", default=None)
    p_agent_update.add_argument("--config-json", default=None)
    p_agent_update.add_argument("--harness-json", default=None)
    p_agent_update.add_argument("--message", default=None)
    p_agent_clone = agent_sub.add_parser("clone", help="Clone an agent")
    _add_common(p_agent_clone)
    p_agent_clone.add_argument("--agent-id", required=True)
    p_agent_clone.add_argument("--name", required=True)
    p_agent_delete = agent_sub.add_parser("delete", help="Archive an agent")
    _add_common(p_agent_delete)
    p_agent_delete.add_argument("--agent-id", required=True)
    p_agent_versions = agent_sub.add_parser("versions", help="List immutable versions")
    _add_common(p_agent_versions)
    p_agent_versions.add_argument("--agent-id", required=True)
    p_agent_rollback = agent_sub.add_parser("rollback", help="Rollback to a prior version")
    _add_common(p_agent_rollback)
    p_agent_rollback.add_argument("--agent-id", required=True)
    p_agent_rollback.add_argument("--version", type=int, required=True)
    p_agent_rollback.add_argument("--reason", default="")
    p_agent_export = agent_sub.add_parser("export", help="Export an agent as JSON")
    _add_common(p_agent_export)
    p_agent_export.add_argument("--agent-id", required=True)
    p_agent_export.add_argument("--output", default=None)
    p_agent_import = agent_sub.add_parser("import", help="Import an exported agent")
    _add_common(p_agent_import)
    p_agent_import.add_argument("--file", required=True)
    p_agent_validate = agent_sub.add_parser("validate", help="Validate harness for an agent")
    _add_common(p_agent_validate)
    p_agent_validate.add_argument("--agent-id", required=True)
    p_agent_validate.add_argument("--harness-json", default=None)

    p_forge = sub.add_parser("forge", help="Run a Recursive Forge experiment")
    _add_common(p_forge)
    p_forge.add_argument("--agent-id", required=True)
    p_forge.add_argument("--name", default="cli-forge")
    p_forge.add_argument("--mode", default="parallel", choices=["parallel", "sequential", "beam"])
    p_forge.add_argument("--k", type=int, default=2)
    p_forge.add_argument("--generations", type=int, default=1)
    p_forge.add_argument("--seed", type=int, default=0)
    p_forge.add_argument("--objectives-json", default=None)
    p_forge.add_argument("--constraints-json", default=None)
    p_forge.add_argument("--promote", default=None, help="Candidate label to promote after run")

    p_bench = sub.add_parser("bench", help="Run or compare local benchmarks")
    _add_common(p_bench)
    bench_sub = p_bench.add_subparsers(dest="bench_command", metavar="ACTION")
    p_bench_list = bench_sub.add_parser("list", help="List benchmarks")
    _add_common(p_bench_list)
    p_bench_run = bench_sub.add_parser("run", help="Run a benchmark")
    _add_common(p_bench_run)
    p_bench_run.add_argument("--agent-id", required=True)
    p_bench_run.add_argument("--benchmark", default="nexus-full")
    p_bench_run.add_argument("--seed", type=int, default=42)
    p_bench_run.add_argument("--workbuddy", action="store_true")
    p_bench_runs = bench_sub.add_parser("runs", help="List benchmark runs")
    _add_common(p_bench_runs)
    p_bench_runs.add_argument("--benchmark-id", default=None)
    p_bench_runs.add_argument("--limit", type=int, default=50)
    p_bench_report = bench_sub.add_parser("report", help="Render JSON + Markdown report")
    _add_common(p_bench_report)
    p_bench_report.add_argument("--run-id", required=True)
    p_bench_compare = bench_sub.add_parser("compare", help="Compare two benchmark runs")
    _add_common(p_bench_compare)
    p_bench_compare.add_argument("--baseline-run-id", required=True)
    p_bench_compare.add_argument("--candidate-run-id", required=True)
    p_bench_compare.add_argument("--tolerance", type=float, default=0.01)
    p_bench_workbuddy = bench_sub.add_parser(
        "workbuddy", help="Blocked unless explicitly opted in"
    )
    _add_common(p_bench_workbuddy)

    p_memory = sub.add_parser("memory", help="Manage Memory Intelligence")
    _add_common(p_memory)
    mem_sub = p_memory.add_subparsers(dest="memory_command", metavar="ACTION")
    p_mem_add = mem_sub.add_parser("add", help="Add a memory entry")
    _add_common(p_mem_add)
    p_mem_add.add_argument("--kind", required=True)
    p_mem_add.add_argument("--content", required=True)
    p_mem_add.add_argument("--key", default=None)
    p_mem_add.add_argument("--subject", default=None)
    p_mem_add.add_argument("--predicate", default=None)
    p_mem_add.add_argument("--object", dest="object_value", default=None)
    p_mem_add.add_argument("--confidence", type=float, default=0.7)
    p_mem_add.add_argument("--importance", type=float, default=0.5)
    p_mem_add.add_argument("--tags", default=None)
    p_mem_add.add_argument("--ttl-s", type=int, default=None)
    p_mem_list = mem_sub.add_parser("list", help="List memories")
    _add_common(p_mem_list)
    p_mem_list.add_argument("--kind", default=None)
    p_mem_list.add_argument("--status", default=None)
    p_mem_list.add_argument("--limit", type=int, default=50)
    p_mem_search = mem_sub.add_parser("search", help="Search memories")
    _add_common(p_mem_search)
    p_mem_search.add_argument("--query", required=True)
    p_mem_search.add_argument("--kind", default=None)
    p_mem_search.add_argument("--limit", type=int, default=10)
    p_mem_get = mem_sub.add_parser("get", help="Get one memory")
    _add_common(p_mem_get)
    p_mem_get.add_argument("--memory-id", required=True)
    p_mem_update = mem_sub.add_parser("update", help="Update a memory")
    _add_common(p_mem_update)
    p_mem_update.add_argument("--memory-id", required=True)
    p_mem_update.add_argument("--content", default=None)
    p_mem_update.add_argument("--confidence", type=float, default=None)
    p_mem_update.add_argument("--importance", type=float, default=None)
    p_mem_invalidate = mem_sub.add_parser("invalidate", help="Invalidate a memory")
    _add_common(p_mem_invalidate)
    p_mem_invalidate.add_argument("--memory-id", required=True)
    p_mem_invalidate.add_argument("--reason", default="")
    p_mem_forget = mem_sub.add_parser("forget", help="Delete a memory")
    _add_common(p_mem_forget)
    p_mem_forget.add_argument("--memory-id", required=True)
    p_mem_graph = mem_sub.add_parser("graph", help="Show memory knowledge graph")
    _add_common(p_mem_graph)
    p_mem_contra = mem_sub.add_parser("contradictions", help="List contradiction candidates")
    _add_common(p_mem_contra)
    p_mem_link = mem_sub.add_parser("link", help="Link two memories")
    _add_common(p_mem_link)
    p_mem_link.add_argument("--from-id", required=True)
    p_mem_link.add_argument("--to-id", required=True)
    p_mem_link.add_argument("--relation", default="related")
    p_mem_link.add_argument("--weight", type=float, default=1.0)
    p_mem_history = mem_sub.add_parser("history", help="Show memory version history")
    _add_common(p_mem_history)
    p_mem_history.add_argument("--memory-id", required=True)
    p_mem_neighbors = mem_sub.add_parser("neighbors", help="Show neighbors")
    _add_common(p_mem_neighbors)
    p_mem_neighbors.add_argument("--memory-id", required=True)
    p_mem_neighbors.add_argument("--depth", type=int, default=1)
    p_mem_resolve = mem_sub.add_parser("resolve", help="Resolve a contradiction")
    _add_common(p_mem_resolve)
    p_mem_resolve.add_argument("--memory-id", required=True)
    p_mem_resolve.add_argument("--reason", default="")

    p_audit = sub.add_parser("audit", help="Inspect or verify the audit ledger")
    _add_common(p_audit)
    p_audit.add_argument("--verify", action="store_true", help="Verify hash chain integrity")
    p_audit.add_argument("--limit", type=int, default=50)
    p_audit.add_argument("--offset", type=int, default=0)
    p_audit.add_argument("--action", default=None)
    p_audit.add_argument("--risk", default=None)
    p_audit.add_argument("--no-full", action="store_true")

    p_doctor = sub.add_parser("doctor", help="Diagnostics and deployment readiness report")
    _add_common(p_doctor)

    p_sbom = sub.add_parser("sbom", help="Generate or check SPDX/CycloneDX SBOM")
    _add_common(p_sbom)
    p_sbom.add_argument("--output-dir", default=None)
    p_sbom.add_argument("--check", action="store_true")

    p_scan = sub.add_parser("scan", help="Run the static security scanner")
    _add_common(p_scan)
    p_scan.add_argument("--include-tests", action="store_true")
    p_scan.add_argument("--persist", action="store_true")
    p_scan.add_argument("--fail-on-blocking", action="store_true")

    p_worker = sub.add_parser("worker", help="Hybrid remote worker and backup operations")
    _add_common(p_worker)
    worker_sub = p_worker.add_subparsers(dest="worker_command", metavar="ACTION")
    p_w_reg = worker_sub.add_parser("register", help="Register a TLS remote worker")
    _add_common(p_w_reg)
    p_w_reg.add_argument("--name", required=True)
    p_w_reg.add_argument("--endpoint", required=True)
    p_w_reg.add_argument("--ttl-s", type=int, default=600)
    p_w_reg.add_argument("--loopback-opt-in", action="store_true")
    p_w_list = worker_sub.add_parser("list", help="List workers")
    _add_common(p_w_list)
    p_w_list.add_argument("--include-revoked", action="store_true")
    p_w_rev = worker_sub.add_parser("revoke", help="Revoke a worker")
    _add_common(p_w_rev)
    p_w_rev.add_argument("--worker-id", required=True)
    p_w_job = worker_sub.add_parser("submit", help="Submit a signed job to a worker")
    _add_common(p_w_job)
    p_w_job.add_argument("--worker-id", required=True)
    p_w_job.add_argument("--job-json", required=True)
    p_w_job.add_argument(
        "--classification",
        default="internal",
        choices=["public", "internal", "confidential", "secret"],
    )
    p_w_sync = worker_sub.add_parser("sync-plan", help="Selective sync plan by classification")
    _add_common(p_w_sync)
    p_w_sync.add_argument("--items-json", default="[]")
    p_w_backups = worker_sub.add_parser("backups", help="List backups")
    _add_common(p_w_backups)
    p_w_create = worker_sub.add_parser("backup", help="Create a consistent backup")
    _add_common(p_w_create)
    p_w_create.add_argument("--label", default="")
    p_w_verify = worker_sub.add_parser("verify-backup", help="Verify a backup file")
    _add_common(p_w_verify)
    p_w_verify.add_argument("--path", required=True)
    p_w_restore = worker_sub.add_parser("restore-backup", help="Restore a verified backup")
    _add_common(p_w_restore)
    p_w_restore.add_argument("--path", required=True)
    return parser


def _emit(data: Any, as_json: bool, *, stream: Any = None) -> None:
    target = stream or sys.stdout
    if as_json:
        target.write(json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False, default=str) + "\n")
        return
    if isinstance(data, str):
        target.write(data + ("\n" if not data.endswith("\n") else ""))
        return
    target.write(json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False, default=str) + "\n")


def _loads(raw: str | None, name: str) -> Any:
    if raw is None:
        return None
    try:
        return json.loads(raw)
    except ValueError as exc:
        raise ValidationError(f"{name} must be valid JSON", fields={name: "invalid JSON"}) from exc


def _config_from_args(args: argparse.Namespace) -> NexusConfig:
    config = NexusConfig.from_env(
        home=getattr(args, "home", None), root=getattr(args, "root", None)
    )
    return config


def _app_from_args(args: argparse.Namespace, *, host: str | None = None, port: int | None = None) -> NexusApp:
    config = _config_from_args(args)
    if host is not None or port is not None:
        config = replace(
            config,
            host=host if host is not None else config.host,
            port=int(port) if port is not None else config.port,
        )
    return NexusApp(config)


def _resolve_workspace(app: NexusApp, requested: str | None) -> str:
    if requested:
        workspace = app.identity.get_workspace(requested)
        return str(workspace["id"])
    with app.store.connect() as conn:
        row = conn.execute("SELECT id FROM workspaces ORDER BY created_at ASC, id ASC LIMIT 1").fetchone()
    if not row:
        raise ValidationError(
            "Nexus is not initialized; run 'harness-nexus init' first",
            fields={"workspace": "not initialized"},
        )
    return str(row["id"])


def _resolve_actor(app: NexusApp, workspace_id: str, requested: str | None) -> str:
    if requested:
        return requested
    with app.store.connect() as conn:
        row = conn.execute(
            "SELECT user_id FROM workspace_members WHERE workspace_id=? ORDER BY created_at ASC LIMIT 1",
            (workspace_id,),
        ).fetchone()
        if not row:
            row = conn.execute(
                "SELECT id AS user_id FROM users WHERE is_system_admin=1 ORDER BY created_at ASC LIMIT 1"
            ).fetchone()
    return str(row["user_id"]) if row else "cli"


def _parse_options(args: argparse.Namespace) -> tuple[bool, str | None, str, str]:
    return (
        bool(getattr(args, "json", False)),
        getattr(args, "home", None),
        getattr(args, "root", None),
        "cli",
    )


# ---------------------------------------------------------------------- handlers
def _cmd_init(args: argparse.Namespace) -> tuple[int, Any]:
    config = _config_from_args(args)
    config.ensure_home()
    app = NexusApp(config)
    password = args.password
    if not password and args.password_env:
        password = os.environ.get(args.password_env) or None
    kwargs: dict[str, Any] = {
        "workspace_name": args.workspace_name,
        "username": args.username,
        "display_name": args.display_name,
        "password": password,
    }
    if args.classification:
        kwargs["classification"] = args.classification
    result = app.identity.bootstrap(**kwargs)
    result["home"] = str(config.home)
    result["database"] = str(config.db_path)
    result["next_steps"] = [
        "harness-nexus serve",
        "harness-nexus doctor",
    ]
    # Emit the one-time credential only in the init result; it is never persisted.
    return 0, result


def _cmd_serve(args: argparse.Namespace) -> tuple[int, Any]:
    config = _config_from_args(args)
    if args.host is not None:
        config = replace(config, host=args.host)
    if args.port is not None:
        config = replace(config, port=int(args.port))
    app = NexusApp(config)
    with app.store.connect() as conn:
        users = conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()
    if not users or int(users["c"]) == 0:
        raise ValidationError(
            "Nexus is not initialized; run 'harness-nexus init' before serving",
            fields={"users": "none"},
        )
    serve_http(app, host=config.host, port=config.port)
    return 0, {"stopped": True}


def _cmd_agent(args: argparse.Namespace) -> tuple[int, Any]:
    app = _app_from_args(args)
    ws = _resolve_workspace(app, getattr(args, "workspace", None))
    actor = _resolve_actor(app, ws, getattr(args, "actor", None))
    action = args.agent_command
    if not action:
        raise ValidationError("agent action required: list|get|create|update|clone|delete|versions|rollback|export|import|validate")
    if action == "list":
        return 0, app.agents.list_agents(
            ws,
            include_archived=args.include_archived,
            query=args.query,
            limit=args.limit,
        )
    if action == "get":
        return 0, app.agents.get_agent(ws, args.agent_id)
    if action == "create":
        return 0, app.agents.create_agent(
            ws,
            args.name,
            template=args.template,
            description=args.description,
            config=_loads(args.config_json, "config"),
            harness=_loads(args.harness_json, "harness"),
            created_by=actor,
            actor=actor,
        )
    if action == "update":
        kwargs: dict[str, Any] = {"actor": actor}
        if args.name is not None:
            kwargs["name"] = args.name
        if args.description is not None:
            kwargs["description"] = args.description
        if args.config_json is not None:
            kwargs["config"] = _loads(args.config_json, "config")
        if args.harness_json is not None:
            kwargs["harness"] = _loads(args.harness_json, "harness")
        if args.message is not None:
            kwargs["message"] = args.message
        return 0, app.agents.update_agent(ws, args.agent_id, **kwargs)
    if action == "clone":
        return 0, app.agents.clone_agent(ws, args.agent_id, args.name, actor=actor)
    if action == "delete":
        app.agents.delete_agent(ws, args.agent_id, actor=actor)
        return 0, {"agent_id": args.agent_id, "archived": True}
    if action == "versions":
        return 0, app.agents.list_versions(ws, args.agent_id)
    if action == "rollback":
        return 0, app.agents.rollback_version(
            ws, args.agent_id, args.version, actor=actor, reason=args.reason
        )
    if action == "export":
        payload = app.agents.export_agent(ws, args.agent_id)
        if args.output:
            path = Path(args.output).expanduser()
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            return 0, {"path": str(path), "export_hash": payload["export_hash"]}
        return 0, payload
    if action == "import":
        raw = Path(args.file).expanduser().read_text(encoding="utf-8")
        payload = _loads(raw, "file")
        return 0, app.agents.import_agent(ws, payload, actor=actor)
    if action == "validate":
        agent = app.agents.get_agent(ws, args.agent_id)
        tree = _loads(args.harness_json, "harness") if args.harness_json else agent["harness"]
        if not isinstance(tree, dict):
            raise ValidationError("harness must be an object", fields={"harness": "object required"})
        return 0, app.surface.validate(tree)
    raise ValidationError("Unknown agent action")


def _cmd_forge(args: argparse.Namespace) -> tuple[int, Any]:
    app = _app_from_args(args)
    ws = _resolve_workspace(app, getattr(args, "workspace", None))
    actor = _resolve_actor(app, ws, getattr(args, "actor", None))
    experiment = app.forge.run(
        ws,
        args.agent_id,
        name=args.name,
        mode=args.mode,
        k=args.k,
        generations=args.generations,
        seed=args.seed,
        objectives=_loads(args.objectives_json, "objectives"),
        constraints=_loads(args.constraints_json, "constraints"),
        actor=actor,
        actor_role="owner",
        actor_kind="user",
    )
    output: dict[str, Any] = {"experiment": experiment}
    if args.promote:
        output["promotion"] = app.forge.promote(
            ws, experiment["id"], candidate_label=args.promote, actor=actor
        )
    return 0, output


def _cmd_bench(args: argparse.Namespace) -> tuple[int, Any]:
    app = _app_from_args(args)
    ws = _resolve_workspace(app, getattr(args, "workspace", None))
    actor = _resolve_actor(app, ws, getattr(args, "actor", None))
    action = args.bench_command or "run"
    if action == "list":
        app.benchmarks.ensure_builtin_suites(ws)
        return 0, app.benchmarks.list_benchmarks(ws)
    if action == "runs":
        return 0, app.benchmarks.list_runs(
            ws, benchmark_id=args.benchmark_id, limit=args.limit
        )
    if action == "report":
        return 0, app.benchmarks.report(ws, args.run_id)
    if action == "compare":
        return 0, app.benchmarks.compare(
            ws, args.baseline_run_id, args.candidate_run_id, tolerance=args.tolerance
        )
    if action == "workbuddy":
        enforce_workbuddy_allowed(app.config.allow_workbuddy)
        raise ValidationError("WorkBuddy-Bench is not installed in this repository")
    if action == "run":
        workbuddy = bool(getattr(args, "workbuddy", False)) or "workbuddy" in str(
            args.benchmark
        ).lower()
        if workbuddy:
            enforce_workbuddy_allowed(app.config.allow_workbuddy)
            raise ValidationError("WorkBuddy-Bench is not installed in this repository")
        return 0, app.benchmarks.run(
            ws,
            args.benchmark,
            args.agent_id,
            seed=args.seed,
            actor=actor,
            actor_role="owner",
            actor_kind="user",
        )
    raise ValidationError("Unknown bench action")


def _cmd_memory(args: argparse.Namespace) -> tuple[int, Any]:
    app = _app_from_args(args)
    ws = _resolve_workspace(app, getattr(args, "workspace", None))
    actor = _resolve_actor(app, ws, getattr(args, "actor", None))
    action = args.memory_command
    if not action:
        raise ValidationError(
            "memory action required: add|list|search|get|update|invalidate|forget|graph|contradictions|link|history|neighbors|resolve"
        )
    if action == "add":
        kwargs: dict[str, Any] = {
            "kind": args.kind,
            "content": args.content,
            "confidence": args.confidence,
            "importance": args.importance,
            "actor": actor,
        }
        for key in ("key", "subject", "predicate", "object_value", "ttl_s"):
            value = getattr(args, key, None)
            if value is not None:
                kwargs[key] = value
        if args.tags:
            kwargs["tags"] = [part.strip() for part in args.tags.split(",") if part.strip()]
        return 0, app.memory.add(ws, **kwargs)
    if action == "list":
        return 0, app.memory.list(
            ws, kind=args.kind, status=args.status, limit=args.limit
        )
    if action == "search":
        return 0, app.memory.search(
            ws, args.query, kinds=[args.kind] if args.kind else None, limit=args.limit
        )
    if action == "get":
        return 0, app.memory.get(ws, args.memory_id)
    if action == "update":
        kwargs = {"actor": actor}
        for key in ("content", "confidence", "importance"):
            value = getattr(args, key)
            if value is not None:
                kwargs[key] = value
        return 0, app.memory.update(ws, args.memory_id, **kwargs)
    if action == "invalidate":
        return 0, app.memory.invalidate(
            ws, args.memory_id, reason=args.reason, actor=actor
        )
    if action == "forget":
        app.memory.forget(ws, args.memory_id, actor=actor)
        return 0, {"memory_id": args.memory_id, "forgotten": True}
    if action == "graph":
        return 0, app.memory.graph(ws)
    if action == "contradictions":
        return 0, app.memory.contradictions(ws)
    if action == "link":
        return 0, app.memory.link(
            ws,
            args.from_id,
            args.to_id,
            relation=args.relation,
            weight=args.weight,
            actor=actor,
        )
    if action == "history":
        return 0, app.memory.history(ws, args.memory_id)
    if action == "neighbors":
        return 0, app.memory.neighbors(ws, args.memory_id, depth=args.depth)
    if action == "resolve":
        return 0, app.memory.resolve_contradiction(
            ws, args.memory_id, actor=actor, reason=args.reason
        )
    raise ValidationError("Unknown memory action")


def _cmd_audit(args: argparse.Namespace) -> tuple[int, Any]:
    app = _app_from_args(args)
    ws = _resolve_workspace(app, getattr(args, "workspace", None))
    if args.verify:
        verification = app.audit.verify()
        return (0 if verification.get("ok") else 1), verification
    entries = app.audit.list_entries(
        ws,
        limit=args.limit,
        offset=args.offset,
        action=args.action,
        risk=args.risk,
    )
    return 0, {
        "entries": entries,
        "head": app.audit.head(),
        "verified": bool(app.audit.verify().get("ok")),
    }


def _cmd_doctor(args: argparse.Namespace) -> tuple[int, Any]:
    app = _app_from_args(args)
    report = app.diagnostics.report()
    report["deployment"] = LocalDeployment(app.config).prepare()
    report["version"] = __version__
    report["time"] = utc_now()
    report["workbuddy"] = {
        "restricted": True,
        "allowed": app.config.allow_workbuddy,
        "bundled": False,
    }
    return (0 if report.get("ok") else 1), report


def _cmd_sbom(args: argparse.Namespace) -> tuple[int, Any]:
    config = _config_from_args(args)
    script = config.root / "scripts" / "generate_sbom.py"
    if not script.is_file():
        raise ValidationError(
            "SBOM generator script not found", fields={"script": str(script)}
        )
    spec = importlib.util.spec_from_file_location("nexus_generate_sbom", script)
    if spec is None or spec.loader is None:
        raise ValidationError("Unable to load SBOM generator")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    if args.check:
        ok = bool(module.check_sbom(config.root, output_dir=args.output_dir))
        return (0 if ok else 1), {"ok": ok, "checked": True}
    result = module.generate_sbom(config.root, output_dir=args.output_dir)
    return 0, result


def _cmd_scan(args: argparse.Namespace) -> tuple[int, Any]:
    app = _app_from_args(args)
    result = app.scanner.scan_repository(
        app.config.root, include_tests=args.include_tests
    )
    persisted = 0
    if args.persist:
        ws = _resolve_workspace(app, getattr(args, "workspace", None))
        actor = _resolve_actor(app, ws, getattr(args, "actor", None))
        persisted = app.scanner.record_findings(
            ws, result["scan_id"], result["findings"], actor=actor
        )
    result["persisted"] = persisted
    blocking = int(result["summary"].get("blocking", 0))
    code = 1 if (args.fail_on_blocking and blocking > 0) else 0
    return code, result


def _cmd_worker(args: argparse.Namespace) -> tuple[int, Any]:
    app = _app_from_args(args)
    ws = _resolve_workspace(app, getattr(args, "workspace", None))
    actor = _resolve_actor(app, ws, getattr(args, "actor", None))
    deployer: HybridDeployer = app.deployer
    action = args.worker_command
    if not action:
        raise ValidationError(
            "worker action required: register|list|revoke|submit|sync-plan|backups|backup|verify-backup|restore-backup"
        )
    if action == "register":
        return 0, deployer.register_worker(
            ws,
            args.name,
            args.endpoint,
            ttl_s=args.ttl_s,
            loopback_opt_in=args.loopback_opt_in,
            actor=actor,
            actor_role="owner",
        )
    if action == "list":
        return 0, deployer.list_workers(ws, include_revoked=args.include_revoked)
    if action == "revoke":
        deployer.revoke_worker(ws, args.worker_id, actor=actor)
        return 0, {"worker_id": args.worker_id, "revoked": True}
    if action == "submit":
        job = _loads(args.job_json, "job")
        return 0, deployer.submit_job(
            ws,
            args.worker_id,
            job,
            classification=args.classification,
            actor=actor,
            actor_role="owner",
        )
    if action == "sync-plan":
        items = _loads(args.items_json, "items")
        if not isinstance(items, list):
            raise ValidationError("items-json must be a JSON array", fields={"items": "array required"})
        return 0, deployer.sync_plan(ws, items=items)
    if action == "backups":
        return 0, deployer.list_backups()
    if action == "backup":
        return 0, deployer.create_backup(label=args.label)
    if action == "verify-backup":
        return 0, deployer.verify_backup(args.path)
    if action == "restore-backup":
        result = deployer.restore_backup(args.path, actor=actor)
        return 0, result
    raise ValidationError("Unknown worker action")


_HANDLERS = {
    "init": _cmd_init,
    "serve": _cmd_serve,
    "agent": _cmd_agent,
    "forge": _cmd_forge,
    "bench": _cmd_bench,
    "memory": _cmd_memory,
    "audit": _cmd_audit,
    "doctor": _cmd_doctor,
    "sbom": _cmd_sbom,
    "scan": _cmd_scan,
    "worker": _cmd_worker,
}


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help(sys.stderr)
        return 2
    as_json = bool(getattr(args, "json", False))
    handler = _HANDLERS[args.command]
    try:
        code, payload = handler(args)
        _emit(payload, as_json)
        return int(code)
    except NexusError as exc:
        if as_json:
            _emit({"error": {"code": exc.code, "message": exc.message, "fields": exc.fields}}, True, stream=sys.stderr)
        else:
            sys.stderr.write(f"error [{exc.code}]: {exc.message}\n")
            for field, reason in (exc.fields or {}).items():
                sys.stderr.write(f"  - {field}: {reason}\n")
        return 1
    except BrokenPipeError:
        return 0
    except KeyboardInterrupt:
        return 130


def serve_main(argv: list[str] | None = None) -> int:
    """Console entry point for ``harness-nexus-serve``."""
    parser = argparse.ArgumentParser(
        prog="harness-nexus-serve", description="Serve HARNESS NEXUS locally"
    )
    parser.add_argument("--version", action="version", version=f"HARNESS NEXUS {__version__}")
    parser.add_argument("--host", default=None)
    parser.add_argument("--port", type=int, default=None)
    parser.add_argument("--home", default=None)
    parser.add_argument("--root", default=None)
    args = parser.parse_args(argv)
    namespace = argparse.Namespace(
        home=args.home,
        root=args.root,
        host=args.host,
        port=args.port,
        json=False,
        command="serve",
    )
    try:
        code, _ = _cmd_serve(namespace)
        return int(code)
    except NexusError as exc:
        sys.stderr.write(f"error [{exc.code}]: {exc.message}\n")
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
