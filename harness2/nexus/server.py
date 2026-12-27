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

"""Local-first HTTP API and Control Center asset server for Harness Nexus.

The server is built on the Python standard library only (``ThreadingHTTPServer``
with per-request SQLite WAL connections). Every API response is JSON wrapped in
``{data, meta}`` or a safe ``{error:{code,message,requestId}}`` envelope. Cookie
sessions are protected with SameSite=Strict, HttpOnly and double-submit CSRF;
API tokens carry scopes; every workspace-scoped query filters by workspace and
cross-workspace identifiers return 404. Security headers are attached globally.
"""

from __future__ import annotations

import hmac
import json
import math
import re
import sqlite3
import threading
import time
import uuid
from collections import Counter, deque
from dataclasses import dataclass, field
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from . import __version__
from .agents import AgentFactory
from .audit import AuditLedger
from .benchmarks import BenchmarkManager
from .config import NexusConfig
from .deploy import HybridDeployer, LocalDeployment
from .errors import (
    CsrfError,
    ForbiddenError,
    NexusError,
    NotFoundError,
    PayloadTooLargeError,
    RateLimitError,
    ServiceUnavailableError,
    UnauthorizedError,
    ValidationError,
)
from .evaluators import IndependentEvaluator
from .events import EventBus
from .forge import Forge
from .harness import NexusSurface
from .identity import IdentityService
from .memory import MemoryStore
from .mesh import MeshCoordinator
from .observability import (
    CostMonitor,
    Diagnostics,
    Metrics,
    StructuredLogger,
    Tracer,
    timeline,
)
from .observability import RequestContext as ObservationContext
from .redaction import redact, redact_obj
from .router import ModelRouter
from .security.policy import CRITICAL_HARD_DENY, RISK_MATRIX, PolicyEngine
from .security.sandbox import SandboxManager
from .security.scanner import (
    RESTRICTED_COMPONENTS,
    SecurityScanner,
    enforce_workbuddy_allowed,
)
from .security.secrets import SecretManager
from .storage import Store, utc_now
from .tools import ToolRegistry
from .validation import (
    ROLE_RANK,
    ensure_int,
    ensure_str,
    parse_json_bytes,
    validate_id,
)
from .workflows import ExecutionRegistry, TaskManager, WorkflowEngine

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
MAX_PATH_CHARS = 4096
MAX_QUERY_CHARS = 8192
CSP_POLICY = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'self'; "
    "form-action 'self'; frame-ancestors 'none'"
)
BASE_SECURITY_HEADERS: tuple[tuple[str, str], ...] = (
    ("Content-Security-Policy", CSP_POLICY),
    ("X-Frame-Options", "DENY"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "strict-origin-when-cross-origin"),
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
)
STATIC_CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".svg": "image/svg+xml",
    ".json": "application/json; charset=utf-8",
    ".png": "image/png",
    ".ico": "image/x-icon",
    ".woff2": "font/woff2",
}


class RateLimiter:
    """Sliding-window in-memory limiter keyed by bucket and client address."""

    def __init__(self) -> None:
        self._events: dict[tuple[str, str], deque[float]] = {}
        self._lock = threading.Lock()

    def check(self, bucket: str, key: str, limit: int, window_s: float = 60.0) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - float(window_s)
        with self._lock:
            queue = self._events.setdefault((bucket, key), deque())
            while queue and queue[0] <= cutoff:
                queue.popleft()
            if len(queue) >= int(limit):
                retry = max(1, int(math.ceil(queue[0] + window_s - now)))
                return False, retry
            queue.append(now)
            if len(self._events) > 4096:
                self._prune(cutoff)
            return True, 0

    def _prune(self, cutoff: float) -> None:
        stale = [key for key, queue in self._events.items() if not queue or queue[-1] <= cutoff]
        for key in stale:
            self._events.pop(key, None)

    def reset(self) -> None:
        with self._lock:
            self._events.clear()


@dataclass
class HttpRequest:
    method: str
    path: str
    query: dict[str, list[str]]
    headers: dict[str, str]
    raw_body: bytes
    client_ip: str
    request_id: str

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)


@dataclass
class HttpResponse:
    status: int
    body: bytes = b""
    headers: list[tuple[str, str]] = field(default_factory=list)
    content_type: str = "application/json; charset=utf-8"


@dataclass
class ApiResult:
    data: Any = None
    status: int = 200
    headers: list[tuple[str, str]] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass
class AuthContext:
    user: dict[str, Any]
    workspace_id: str
    role: str
    csrf_token: str
    auth_kind: str
    raw_token: str
    scopes: list[str] = field(default_factory=list)
    token_id: str = ""
    client_ip: str = ""
    user_agent: str = ""

    @property
    def user_id(self) -> str:
        return str(self.user.get("id", ""))

    @property
    def is_system_admin(self) -> bool:
        return bool(self.user.get("is_system_admin"))


def _query_first(query: dict[str, list[str]], name: str, default: str | None = None) -> str | None:
    values = query.get(name)
    if not values:
        return default
    return values[0]


ROUTE_SPECS: tuple[tuple[str, str, str, str | None, bool], ...] = (
    ("GET", r"/api/v1/health", "h_health", None, True),
    ("POST", r"/api/v1/auth/login", "h_login", None, True),
    ("POST", r"/api/v1/auth/logout", "h_logout", None, False),
    ("GET", r"/api/v1/auth/me", "h_me", None, False),
    ("GET", r"/api/v1/dashboard", "h_dashboard", "viewer", False),
    # Workspaces, members, tokens and users
    ("GET", r"/api/v1/workspaces", "h_list_workspaces", "viewer", False),
    ("POST", r"/api/v1/workspaces", "h_create_workspace", "system_admin", False),
    ("GET", r"/api/v1/workspaces/(?P<workspace_id>[^/]+)", "h_get_workspace", "viewer", False),
    ("PATCH", r"/api/v1/workspaces/(?P<workspace_id>[^/]+)", "h_patch_workspace", "admin", False),
    ("GET", r"/api/v1/workspaces/(?P<workspace_id>[^/]+)/members", "h_list_members", "admin", False),
    ("POST", r"/api/v1/workspaces/(?P<workspace_id>[^/]+)/members", "h_add_member", "admin", False),
    (
        "DELETE",
        r"/api/v1/workspaces/(?P<workspace_id>[^/]+)/members/(?P<user_id>[^/]+)",
        "h_delete_member",
        "admin",
        False,
    ),
    (
        "DELETE",
        r"/api/v1/workspaces/(?P<workspace_id>[^/]+)/members",
        "h_delete_member",
        "admin",
        False,
    ),
    (
        "PATCH",
        r"/api/v1/workspaces/(?P<workspace_id>[^/]+)/members/(?P<user_id>[^/]+)",
        "h_patch_member",
        "admin",
        False,
    ),
    ("GET", r"/api/v1/workspaces/(?P<workspace_id>[^/]+)/tokens", "h_list_tokens", "admin", False),
    ("POST", r"/api/v1/workspaces/(?P<workspace_id>[^/]+)/tokens", "h_create_token", "admin", False),
    (
        "DELETE",
        r"/api/v1/workspaces/(?P<workspace_id>[^/]+)/tokens/(?P<token_id>[^/]+)",
        "h_revoke_token",
        "admin",
        False,
    ),
    ("GET", r"/api/v1/users", "h_list_users", "system_admin", False),
    ("POST", r"/api/v1/users", "h_create_user", "system_admin", False),
    # Agents and harness editor
    ("GET", r"/api/v1/agents", "h_list_agents", "viewer", False),
    ("POST", r"/api/v1/agents", "h_create_agent", "member", False),
    ("POST", r"/api/v1/agents/import", "h_import_agent", "member", False),
    ("GET", r"/api/v1/agents/(?P<agent_id>[^/]+)", "h_get_agent", "viewer", False),
    ("PATCH", r"/api/v1/agents/(?P<agent_id>[^/]+)", "h_update_agent", "member", False),
    ("DELETE", r"/api/v1/agents/(?P<agent_id>[^/]+)", "h_delete_agent", "admin", False),
    ("GET", r"/api/v1/agents/(?P<agent_id>[^/]+)/versions", "h_agent_versions", "viewer", False),
    ("GET", r"/api/v1/agents/(?P<agent_id>[^/]+)/skills", "h_agent_skills", "viewer", False),
    (
        "POST",
        r"/api/v1/agents/(?P<agent_id>[^/]+)/harness/validate",
        "h_validate_harness",
        "member",
        False,
    ),
    ("POST", r"/api/v1/agents/(?P<agent_id>[^/]+)/rollback", "h_rollback_agent", "member", False),
    ("POST", r"/api/v1/agents/(?P<agent_id>[^/]+)/clone", "h_clone_agent", "member", False),
    ("POST", r"/api/v1/agents/(?P<agent_id>[^/]+)/export", "h_export_agent", "viewer", False),
    # Recursive Forge
    ("GET", r"/api/v1/experiments", "h_list_experiments", "viewer", False),
    ("POST", r"/api/v1/experiments", "h_create_experiment", "member", False),
    ("GET", r"/api/v1/experiments/(?P<experiment_id>[^/]+)", "h_get_experiment", "viewer", False),
    (
        "POST",
        r"/api/v1/experiments/(?P<experiment_id>[^/]+)/promote",
        "h_promote_experiment",
        "member",
        False,
    ),
    (
        "POST",
        r"/api/v1/experiments/(?P<experiment_id>[^/]+)/rollback",
        "h_rollback_experiment",
        "member",
        False,
    ),
    # Mesh and workflows
    ("GET", r"/api/v1/mesh/run", "h_list_mesh_runs", "viewer", False),
    ("POST", r"/api/v1/mesh/run", "h_mesh_run", "member", False),
    ("GET", r"/api/v1/mesh/runs/(?P<workflow_id>[^/]+)", "h_mesh_run_detail", "viewer", False),
    ("GET", r"/api/v1/mesh/messages", "h_mesh_messages", "viewer", False),
    ("GET", r"/api/v1/mesh/delegations", "h_mesh_delegations", "viewer", False),
    ("GET", r"/api/v1/workflows", "h_list_workflows", "viewer", False),
    ("POST", r"/api/v1/workflows", "h_create_workflow", "member", False),
    ("GET", r"/api/v1/workflows/(?P<workflow_id>[^/]+)", "h_get_workflow", "viewer", False),
    # Memory Intelligence
    ("GET", r"/api/v1/memory/graph", "h_memory_graph", "viewer", False),
    ("GET", r"/api/v1/memory/contradictions", "h_memory_contradictions", "viewer", False),
    ("GET", r"/api/v1/memory", "h_list_memory", "viewer", False),
    ("POST", r"/api/v1/memory", "h_create_memory", "member", False),
    ("POST", r"/api/v1/memory/(?P<memory_id>[^/]+)/links", "h_link_memory", "member", False),
    ("GET", r"/api/v1/memory/(?P<memory_id>[^/]+)/history", "h_memory_history", "viewer", False),
    ("GET", r"/api/v1/memory/(?P<memory_id>[^/]+)/neighbors", "h_memory_neighbors", "viewer", False),
    ("POST", r"/api/v1/memory/(?P<memory_id>[^/]+)/resolve", "h_resolve_memory", "member", False),
    ("POST", r"/api/v1/memory/(?P<memory_id>[^/]+)/forget", "h_forget_memory", "member", False),
    ("GET", r"/api/v1/memory/(?P<memory_id>[^/]+)", "h_get_memory", "viewer", False),
    ("PATCH", r"/api/v1/memory/(?P<memory_id>[^/]+)", "h_update_memory", "member", False),
    ("DELETE", r"/api/v1/memory/(?P<memory_id>[^/]+)", "h_delete_memory", "member", False),
    # Benchmark Lab
    ("GET", r"/api/v1/benchmarks", "h_list_benchmarks", "viewer", False),
    ("POST", r"/api/v1/benchmarks", "h_create_benchmark", "member", False),
    ("GET", r"/api/v1/benchmarks/runs", "h_list_benchmark_runs", "viewer", False),
    ("POST", r"/api/v1/benchmarks/runs", "h_run_benchmark", "member", False),
    ("POST", r"/api/v1/benchmarks/compare", "h_compare_benchmarks", "member", False),
    ("POST", r"/api/v1/benchmarks/workbuddy", "h_workbuddy_benchmark", "member", False),
    ("GET", r"/api/v1/benchmarks/runs/(?P<run_id>[^/]+)", "h_get_benchmark_run", "viewer", False),
    ("GET", r"/api/v1/workbuddy/status", "h_workbuddy_status", "viewer", False),
    # Security Guardian
    ("GET", r"/api/v1/security/overview", "h_security_overview", "viewer", False),
    ("POST", r"/api/v1/security/scan", "h_security_scan", "admin", False),
    ("GET", r"/api/v1/security/approvals", "h_list_approvals", "viewer", False),
    ("POST", r"/api/v1/security/approvals", "h_create_approval", "member", False),
    ("GET", r"/api/v1/security/audit", "h_audit_get", "viewer", False),
    ("POST", r"/api/v1/security/audit", "h_audit_post", "viewer", False),
    ("GET", r"/api/v1/audit", "h_audit_get", "viewer", False),
    ("POST", r"/api/v1/audit", "h_audit_post", "viewer", False),
    # Model Router
    ("GET", r"/api/v1/models/providers", "h_list_providers", "viewer", False),
    ("POST", r"/api/v1/models/providers", "h_create_provider", "admin", False),
    (
        "PATCH",
        r"/api/v1/models/providers/(?P<provider_id>[^/]+)",
        "h_update_provider",
        "admin",
        False,
    ),
    (
        "POST",
        r"/api/v1/models/providers/(?P<provider_id>[^/]+)/test",
        "h_test_provider",
        "admin",
        False,
    ),
    ("POST", r"/api/v1/models/route-test", "h_route_test", "member", False),
    ("GET", r"/api/v1/models/budget", "h_get_budget", "viewer", False),
    ("PATCH", r"/api/v1/models/budget", "h_set_budget", "admin", False),
    # Tools, plugins and skills
    ("GET", r"/api/v1/tools", "h_list_tools", "viewer", False),
    ("POST", r"/api/v1/tools", "h_register_plugin", "admin", False),
    ("PATCH", r"/api/v1/tools/(?P<name>[^/]+)", "h_update_tool", "admin", False),
    ("POST", r"/api/v1/tools/(?P<name>[^/]+)/invoke", "h_invoke_tool", "member", False),
    ("GET", r"/api/v1/plugins", "h_list_plugins", "viewer", False),
    ("GET", r"/api/v1/skills", "h_list_skills", "viewer", False),
    # Executions, observability and costs
    ("GET", r"/api/v1/executions", "h_list_executions", "viewer", False),
    ("GET", r"/api/v1/executions/(?P<execution_id>[^/]+)", "h_get_execution", "viewer", False),
    ("GET", r"/api/v1/timeline", "h_timeline", "viewer", False),
    ("GET", r"/api/v1/metrics", "h_metrics", "viewer", False),
    ("GET", r"/api/v1/costs", "h_costs", "viewer", False),
    ("GET", r"/api/v1/events", "h_list_events", "viewer", False),
    ("GET", r"/api/v1/traces", "h_list_spans", "viewer", False),
    ("GET", r"/api/v1/traces/(?P<trace_id>[^/]+)", "h_get_trace", "viewer", False),
    ("GET", r"/api/v1/logs", "h_logs", "admin", False),
    ("GET", r"/api/v1/diagnostics", "h_diagnostics", "admin", False),
    # Configuration
    ("GET", r"/api/v1/config", "h_get_config", "viewer", False),
    ("PATCH", r"/api/v1/config", "h_patch_config", "admin", False),
    # Hybrid deployment, workers and backups
    ("GET", r"/api/v1/deploy/local", "h_deploy_local", "admin", False),
    ("GET", r"/api/v1/workers", "h_list_workers", "admin", False),
    ("POST", r"/api/v1/workers", "h_register_worker", "admin", False),
    ("DELETE", r"/api/v1/workers/(?P<worker_id>[^/]+)", "h_revoke_worker", "admin", False),
    (
        "POST",
        r"/api/v1/workers/(?P<worker_id>[^/]+)/revoke",
        "h_revoke_worker",
        "admin",
        False,
    ),
    ("POST", r"/api/v1/workers/(?P<worker_id>[^/]+)/jobs", "h_submit_worker_job", "member", False),
    ("POST", r"/api/v1/deploy/sync-plan", "h_sync_plan", "member", False),
    ("GET", r"/api/v1/backups", "h_list_backups", "admin", False),
    ("POST", r"/api/v1/backups", "h_create_backup", "admin", False),
    ("POST", r"/api/v1/backups/verify", "h_verify_backup", "admin", False),
    ("POST", r"/api/v1/backups/restore", "h_restore_backup", "admin", False),
)


class NexusApp:
    """Composition root wiring services together with an HTTP API dispatcher."""

    def __init__(self, config: NexusConfig | None = None):
        self.config = config or NexusConfig.from_env()
        self.config.ensure_home()
        self.store = Store(self.config)
        self.store.init()
        self.audit = AuditLedger(self.store)
        self.events = EventBus(self.store)
        self.identity = IdentityService(self.store, self.config, self.audit, self.events)
        self.secrets = SecretManager(self.store, self.config)
        self.policy = PolicyEngine(self.store, self.config, self.audit)
        self.scanner = SecurityScanner(self.store, self.config, self.audit)
        self.surface = NexusSurface(self.config)
        self.sandbox = SandboxManager(self.config.artifacts_dir)
        self.logger = StructuredLogger(self.config)
        self.tracer = Tracer(self.store, self.logger)
        self.metrics = Metrics(self.store)
        self.costs = CostMonitor(self.store)
        self.diagnostics = Diagnostics(self.store, self.config, self.audit)
        self.tasks = TaskManager(self.store, self.config, self.audit, self.events)
        self.executions = ExecutionRegistry(self.store, self.config, self.audit, self.events)
        self.workflows = WorkflowEngine(
            self.store, self.config, self.audit, self.events, self.executions, self.tasks
        )
        self.memory = MemoryStore(self.store, self.config, self.audit, self.events)
        self.agents = AgentFactory(
            self.store, self.config, self.audit, self.events, self.surface, self.memory
        )
        self.evaluator = IndependentEvaluator(self.config)
        self.tools = ToolRegistry(
            self.store,
            self.config,
            self.audit,
            self.events,
            self.policy,
            self.sandbox,
            self.memory,
            self.executions,
        )
        self.models = ModelRouter(
            self.store, self.config, self.audit, self.events, self.secrets, self.policy
        )
        self.benchmarks = BenchmarkManager(
            self.store, self.config, self.audit, self.events, self.evaluator, self.agents
        )
        self.forge = Forge(
            self.store, self.config, self.audit, self.events, self.evaluator, self.agents
        )
        self.mesh = MeshCoordinator(
            self.store,
            self.config,
            self.audit,
            self.events,
            self.workflows,
            self.memory,
            self.policy,
            self.executions,
        )
        self.deployer = HybridDeployer(
            self.store,
            self.config,
            self.audit,
            self.events,
            self.secrets,
            self.policy,
        )
        self.local_deployment = LocalDeployment(self.config)
        self.limiter = RateLimiter()
        self.web_dir = Path(__file__).resolve().parent / "web"
        self._routes = [
            (method, re.compile(pattern), name, min_role, public)
            for method, pattern, name, min_role, public in ROUTE_SPECS
        ]

    # ------------------------------------------------------------------ HTTP plumbing
    def _finalize(self, response: HttpResponse, request_id: str) -> HttpResponse:
        present = {key.lower() for key, _ in response.headers}
        for key, value in BASE_SECURITY_HEADERS:
            if key.lower() not in present:
                response.headers.append((key, value))
                present.add(key.lower())
        if self.config.secure_cookies and "strict-transport-security" not in present:
            response.headers.append(
                ("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
            )
            present.add("strict-transport-security")
        if "x-request-id" not in present:
            response.headers.append(("X-Request-ID", request_id))
        return response

    def _error_headers(self, exc: NexusError) -> list[tuple[str, str]]:
        headers = [("Content-Type", "application/json; charset=utf-8")]
        if isinstance(exc, RateLimitError):
            headers.append(("Retry-After", str(exc.retry_after)))
        return headers

    def error_response(self, exc: NexusError, request_id: str) -> HttpResponse:
        payload = exc.envelope(request_id)
        body = json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8")
        response = HttpResponse(status=int(exc.status), body=body, headers=self._error_headers(exc))
        return self._finalize(response, request_id)

    def _ok_response(self, result: ApiResult, request_id: str) -> HttpResponse:
        headers = list(result.headers)
        if result.status == 204:
            response = HttpResponse(status=204, body=b"", headers=headers)
            return self._finalize(response, request_id)
        headers.insert(0, ("Content-Type", "application/json; charset=utf-8"))
        payload = {"data": result.data, "meta": {"requestId": request_id, **result.meta}}
        body = json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8")
        response = HttpResponse(status=result.status, body=body, headers=headers)
        return self._finalize(response, request_id)

    def dispatch(self, request: HttpRequest) -> HttpResponse:
        started = time.monotonic()
        request_id = request.request_id
        with ObservationContext(request_id=request_id):
            try:
                if not request.path.startswith("/api/"):
                    if request.method in ("GET", "HEAD"):
                        response = self.static_response(request.path, request_id)
                    else:
                        raise NexusError(
                            "Method not allowed", status=405, code="method_not_allowed"
                        )
                else:
                    self._enforce_rate_limit(request)
                    response = self._dispatch_api(request)
            except NexusError as exc:
                response = self.error_response(exc, request_id)
            except sqlite3.OperationalError as exc:
                detail = str(exc).lower()
                self.logger.error(
                    "http.storage_error", error_type=type(exc).__name__, request_id=request_id
                )
                if "locked" in detail or "busy" in detail:
                    error: NexusError = ServiceUnavailableError("Database is busy; retry shortly")
                else:
                    error = NexusError("Storage error", status=500, code="storage_error")
                response = self.error_response(error, request_id)
            except Exception as exc:  # pragma: no cover - defensive last resort
                self.logger.error(
                    "http.unhandled_error",
                    error_type=type(exc).__name__,
                    detail=redact(f"{type(exc).__name__}: {exc}")[:300],
                    request_id=request_id,
                )
                response = self.error_response(
                    NexusError("Internal server error", status=500, code="internal_error"),
                    request_id,
                )
            elapsed = round((time.monotonic() - started) * 1000.0, 2)
            self.logger.info(
                "http.request",
                request_id=request_id,
                method=request.method,
                path=request.path[:MAX_PATH_CHARS],
                status=response.status,
                latency_ms=elapsed,
                client_ip=request.client_ip,
                user_agent=request.header("user-agent")[:512],
            )
        return response

    def static_response(self, raw_path: str, request_id: str) -> HttpResponse:
        decoded = unquote(raw_path)
        if "\\" in decoded or "\x00" in decoded or len(decoded) > MAX_PATH_CHARS:
            raise NotFoundError("Asset not found")
        rel = decoded.lstrip("/") or "index.html"
        parts = PurePosixPath(rel).parts
        if any(part in ("..", ".") or part.startswith(".") for part in parts):
            raise NotFoundError("Asset not found")
        root = self.web_dir.resolve()
        candidate = (root / rel).resolve()
        try:
            candidate.relative_to(root)
        except ValueError as exc:
            raise NotFoundError("Asset not found") from exc
        if not candidate.is_file():
            if ".".join(PurePosixPath(rel).suffixes) == "" and parts:
                candidate = (root / "index.html").resolve()
            else:
                raise NotFoundError("Asset not found")
        if not candidate.is_file():
            raise NotFoundError("Asset not found")
        suffix = candidate.suffix.lower()
        content_type = STATIC_CONTENT_TYPES.get(suffix)
        if not content_type:
            raise NotFoundError("Asset not found")
        body = candidate.read_bytes()
        cache = "no-store" if suffix == ".html" else "no-cache"
        response = HttpResponse(
            status=200,
            body=body,
            headers=[("Content-Type", content_type), ("Cache-Control", cache)],
        )
        return self._finalize(response, request_id)

    def _enforce_rate_limit(self, request: HttpRequest) -> None:
        is_login = request.method == "POST" and request.path == "/api/v1/auth/login"
        bucket = "login" if is_login else "api"
        limit = (
            self.config.login_rate_limit_per_min
            if is_login
            else self.config.rate_limit_per_min
        )
        key = request.client_ip or "unknown"
        allowed, retry_after = self.limiter.check(bucket, key, limit)
        if not allowed:
            self.logger.warning("ratelimit.exceeded", bucket=bucket, client_ip=key)
            raise RateLimitError("Rate limit exceeded", retry_after=retry_after)

    def _dispatch_api(self, request: HttpRequest) -> HttpResponse:
        raw = request.raw_body if request.method in ("POST", "PUT", "PATCH", "DELETE") else b""
        parsed = parse_json_bytes(raw, max_bytes=self.config.max_body_bytes) if raw else {}
        if parsed is None:
            parsed = {}
        if not isinstance(parsed, dict):
            raise ValidationError(
                "Request body must be a JSON object", fields={"body": "object required"}
            )
        body: dict[str, Any] = parsed
        matched_path = False
        for method, rx, name, min_role, public in self._routes:
            match = rx.fullmatch(request.path)
            if not match:
                continue
            matched_path = True
            if method != request.method:
                continue
            params = match.groupdict()
            if public:
                ctx = AuthContext(
                    user={},
                    workspace_id="",
                    role="anonymous",
                    csrf_token="",
                    auth_kind="anonymous",
                    raw_token="",
                    client_ip=request.client_ip,
                    user_agent=request.header("user-agent")[:512],
                )
            else:
                ctx = self._authenticate(request)
                self._apply_workspace_selector(ctx, request)
                try:
                    self._check_token_scope(ctx, request.method)
                    self._check_role(ctx, min_role)
                except ForbiddenError as exc:
                    self._audit_denial(ctx, request, exc.message, action="rbac.denied")
                    raise
                if ctx.auth_kind == "session" and request.method not in SAFE_METHODS:
                    supplied = request.header("x-csrf-token")
                    if not supplied or not hmac.compare_digest(supplied, ctx.csrf_token or ""):
                        self._audit_denial(
                            ctx,
                            request,
                            "CSRF token missing or invalid",
                            action="csrf.rejected",
                            risk="HIGH",
                        )
                        raise CsrfError("CSRF token missing or invalid")
            handler = getattr(self, name)
            result = handler(ctx, params, request.query, body)
            if not isinstance(result, ApiResult):
                result = ApiResult(result)
            return self._ok_response(result, request.request_id)
        if matched_path:
            raise NexusError("Method not allowed", status=405, code="method_not_allowed")
        raise NotFoundError("Endpoint not found")

    # ------------------------------------------------------------------ auth / authz
    def _authenticate(self, request: HttpRequest) -> AuthContext:
        authorization = request.header("authorization").strip()
        if authorization:
            if not authorization.lower().startswith("bearer "):
                raise UnauthorizedError("Unsupported authorization scheme")
            raw = authorization[7:].strip()
            if raw.startswith("nxw_"):
                raise UnauthorizedError("Worker credentials are not accepted on this API")
            if not raw.startswith("nxp_"):
                raise UnauthorizedError("Invalid bearer token")
            info = self.identity.resolve_api_token(raw)
            user = dict(info["user"])
            role = "owner" if user.get("is_system_admin") else str(info["role"])
            return AuthContext(
                user=user,
                workspace_id=str(info["workspace_id"]),
                role=role,
                csrf_token="",
                auth_kind="api_token",
                raw_token=raw,
                scopes=list(info.get("scopes") or []),
                token_id=str(info.get("token_id") or ""),
                client_ip=request.client_ip,
                user_agent=request.header("user-agent")[:512],
            )
        raw_cookie = request.header("cookie")
        token = ""
        if raw_cookie:
            jar = SimpleCookie()
            try:
                jar.load(raw_cookie)
            except CookieError as exc:
                raise UnauthorizedError("Invalid session cookie") from exc
            morsel = jar.get("nexus_session")
            if morsel is not None:
                token = morsel.value
        if not token:
            raise UnauthorizedError("Authentication required")
        info = self.identity.resolve_session(token)
        user = dict(info["user"])
        role = "owner" if user.get("is_system_admin") else str(info["role"])
        return AuthContext(
            user=user,
            workspace_id=str(info["workspace_id"]),
            role=role,
            csrf_token=str(info["csrf_token"]),
            auth_kind="session",
            raw_token=token,
            client_ip=request.client_ip,
            user_agent=request.header("user-agent")[:512],
        )

    def _apply_workspace_selector(self, ctx: AuthContext, request: HttpRequest) -> None:
        header = request.header("x-workspace-id").strip()
        if not header or header == ctx.workspace_id:
            return
        if ctx.auth_kind == "api_token":
            raise NotFoundError("Workspace not found")
        target = validate_id(header, "workspace_id")
        if ctx.is_system_admin:
            self.identity.get_workspace(target)
            ctx.workspace_id = target
            ctx.role = "owner"
            return
        role = self.identity.get_membership(ctx.user_id, target)
        if not role:
            raise NotFoundError("Workspace not found")
        self.identity.get_workspace(target)
        ctx.workspace_id = target
        ctx.role = str(role)

    def _check_token_scope(self, ctx: AuthContext, method: str) -> None:
        if ctx.auth_kind != "api_token":
            return
        scopes = set(ctx.scopes)
        if "admin" in scopes:
            return
        needed = "read" if method in SAFE_METHODS else "write"
        if needed not in scopes:
            raise ForbiddenError("API token scope does not allow this action")

    def _check_role(self, ctx: AuthContext, min_role: str | None) -> None:
        if min_role is None:
            return
        if min_role == "system_admin":
            if not ctx.is_system_admin:
                raise ForbiddenError("System administrator role required")
            return
        if ctx.is_system_admin:
            return
        if ROLE_RANK.get(ctx.role, 0) < ROLE_RANK.get(min_role, 99):
            raise ForbiddenError(f"Role '{ctx.role}' cannot perform this action")

    def _audit_denial(
        self,
        ctx: AuthContext,
        request: HttpRequest,
        reason: str,
        *,
        action: str = "request.denied",
        risk: str = "MEDIUM",
    ) -> None:
        try:
            self.audit.append(
                ctx.workspace_id,
                actor=ctx.user_id,
                action=action,
                resource_type="api",
                resource_id=request.path[:100],
                risk=risk,
                outcome="denied",
                metadata={"method": request.method, "reason": str(reason)[:200]},
            )
        except Exception:
            pass

    def _ensure_workspace_access(
        self, ctx: AuthContext, workspace_id: str, min_role: str = "viewer"
    ) -> str:
        ws = validate_id(workspace_id, "workspace_id")
        if ctx.is_system_admin:
            self.identity.get_workspace(ws)
            return "owner"
        if ws == ctx.workspace_id:
            role = ctx.role
        else:
            role = self.identity.get_membership(ctx.user_id, ws) or ""
            if not role:
                raise NotFoundError("Workspace not found")
        if ROLE_RANK.get(role, 0) < ROLE_RANK.get(min_role, 99):
            raise ForbiddenError(f"Role '{role}' cannot perform this action")
        self.identity.get_workspace(ws)
        return role

    @staticmethod
    def _actor_role(ctx: AuthContext) -> str:
        return "owner" if ctx.is_system_admin else ctx.role

    # ------------------------------------------------------------------ small parsers
    def _limit_offset(
        self, query: dict[str, list[str]], *, default_limit: int = 50
    ) -> tuple[int, int]:
        limit = self._int_value(
            _query_first(query, "limit"),
            "limit",
            default_limit,
            minimum=1,
            maximum=self.config.max_pagination,
        )
        offset = self._int_value(
            _query_first(query, "offset"), "offset", 0, minimum=0, maximum=1_000_000_000
        )
        return limit, offset

    def _int_value(
        self,
        raw: Any,
        name: str,
        default: int,
        *,
        minimum: int,
        maximum: int,
    ) -> int:
        if raw is None or raw == "":
            return default
        if isinstance(raw, bool):
            raise ValidationError(f"{name} must be an integer", fields={name: "integer required"})
        try:
            value = int(raw)
        except (TypeError, ValueError) as exc:
            raise ValidationError(
                f"{name} must be an integer", fields={name: "integer required"}
            ) from exc
        return ensure_int(value, name, minimum=minimum, maximum=maximum)

    def _bool_query(
        self, query: dict[str, list[str]], name: str, default: bool = False
    ) -> bool:
        raw = _query_first(query, name)
        if raw is None or raw == "":
            return default
        low = raw.strip().lower()
        if low in ("1", "true", "yes", "on"):
            return True
        if low in ("0", "false", "no", "off"):
            return False
        raise ValidationError(f"{name} must be a boolean", fields={name: "invalid boolean"})

    def _workspaces_for_user(self, user: dict[str, Any]) -> list[dict[str, Any]]:
        if user.get("is_system_admin"):
            with self.store.connect() as conn:
                rows = conn.execute(
                    "SELECT w.id, w.name, w.slug, w.description, w.classification, "
                    "'owner' AS role FROM workspaces w ORDER BY w.name"
                ).fetchall()
            return [dict(row) for row in rows]
        return self.identity.list_workspaces_for_user(str(user["id"]))

    def _session_cookie(self, token: str, *, clear: bool = False) -> str:
        if clear:
            parts = [
                "nexus_session=",
                "HttpOnly",
                "SameSite=Strict",
                "Path=/",
                "Max-Age=0",
                "Expires=Thu, 01 Jan 1970 00:00:00 GMT",
            ]
        else:
            parts = [
                f"nexus_session={token}",
                "HttpOnly",
                "SameSite=Strict",
                "Path=/",
                f"Max-Age={int(self.config.session_ttl_s)}",
            ]
        if self.config.secure_cookies:
            parts.append("Secure")
        return "; ".join(parts)

    # ================================================================== handlers
    # Public
    def h_health(self, ctx, params, query, body) -> ApiResult:
        return ApiResult(
            {
                "status": "ok",
                "version": __version__,
                "service": "harness-nexus",
                "mode": "local-first",
                "time": utc_now(),
            }
        )

    def h_login(self, ctx, params, query, body) -> ApiResult:
        username = ensure_str(body.get("username"), "username", min_len=1, max_len=64)
        password = ensure_str(body.get("password"), "password", min_len=1, max_len=512)
        user = self.identity.authenticate(username, password)
        if user is None:
            self.logger.warning("auth.login_failed", username=username[:64])
            raise UnauthorizedError("Invalid username or password")
        workspaces = self._workspaces_for_user(user)
        if not workspaces:
            raise ForbiddenError("No workspace membership")
        requested = body.get("workspace_id")
        chosen: dict[str, Any] | None = None
        if requested is not None and requested != "":
            target = validate_id(requested, "workspace_id")
            chosen = next((item for item in workspaces if item["id"] == target), None)
            if chosen is None:
                raise ForbiddenError("Workspace not accessible")
        else:
            chosen = workspaces[0]
        workspace_id = str(chosen["id"])
        session = self.identity.create_session(
            str(user["id"]),
            workspace_id,
            ip=ctx.client_ip if ctx is not None else "",
            user_agent=(ctx.user_agent if ctx is not None else "") or "",
        )
        workspace = self.identity.get_workspace(workspace_id)
        cookie = self._session_cookie(str(session["token"]))
        return ApiResult(
            {
                "user": user,
                "workspaces": workspaces,
                "workspace": {**workspace, "role": chosen["role"]},
                "csrf_token": session["csrf_token"],
                "expires_at": session["expires_at"],
            },
            headers=[("Set-Cookie", cookie)],
        )

    def h_logout(self, ctx: AuthContext, params, query, body) -> ApiResult:
        if ctx.auth_kind == "session":
            self.identity.revoke_session(ctx.raw_token)
            try:
                self.audit.append(
                    ctx.workspace_id,
                    actor=ctx.user_id,
                    action="auth.logout",
                    resource_type="session",
                    resource_id="",
                    risk="LOW",
                )
            except Exception:
                pass
            return ApiResult(
                None, status=204, headers=[("Set-Cookie", self._session_cookie("", clear=True))]
            )
        if ctx.auth_kind == "api_token" and ctx.token_id:
            self.identity.revoke_api_token(ctx.workspace_id, ctx.token_id, actor=ctx.user_id)
        return ApiResult(None, status=204)

    def h_me(self, ctx: AuthContext, params, query, body) -> ApiResult:
        workspace = self.identity.get_workspace(ctx.workspace_id)
        return ApiResult(
            {
                "user": ctx.user,
                "workspaces": self._workspaces_for_user(ctx.user),
                "workspace": {**workspace, "role": ctx.role},
                "csrf_token": ctx.csrf_token if ctx.auth_kind == "session" else None,
                "auth_kind": ctx.auth_kind,
                "scopes": list(ctx.scopes),
            }
        )

    # ------------------------------------------------------------------ workspaces/members/users
    def h_list_workspaces(self, ctx: AuthContext, params, query, body) -> ApiResult:
        return ApiResult(self._workspaces_for_user(ctx.user))

    def h_create_workspace(self, ctx: AuthContext, params, query, body) -> ApiResult:
        kwargs: dict[str, Any] = {
            "owner_id": body.get("owner_id") or ctx.user_id,
            "description": body.get("description", ""),
            "classification": body.get("classification") or self.config.workspace_classification,
            "actor": ctx.user_id,
        }
        if body.get("slug"):
            kwargs["slug"] = body["slug"]
        workspace = self.identity.create_workspace(body.get("name"), **kwargs)
        return ApiResult(workspace, status=201)

    def h_get_workspace(self, ctx: AuthContext, params, query, body) -> ApiResult:
        workspace_id = params["workspace_id"]
        role = self._ensure_workspace_access(ctx, workspace_id, "viewer")
        workspace = self.identity.get_workspace(workspace_id)
        return ApiResult({**workspace, "role": role})

    def h_patch_workspace(self, ctx: AuthContext, params, query, body) -> ApiResult:
        workspace_id = params["workspace_id"]
        self._ensure_workspace_access(ctx, workspace_id, "admin")
        workspace = self.identity.update_workspace(
            workspace_id,
            actor=ctx.user_id,
            name=body.get("name") if "name" in body else None,
            description=body.get("description") if "description" in body else None,
            classification=body.get("classification") if "classification" in body else None,
            settings=body.get("settings") if "settings" in body else None,
        )
        return ApiResult(workspace)

    def _member_target_user_id(
        self, ctx: AuthContext, workspace_id: str, params, query, body
    ) -> str:
        raw = params.get("user_id") or _query_first(query, "user_id") or body.get("user_id")
        if not raw:
            raise ValidationError("user_id is required", fields={"user_id": "required"})
        return validate_id(raw, "user_id")

    def h_list_members(self, ctx: AuthContext, params, query, body) -> ApiResult:
        workspace_id = params["workspace_id"]
        self._ensure_workspace_access(ctx, workspace_id, "admin")
        return ApiResult(self.identity.list_members(workspace_id))

    def h_add_member(self, ctx: AuthContext, params, query, body) -> ApiResult:
        workspace_id = params["workspace_id"]
        self._ensure_workspace_access(ctx, workspace_id, "admin")
        user_id = body.get("user_id")
        if not user_id:
            username = body.get("username")
            if not username:
                raise ValidationError(
                    "user_id or username is required", fields={"user_id": "required"}
                )
            match = next(
                (
                    user
                    for user in self.identity.list_users()
                    if str(user["username"]).lower() == str(username).strip().lower()
                ),
                None,
            )
            if match:
                user_id = match["id"]
            else:
                password = body.get("password")
                if not password:
                    raise NotFoundError("User not found")
                created = self.identity.create_user(
                    username,
                    password,
                    display_name=str(body.get("display_name") or username),
                )
                user_id = created["id"]
        user_id = validate_id(user_id, "user_id")
        role = body.get("role", "member")
        result = self.identity.add_member(
            workspace_id,
            user_id,
            role,
            actor=ctx.user_id,
            actor_role=self._actor_role(ctx),
        )
        return ApiResult(result, status=201)

    def h_patch_member(self, ctx: AuthContext, params, query, body) -> ApiResult:
        workspace_id = params["workspace_id"]
        self._ensure_workspace_access(ctx, workspace_id, "admin")
        user_id = validate_id(params["user_id"], "user_id")
        result = self.identity.update_member_role(
            workspace_id,
            user_id,
            body.get("role"),
            actor=ctx.user_id,
            actor_role=self._actor_role(ctx),
        )
        return ApiResult(result)

    def h_delete_member(self, ctx: AuthContext, params, query, body) -> ApiResult:
        workspace_id = params["workspace_id"]
        self._ensure_workspace_access(ctx, workspace_id, "admin")
        user_id = self._member_target_user_id(ctx, workspace_id, params, query, body)
        self.identity.remove_member(
            workspace_id,
            user_id,
            actor=ctx.user_id,
            actor_role=self._actor_role(ctx),
        )
        return ApiResult(None, status=204)

    def h_list_tokens(self, ctx: AuthContext, params, query, body) -> ApiResult:
        workspace_id = params["workspace_id"]
        self._ensure_workspace_access(ctx, workspace_id, "admin")
        return ApiResult(self.identity.list_api_tokens(workspace_id))

    def h_create_token(self, ctx: AuthContext, params, query, body) -> ApiResult:
        workspace_id = params["workspace_id"]
        self._ensure_workspace_access(ctx, workspace_id, "admin")
        result = self.identity.create_api_token(
            workspace_id,
            body.get("user_id") or ctx.user_id,
            body.get("name"),
            scopes=body.get("scopes"),
            ttl_s=body.get("ttl_s"),
            actor=ctx.user_id,
        )
        return ApiResult(result, status=201)

    def h_revoke_token(self, ctx: AuthContext, params, query, body) -> ApiResult:
        workspace_id = params["workspace_id"]
        self._ensure_workspace_access(ctx, workspace_id, "admin")
        self.identity.revoke_api_token(
            workspace_id, params["token_id"], actor=ctx.user_id
        )
        return ApiResult(None, status=204)

    def h_list_users(self, ctx: AuthContext, params, query, body) -> ApiResult:
        return ApiResult(self.identity.list_users())

    def h_create_user(self, ctx: AuthContext, params, query, body) -> ApiResult:
        user = self.identity.create_user(
            body.get("username"),
            body.get("password"),
            display_name=str(body.get("display_name") or body.get("username") or ""),
            is_system_admin=bool(body.get("is_system_admin", False)),
        )
        return ApiResult(user, status=201)

    # ------------------------------------------------------------------ dashboard
    def h_dashboard(self, ctx: AuthContext, params, query, body) -> ApiResult:
        ws = ctx.workspace_id
        agents = self.agents.list_agents(ws, limit=self.config.max_pagination)
        experiments = self.forge.list_experiments(ws, limit=50)
        runs = self.benchmarks.list_runs(ws, limit=50)
        memories = self.memory.list(ws, limit=500)
        tools = self.tools.list_tools(ws, limit=500)
        workflows = self.workflows.list_workflows(ws, limit=20)
        executions = self.executions.list(ws, limit=200)
        approvals = self.policy.list_approvals(ws, status="pending", limit=100)
        findings = self.scanner.list_findings(ws, limit=500)
        events = self.events.list_events(ws, limit=12)
        audit_head = self.audit.head()
        cost = self.costs.summary(ws)
        budget = self.models.get_budget(ws)
        spend = round(self.models.spend(ws), 8)
        status_counts = Counter(str(item.get("status", "")) for item in executions)
        open_findings = [item for item in findings if item.get("status") == "open"]
        workspace = self.identity.get_workspace(ws)
        return ApiResult(
            {
                "workspace": {**workspace, "role": ctx.role},
                "counts": {
                    "agents": len(agents),
                    "experiments": len(experiments),
                    "benchmark_runs": len(runs),
                    "memories": len(memories),
                    "tools": len(tools),
                    "workflows": len(workflows),
                    "executions": len(executions),
                    "pending_approvals": len(approvals),
                    "open_findings": len(open_findings),
                    "open_blocking_findings": self.scanner.open_blocking_count(ws),
                    "secrets": len(self.secrets.list(ws)),
                },
                "cost": cost,
                "model_budget": {
                    "budget_usd": budget,
                    "spent_usd": spend,
                    "remaining_usd": None
                    if budget is None
                    else round(max(0.0, float(budget) - spend), 8),
                },
                "security": {
                    "audit_ok": audit_head.get("ok", False),
                    "audit_head": audit_head.get("head", ""),
                    "audit_entries": audit_head.get("entries", 0),
                    "open_blocking": self.scanner.open_blocking_count(ws),
                    "workbuddy_allowed": self.config.allow_workbuddy,
                    "pending_approvals": len(approvals),
                },
                "executions": {
                    "total": len(executions),
                    "by_status": dict(status_counts),
                },
                "recent_agents": agents[:5],
                "recent_experiments": experiments[:5],
                "recent_workflows": workflows[:5],
                "recent_events": events,
                "metrics": self.metrics.aggregate(ws),
            }
        )

    # ------------------------------------------------------------------ agent factory
    def h_list_agents(self, ctx: AuthContext, params, query, body) -> ApiResult:
        limit, offset = self._limit_offset(query)
        include_archived = self._bool_query(query, "include_archived", False)
        text = _query_first(query, "q") or _query_first(query, "query")
        items = self.agents.list_agents(
            ctx.workspace_id,
            include_archived=include_archived,
            query=text,
            limit=limit,
            offset=offset,
        )
        return ApiResult(items, meta={"limit": limit, "offset": offset, "count": len(items)})

    def h_create_agent(self, ctx: AuthContext, params, query, body) -> ApiResult:
        agent = self.agents.create_agent(
            ctx.workspace_id,
            body.get("name"),
            template=body.get("template", "general"),
            description=body.get("description", ""),
            config=body.get("config"),
            harness=body.get("harness"),
            slug=body.get("slug"),
            created_by=ctx.user_id,
            actor=ctx.user_id,
        )
        return ApiResult(agent, status=201)

    def h_get_agent(self, ctx: AuthContext, params, query, body) -> ApiResult:
        return ApiResult(self.agents.get_agent(ctx.workspace_id, params["agent_id"]))

    def h_update_agent(self, ctx: AuthContext, params, query, body) -> ApiResult:
        kwargs: dict[str, Any] = {}
        for key in ("name", "description", "config", "harness"):
            if key in body:
                kwargs[key] = body[key]
        if "message" in body:
            kwargs["message"] = body["message"]
        agent = self.agents.update_agent(
            ctx.workspace_id,
            params["agent_id"],
            actor=ctx.user_id,
            **kwargs,
        )
        return ApiResult(agent)

    def h_delete_agent(self, ctx: AuthContext, params, query, body) -> ApiResult:
        self.agents.delete_agent(
            ctx.workspace_id, params["agent_id"], actor=ctx.user_id
        )
        return ApiResult(None, status=204)

    def h_agent_versions(self, ctx: AuthContext, params, query, body) -> ApiResult:
        return ApiResult(self.agents.list_versions(ctx.workspace_id, params["agent_id"]))

    def h_agent_skills(self, ctx: AuthContext, params, query, body) -> ApiResult:
        agent = self.agents.get_agent(ctx.workspace_id, params["agent_id"])
        return ApiResult(self.tools.load_skills(agent))

    def h_validate_harness(self, ctx: AuthContext, params, query, body) -> ApiResult:
        agent = self.agents.get_agent(ctx.workspace_id, params["agent_id"])
        tree = body.get("harness") if "harness" in body else body
        if not isinstance(tree, dict):
            raise ValidationError("harness must be an object", fields={"harness": "object required"})
        validation = self.agents.surface.validate(tree)
        return ApiResult({"agent_id": agent["id"], "validation": validation})

    def h_rollback_agent(self, ctx: AuthContext, params, query, body) -> ApiResult:
        version = body.get("version", body.get("target_version"))
        agent = self.agents.rollback_version(
            ctx.workspace_id,
            params["agent_id"],
            version,
            actor=ctx.user_id,
            reason=str(body.get("reason", "")),
        )
        return ApiResult(agent)

    def h_clone_agent(self, ctx: AuthContext, params, query, body) -> ApiResult:
        agent = self.agents.clone_agent(
            ctx.workspace_id,
            params["agent_id"],
            body.get("name"),
            actor=ctx.user_id,
        )
        return ApiResult(agent, status=201)

    def h_export_agent(self, ctx: AuthContext, params, query, body) -> ApiResult:
        return ApiResult(self.agents.export_agent(ctx.workspace_id, params["agent_id"]))

    def h_import_agent(self, ctx: AuthContext, params, query, body) -> ApiResult:
        payload: Any = body
        if isinstance(body.get("export"), dict):
            payload = body["export"]
        elif isinstance(body.get("payload"), dict) and "format" not in body:
            payload = body["payload"]
        agent = self.agents.import_agent(ctx.workspace_id, payload, actor=ctx.user_id)
        return ApiResult(agent, status=201)

    # ------------------------------------------------------------------ forge
    def h_list_experiments(self, ctx: AuthContext, params, query, body) -> ApiResult:
        limit, offset = self._limit_offset(query)
        items = self.forge.list_experiments(
            ctx.workspace_id,
            agent_id=_query_first(query, "agent_id"),
            limit=limit,
            offset=offset,
        )
        return ApiResult(items, meta={"limit": limit, "offset": offset, "count": len(items)})

    def h_create_experiment(self, ctx: AuthContext, params, query, body) -> ApiResult:
        experiment = self.forge.run(
            ctx.workspace_id,
            body.get("agent_id"),
            name=body.get("name", "forge-experiment"),
            mode=body.get("mode", "parallel"),
            k=body.get("k", 2),
            generations=body.get("generations", 1),
            seed=body.get("seed", 0),
            objectives=body.get("objectives"),
            constraints=body.get("constraints"),
            actor=ctx.user_id,
            actor_role=ctx.role,
            actor_kind="user",
        )
        return ApiResult(experiment, status=201)

    def h_get_experiment(self, ctx: AuthContext, params, query, body) -> ApiResult:
        return ApiResult(self.forge.get_experiment(ctx.workspace_id, params["experiment_id"]))

    def h_promote_experiment(self, ctx: AuthContext, params, query, body) -> ApiResult:
        label = (
            body.get("candidate_label")
            or body.get("label")
            or body.get("candidate")
        )
        result = self.forge.promote(
            ctx.workspace_id,
            params["experiment_id"],
            candidate_label=label,
            actor=ctx.user_id,
        )
        return ApiResult(result)

    def h_rollback_experiment(self, ctx: AuthContext, params, query, body) -> ApiResult:
        result = self.forge.rollback(
            ctx.workspace_id,
            params["experiment_id"],
            actor=ctx.user_id,
            reason=str(body.get("reason", "")),
        )
        return ApiResult(result)

    # ------------------------------------------------------------------ mesh/workflows
    def h_list_mesh_runs(self, ctx: AuthContext, params, query, body) -> ApiResult:
        limit, offset = self._limit_offset(query)
        workflows = self.workflows.list_workflows(
            ctx.workspace_id, limit=limit, offset=offset
        )
        runs = [item for item in workflows if str(item.get("name", "")).startswith("Mesh:")]
        return ApiResult(
            runs, meta={"limit": limit, "offset": offset, "count": len(runs)}
        )

    def h_mesh_run(self, ctx: AuthContext, params, query, body) -> ApiResult:
        result = self.mesh.run(
            ctx.workspace_id,
            body.get("objective"),
            roles=body.get("roles"),
            budget_usd=body.get("budget_usd", 1.0),
            max_depth=body.get("max_depth", 3),
            task_plan=body.get("task_plan"),
            actor=ctx.user_id,
            actor_role=ctx.role,
            actor_kind="user",
        )
        return ApiResult(result, status=201)

    def h_mesh_run_detail(self, ctx: AuthContext, params, query, body) -> ApiResult:
        workflow = self.workflows.get_workflow(
            ctx.workspace_id, params["workflow_id"], include_tasks=True
        )
        messages = self.mesh.list_messages(
            ctx.workspace_id, workflow_id=params["workflow_id"], limit=500
        )
        delegations = self.mesh.list_delegations(
            ctx.workspace_id, workflow_id=params["workflow_id"], limit=500
        )
        return ApiResult(
            {"run": workflow, "messages": messages, "delegations": delegations}
        )

    def h_mesh_messages(self, ctx: AuthContext, params, query, body) -> ApiResult:
        limit, offset = self._limit_offset(query)
        items = self.mesh.list_messages(
            ctx.workspace_id,
            workflow_id=_query_first(query, "workflow_id"),
            limit=limit,
            offset=offset,
        )
        return ApiResult(items, meta={"limit": limit, "offset": offset, "count": len(items)})

    def h_mesh_delegations(self, ctx: AuthContext, params, query, body) -> ApiResult:
        limit, _ = self._limit_offset(query)
        items = self.mesh.list_delegations(
            ctx.workspace_id,
            workflow_id=_query_first(query, "workflow_id"),
            limit=limit,
        )
        return ApiResult(items, meta={"count": len(items)})

    def h_list_workflows(self, ctx: AuthContext, params, query, body) -> ApiResult:
        limit, offset = self._limit_offset(query)
        items = self.workflows.list_workflows(
            ctx.workspace_id,
            status=_query_first(query, "status"),
            limit=limit,
            offset=offset,
        )
        return ApiResult(items, meta={"limit": limit, "offset": offset, "count": len(items)})

    def h_create_workflow(self, ctx: AuthContext, params, query, body) -> ApiResult:
        workflow = self.workflows.create_workflow(
            ctx.workspace_id,
            body.get("name"),
            body.get("definition"),
            actor=ctx.user_id,
            input_data=body.get("input"),
        )
        return ApiResult(workflow, status=201)

    def h_get_workflow(self, ctx: AuthContext, params, query, body) -> ApiResult:
        return ApiResult(
            self.workflows.get_workflow(
                ctx.workspace_id, params["workflow_id"], include_tasks=True
            )
        )

    # ------------------------------------------------------------------ memory
    def h_list_memory(self, ctx: AuthContext, params, query, body) -> ApiResult:
        limit, offset = self._limit_offset(query)
        text = _query_first(query, "q") or _query_first(query, "query")
        kind = _query_first(query, "kind")
        kinds_raw = _query_first(query, "kinds")
        kinds = (
            [part.strip() for part in kinds_raw.split(",") if part.strip()]
            if kinds_raw
            else ([kind] if kind else None)
        )
        if text:
            items = self.memory.search(
                ctx.workspace_id, text, kinds=kinds, limit=limit
            )
            meta = {"limit": limit, "offset": 0, "count": len(items), "query": text}
        else:
            items = self.memory.list(
                ctx.workspace_id,
                kind=kind,
                status=_query_first(query, "status"),
                tag=_query_first(query, "tag"),
                subject=_query_first(query, "subject"),
                limit=limit,
                offset=offset,
            )
            meta = {"limit": limit, "offset": offset, "count": len(items)}
        return ApiResult(items, meta=meta)

    def h_create_memory(self, ctx: AuthContext, params, query, body) -> ApiResult:
        kwargs: dict[str, Any] = {
            "kind": body.get("kind"),
            "content": body.get("content"),
            "actor": ctx.user_id,
        }
        for key in (
            "key",
            "subject",
            "predicate",
            "source",
            "expires_at",
            "ttl_s",
            "confidence",
            "importance",
            "provenance",
            "tags",
        ):
            if key in body and body[key] is not None:
                kwargs[key] = body[key]
        if body.get("object") is not None:
            kwargs["object_value"] = body["object"]
        elif body.get("object_value") is not None:
            kwargs["object_value"] = body["object_value"]
        entry = self.memory.add(ctx.workspace_id, **kwargs)
        return ApiResult(entry, status=201)

    def h_memory_graph(self, ctx: AuthContext, params, query, body) -> ApiResult:
        include_inactive = self._bool_query(query, "include_inactive", True)
        return ApiResult(
            self.memory.graph(ctx.workspace_id, include_inactive=include_inactive)
        )

    def h_memory_contradictions(self, ctx: AuthContext, params, query, body) -> ApiResult:
        return ApiResult(self.memory.contradictions(ctx.workspace_id))

    def h_get_memory(self, ctx: AuthContext, params, query, body) -> ApiResult:
        return ApiResult(self.memory.get(ctx.workspace_id, params["memory_id"]))

    def h_update_memory(self, ctx: AuthContext, params, query, body) -> ApiResult:
        kwargs: dict[str, Any] = {"actor": ctx.user_id}
        for key in ("content", "confidence", "importance", "tags", "expires_at", "ttl_s", "reason"):
            if key in body and body[key] is not None:
                kwargs[key] = body[key]
        if body.get("object") is not None:
            kwargs["object_value"] = body["object"]
        elif body.get("object_value") is not None:
            kwargs["object_value"] = body["object_value"]
        entry = self.memory.update(ctx.workspace_id, params["memory_id"], **kwargs)
        return ApiResult(entry)

    def h_delete_memory(self, ctx: AuthContext, params, query, body) -> ApiResult:
        memory_id = params["memory_id"]
        if self._bool_query(query, "forget", False):
            self.memory.forget(ctx.workspace_id, memory_id, actor=ctx.user_id)
            return ApiResult({"id": memory_id, "forgotten": True})
        entry = self.memory.invalidate(
            ctx.workspace_id,
            memory_id,
            reason=str(_query_first(query, "reason", "") or ""),
            actor=ctx.user_id,
        )
        return ApiResult(entry)

    def h_link_memory(self, ctx: AuthContext, params, query, body) -> ApiResult:
        target = body.get("to_id") or body.get("target_id")
        relation = self.memory.link(
            ctx.workspace_id,
            params["memory_id"],
            target,
            relation=str(body.get("relation", "related")),
            weight=body.get("weight", 1.0),
            actor=ctx.user_id,
        )
        return ApiResult(relation, status=201)

    def h_memory_history(self, ctx: AuthContext, params, query, body) -> ApiResult:
        return ApiResult(self.memory.history(ctx.workspace_id, params["memory_id"]))

    def h_memory_neighbors(self, ctx: AuthContext, params, query, body) -> ApiResult:
        depth = self._int_value(
            _query_first(query, "depth"), "depth", 1, minimum=1, maximum=5
        )
        limit = self._int_value(
            _query_first(query, "limit"),
            "limit",
            20,
            minimum=1,
            maximum=self.config.max_pagination,
        )
        return ApiResult(
            self.memory.neighbors(ctx.workspace_id, params["memory_id"], depth=depth, limit=limit)
        )

    def h_resolve_memory(self, ctx: AuthContext, params, query, body) -> ApiResult:
        result = self.memory.resolve_contradiction(
            ctx.workspace_id,
            params["memory_id"],
            actor=ctx.user_id,
            reason=str(body.get("reason", "")),
        )
        return ApiResult(result)

    def h_forget_memory(self, ctx: AuthContext, params, query, body) -> ApiResult:
        self.memory.forget(ctx.workspace_id, params["memory_id"], actor=ctx.user_id)
        return ApiResult({"id": params["memory_id"], "forgotten": True})

    # ------------------------------------------------------------------ benchmarks
    def h_list_benchmarks(self, ctx: AuthContext, params, query, body) -> ApiResult:
        self.benchmarks.ensure_builtin_suites(ctx.workspace_id)
        return ApiResult(self.benchmarks.list_benchmarks(ctx.workspace_id))

    def h_create_benchmark(self, ctx: AuthContext, params, query, body) -> ApiResult:
        benchmark = self.benchmarks.create_benchmark(
            ctx.workspace_id,
            body.get("name"),
            description=str(body.get("description", "")),
            suites=body.get("suites"),
            actor=ctx.user_id,
        )
        return ApiResult(benchmark, status=201)

    def h_list_benchmark_runs(self, ctx: AuthContext, params, query, body) -> ApiResult:
        limit, offset = self._limit_offset(query)
        runs = self.benchmarks.list_runs(
            ctx.workspace_id,
            benchmark_id=_query_first(query, "benchmark_id"),
            limit=limit,
            offset=offset,
        )
        return ApiResult(runs, meta={"limit": limit, "offset": offset, "count": len(runs)})

    def h_run_benchmark(self, ctx: AuthContext, params, query, body) -> ApiResult:
        benchmark_ref = (
            body.get("benchmark") or body.get("benchmark_id") or "nexus-full"
        )
        if "workbuddy" in str(benchmark_ref).lower():
            enforce_workbuddy_allowed(self.config.allow_workbuddy)
            raise NotFoundError(
                "WorkBuddy-Bench is not installed; install it explicitly upstream"
            )
        run = self.benchmarks.run(
            ctx.workspace_id,
            benchmark_ref,
            body.get("agent_id"),
            agent_version=body.get("agent_version"),
            seed=body.get("seed", 42),
            actor=ctx.user_id,
            actor_role=ctx.role,
            actor_kind="user",
        )
        return ApiResult(run, status=201)

    def h_get_benchmark_run(self, ctx: AuthContext, params, query, body) -> ApiResult:
        run = self.benchmarks.get_run(ctx.workspace_id, params["run_id"])
        report = self.benchmarks.report(ctx.workspace_id, params["run_id"])
        return ApiResult({"run": run, "report": report})

    def h_compare_benchmarks(self, ctx: AuthContext, params, query, body) -> ApiResult:
        comparison = self.benchmarks.compare(
            ctx.workspace_id,
            body.get("baseline_run_id"),
            body.get("candidate_run_id"),
            tolerance=body.get("tolerance", 0.01),
        )
        return ApiResult(comparison)

    def h_workbuddy_benchmark(self, ctx: AuthContext, params, query, body) -> ApiResult:
        enforce_workbuddy_allowed(self.config.allow_workbuddy)
        raise NotFoundError(
            "WorkBuddy-Bench is not installed; install it explicitly upstream"
        )

    def h_workbuddy_status(self, ctx: AuthContext, params, query, body) -> ApiResult:
        info = dict(RESTRICTED_COMPONENTS["workbuddy-bench"])
        return ApiResult(
            {
                "allowed": self.config.allow_workbuddy,
                "restricted": True,
                "bundled": False,
                "enabled_by_default": False,
                "component": info,
            }
        )

    # ------------------------------------------------------------------ security
    def h_security_overview(self, ctx: AuthContext, params, query, body) -> ApiResult:
        ws = ctx.workspace_id
        pending = self.policy.list_approvals(ws, status="pending", limit=100)
        findings = self.scanner.list_findings(ws, limit=500)
        open_findings = [item for item in findings if item.get("status") == "open"]
        by_severity = {severity: 0 for severity in ("LOW", "MEDIUM", "HIGH", "CRITICAL")}
        open_by_severity = {severity: 0 for severity in ("LOW", "MEDIUM", "HIGH", "CRITICAL")}
        for item in findings:
            sev = str(item.get("severity", "LOW"))
            if sev in by_severity:
                by_severity[sev] += 1
        for item in open_findings:
            sev = str(item.get("severity", "LOW"))
            if sev in open_by_severity:
                open_by_severity[sev] += 1
        secrets_list = self.secrets.list(ws)
        workbuddy = dict(RESTRICTED_COMPONENTS["workbuddy-bench"])
        return ApiResult(
            {
                "policy": {
                    "risk_matrix": RISK_MATRIX,
                    "critical_hard_deny": sorted(CRITICAL_HARD_DENY),
                    "agent_self_authorization": "forbidden",
                },
                "findings": {
                    "total": len(findings),
                    "open": len(open_findings),
                    "open_blocking": self.scanner.open_blocking_count(ws),
                    "by_severity": by_severity,
                    "open_by_severity": open_by_severity,
                    "recent": findings[:25],
                },
                "approvals": {"pending": len(pending), "items": pending},
                "audit": self.audit.head(),
                "secrets": {"count": len(secrets_list), "items": secrets_list},
                "workbuddy": {
                    "restricted": True,
                    "allowed": self.config.allow_workbuddy,
                    "bundled": False,
                    "component": workbuddy,
                },
                "sandbox": {
                    "shell": False,
                    "network_default": "deny",
                    "timeout_s": self.config.sandbox_timeout_s,
                },
            }
        )

    def h_security_scan(self, ctx: AuthContext, params, query, body) -> ApiResult:
        ws = ctx.workspace_id
        if body.get("agent_id"):
            agent = self.agents.get_agent(ws, body["agent_id"])
            result = self.scanner.scan_workspace_harness(
                ws,
                agent["harness"],
                actor=ctx.user_id,
                source=f"agent:{agent['id']}",
            )
            return ApiResult(result)
        if "harness" in body:
            result = self.scanner.scan_workspace_harness(
                ws,
                body["harness"],
                actor=ctx.user_id,
                persist=True,
                source=str(body.get("source", "api-harness")),
            )
            return ApiResult(result)
        result = self.scanner.scan_repository(
            self.config.root, include_tests=bool(body.get("include_tests", False))
        )
        persisted = 0
        if body.get("persist"):
            persisted = self.scanner.record_findings(
                ws, result["scan_id"], result["findings"], actor=ctx.user_id
            )
        result["persisted"] = persisted
        return ApiResult(result)

    def h_list_approvals(self, ctx: AuthContext, params, query, body) -> ApiResult:
        limit, _ = self._limit_offset(query)
        items = self.policy.list_approvals(
            ctx.workspace_id, status=_query_first(query, "status"), limit=limit
        )
        return ApiResult(items, meta={"count": len(items)})

    def h_create_approval(self, ctx: AuthContext, params, query, body) -> ApiResult:
        ws = ctx.workspace_id
        if "decision" in body:
            if not ctx.is_system_admin and ctx.role not in ("admin", "owner"):
                raise ForbiddenError("Only workspace admins or owners may decide approvals")
            approval_id = body.get("approval_id") or body.get("id")
            result = self.policy.decide_approval(
                ws,
                approval_id,
                approver_user_id=ctx.user_id,
                approver_role=self._actor_role(ctx),
                decision=body.get("decision"),
                reason=str(body.get("reason", "")),
            )
            return ApiResult(result)
        approval = self.policy.request_approval(
            ws,
            action=body.get("action"),
            risk=body.get("risk", "HIGH"),
            requested_by=ctx.user_id,
            requester_agent=str(body.get("requester_agent", "")),
            payload=body.get("payload") if isinstance(body.get("payload"), dict) else {},
            resource_type=str(body.get("resource_type", "")),
            resource_id=str(body.get("resource_id", "")),
            ttl_s=body.get("ttl_s", 3600),
        )
        return ApiResult(approval, status=201)

    def _audit_response(self, ctx: AuthContext, data: dict[str, Any]) -> ApiResult:
        op = str(data.get("op") or "").strip().lower()
        if op == "verify":
            verify = self.audit.verify()
            return ApiResult({"verify": verify, "head": self.audit.head()})
        is_admin = ctx.is_system_admin or ctx.role in ("admin", "owner")
        full_raw = data.get("full")
        full = bool(
            full_raw
            and str(full_raw).strip().lower() not in ("0", "false", "no", "off", "")
        )
        if full and not is_admin:
            raise ForbiddenError("Full audit metadata requires workspace admin")
        limit = self._int_value(
            data.get("limit"),
            "limit",
            50,
            minimum=1,
            maximum=self.config.max_pagination,
        )
        offset = self._int_value(
            data.get("offset"), "offset", 0, minimum=0, maximum=1_000_000_000
        )
        action = data.get("action_filter") or data.get("action") or None
        risk = data.get("risk") or None
        entries = self.audit.list_entries(
            ctx.workspace_id,
            limit=limit,
            offset=offset,
            action=action if isinstance(action, str) and action else None,
            risk=risk if isinstance(risk, str) and risk else None,
        )
        if not is_admin:
            entries = [
                {**entry, "metadata": redact_obj(entry.get("metadata") or {})}
                for entry in entries
            ]
        verify = self.audit.verify()
        head = {
            "head": verify.get("head", ""),
            "entries": verify.get("checked", 0),
            "ok": bool(verify.get("ok")),
        }
        return ApiResult(
            {
                "entries": entries,
                "head": head,
                "verified": bool(verify.get("ok")),
                "full": full,
                "limit": limit,
                "offset": offset,
            }
        )

    def h_audit_get(self, ctx: AuthContext, params, query, body) -> ApiResult:
        flat = {key: values[0] for key, values in query.items() if values}
        return self._audit_response(ctx, flat)

    def h_audit_post(self, ctx: AuthContext, params, query, body) -> ApiResult:
        return self._audit_response(ctx, body)

    # ------------------------------------------------------------------ models
    def h_list_providers(self, ctx: AuthContext, params, query, body) -> ApiResult:
        return ApiResult(self.models.list_providers(ctx.workspace_id))

    def h_create_provider(self, ctx: AuthContext, params, query, body) -> ApiResult:
        provider = self.models.create_provider(
            ctx.workspace_id,
            body.get("name"),
            body.get("kind"),
            body.get("base_url"),
            body.get("model"),
            capabilities=body.get("capabilities"),
            cost_in_per_1k=body.get("cost_in_per_1k", 0.0),
            cost_out_per_1k=body.get("cost_out_per_1k", 0.0),
            latency_ms=body.get("latency_ms", 50.0),
            secret_ref=str(body.get("secret_ref") or ""),
            config=body.get("config"),
            enabled=body.get("enabled", True),
            actor=ctx.user_id,
            actor_role=ctx.role,
        )
        return ApiResult(provider, status=201)

    def h_update_provider(self, ctx: AuthContext, params, query, body) -> ApiResult:
        kwargs: dict[str, Any] = {}
        for key in (
            "base_url",
            "model",
            "capabilities",
            "cost_in_per_1k",
            "cost_out_per_1k",
            "latency_ms",
            "enabled",
            "secret_ref",
        ):
            if key in body:
                kwargs[key] = body[key]
        provider = self.models.update_provider(
            ctx.workspace_id,
            params["provider_id"],
            actor=ctx.user_id,
            actor_role=ctx.role,
            **kwargs,
        )
        return ApiResult(provider)

    def h_test_provider(self, ctx: AuthContext, params, query, body) -> ApiResult:
        provider = self.models.get_provider(ctx.workspace_id, params["provider_id"])
        secret_ok = True
        if provider.get("secret_ref"):
            secret_ok = self.secrets.exists(
                ctx.workspace_id, str(provider["secret_ref"])
            )
        return ApiResult(
            {
                "provider": provider,
                "validated": bool(provider.get("base_url") and provider.get("model") and secret_ok),
                "secret_available": secret_ok,
                "reachable": None,
                "note": "Static validation only; call /api/v1/models/route-test for a live routed call.",
            }
        )

    def h_route_test(self, ctx: AuthContext, params, query, body) -> ApiResult:
        messages = body.get("messages")
        if messages is None and body.get("prompt") is not None:
            messages = [{"role": "user", "content": body.get("prompt")}]
        kwargs: dict[str, Any] = {}
        for key in (
            "capability",
            "temperature",
            "max_tokens",
            "max_cost_usd",
            "use_cache",
            "cache_ttl_s",
        ):
            if key in body and body[key] is not None:
                kwargs[key] = body[key]
        result = self.models.route(
            ctx.workspace_id,
            messages,
            actor=ctx.user_id,
            **kwargs,
        )
        return ApiResult(result)

    def h_get_budget(self, ctx: AuthContext, params, query, body) -> ApiResult:
        budget = self.models.get_budget(ctx.workspace_id)
        spent = round(self.models.spend(ctx.workspace_id), 8)
        return ApiResult(
            {
                "budget_usd": budget,
                "spent_usd": spent,
                "remaining_usd": None
                if budget is None
                else round(max(0.0, float(budget) - spent), 8),
            }
        )

    def h_set_budget(self, ctx: AuthContext, params, query, body) -> ApiResult:
        result = self.models.set_budget(
            ctx.workspace_id, body.get("budget_usd"), actor=ctx.user_id
        )
        return ApiResult(result)

    # ------------------------------------------------------------------ tools/plugins/skills
    def h_list_tools(self, ctx: AuthContext, params, query, body) -> ApiResult:
        include_disabled = self._bool_query(query, "include_disabled", True)
        limit, _ = self._limit_offset(query, default_limit=200)
        items = self.tools.list_tools(
            ctx.workspace_id, include_disabled=include_disabled, limit=limit
        )
        return ApiResult(items, meta={"count": len(items)})

    def h_register_plugin(self, ctx: AuthContext, params, query, body) -> ApiResult:
        manifest = body["manifest"] if "manifest" in body else body
        result = self.tools.register_plugin(
            ctx.workspace_id,
            manifest,
            actor=ctx.user_id,
            provenance={"registered_by": ctx.user_id},
        )
        return ApiResult(result, status=201)

    def h_update_tool(self, ctx: AuthContext, params, query, body) -> ApiResult:
        kwargs: dict[str, Any] = {}
        for key in ("enabled", "description", "risk", "permissions"):
            if key in body:
                kwargs[key] = body[key]
        result = self.tools.update_tool(
            ctx.workspace_id, params["name"], actor=ctx.user_id, **kwargs
        )
        return ApiResult(result)

    def h_invoke_tool(self, ctx: AuthContext, params, query, body) -> ApiResult:
        permissions = body.get("permissions")
        if permissions is None:
            permissions = ["*"]
        arguments = body.get("arguments")
        if arguments is None:
            arguments = {}
        result = self.tools.invoke(
            ctx.workspace_id,
            params["name"],
            arguments,
            actor=ctx.user_id,
            actor_kind="user",
            actor_role=ctx.role,
            permissions=permissions,
            allowed_tools=body.get("allowed_tools"),
            approval_id=body.get("approval_id"),
            approval_token=body.get("approval_token"),
            requester_agent=str(body.get("requester_agent", "")),
        )
        return ApiResult(result)

    def h_list_plugins(self, ctx: AuthContext, params, query, body) -> ApiResult:
        return ApiResult(self.tools.list_plugins(ctx.workspace_id))

    def h_list_skills(self, ctx: AuthContext, params, query, body) -> ApiResult:
        items: list[dict[str, Any]] = []
        for agent in self.agents.list_agents(
            ctx.workspace_id, limit=self.config.max_pagination
        ):
            full = self.agents.get_agent(ctx.workspace_id, agent["id"])
            for skill in self.tools.load_skills(full):
                entry = dict(skill)
                entry["agent_id"] = agent["id"]
                entry["agent_name"] = agent["name"]
                entry["agent_version"] = agent["current_version"]
                items.append(entry)
        return ApiResult(items, meta={"count": len(items)})

    # ------------------------------------------------------------------ executions/observability
    def h_list_executions(self, ctx: AuthContext, params, query, body) -> ApiResult:
        limit, offset = self._limit_offset(query)
        items = self.executions.list(
            ctx.workspace_id,
            kind=_query_first(query, "kind"),
            status=_query_first(query, "status"),
            workflow_id=_query_first(query, "workflow_id"),
            limit=limit,
            offset=offset,
        )
        return ApiResult(items, meta={"limit": limit, "offset": offset, "count": len(items)})

    def h_get_execution(self, ctx: AuthContext, params, query, body) -> ApiResult:
        execution = self.executions.get(ctx.workspace_id, params["execution_id"])
        trace = None
        trace_id = str(execution.get("trace_id") or "")
        if trace_id:
            try:
                trace = self.tracer.get_trace(ctx.workspace_id, trace_id)
            except NotFoundError:
                trace = None
        spans = trace.get("spans", []) if isinstance(trace, dict) else []
        return ApiResult({"execution": execution, "trace": trace, "spans": spans})

    def h_timeline(self, ctx: AuthContext, params, query, body) -> ApiResult:
        limit, _ = self._limit_offset(query, default_limit=100)
        return ApiResult(timeline(self.store, ctx.workspace_id, limit=limit))

    def h_metrics(self, ctx: AuthContext, params, query, body) -> ApiResult:
        return ApiResult(self.metrics.aggregate(ctx.workspace_id))

    def h_costs(self, ctx: AuthContext, params, query, body) -> ApiResult:
        summary = self.costs.summary(ctx.workspace_id)
        budget = self.models.get_budget(ctx.workspace_id)
        spend = round(self.models.spend(ctx.workspace_id), 8)
        return ApiResult(
            {
                **summary,
                "budget_usd": budget,
                "model_spent_usd": spend,
                "remaining_usd": None
                if budget is None
                else round(max(0.0, float(budget) - spend), 8),
            }
        )

    def h_list_events(self, ctx: AuthContext, params, query, body) -> ApiResult:
        limit, _ = self._limit_offset(query, default_limit=100)
        after_id = self._int_value(
            _query_first(query, "after_id"),
            "after_id",
            0,
            minimum=0,
            maximum=2**62,
        )
        items = self.events.list_events(
            ctx.workspace_id,
            after_id=after_id,
            event_type=_query_first(query, "event_type") or _query_first(query, "type"),
            limit=limit,
        )
        return ApiResult(items, meta={"count": len(items)})

    def h_list_spans(self, ctx: AuthContext, params, query, body) -> ApiResult:
        limit, _ = self._limit_offset(query, default_limit=200)
        items = self.tracer.list_spans(
            ctx.workspace_id, trace_id=_query_first(query, "trace_id"), limit=limit
        )
        return ApiResult(items, meta={"count": len(items)})

    def h_get_trace(self, ctx: AuthContext, params, query, body) -> ApiResult:
        return ApiResult(self.tracer.get_trace(ctx.workspace_id, params["trace_id"]))

    def h_logs(self, ctx: AuthContext, params, query, body) -> ApiResult:
        limit, _ = self._limit_offset(query, default_limit=100)
        items = self.logger.recent(limit=limit)
        return ApiResult(items, meta={"count": len(items)})

    def h_diagnostics(self, ctx: AuthContext, params, query, body) -> ApiResult:
        report = self.diagnostics.report()
        report["deployment"] = self.local_deployment.prepare()
        report["workbuddy"] = {
            "restricted": True,
            "allowed": self.config.allow_workbuddy,
            "bundled": False,
        }
        report["rate_limits"] = {
            "api_per_min": self.config.rate_limit_per_min,
            "login_per_min": self.config.login_rate_limit_per_min,
        }
        return ApiResult(report)

    # ------------------------------------------------------------------ config
    def h_get_config(self, ctx: AuthContext, params, query, body) -> ApiResult:
        workspace = self.identity.get_workspace(ctx.workspace_id)
        return ApiResult(
            {
                "workspace": workspace,
                "role": ctx.role,
                "classification": workspace["classification"],
                "settings": workspace.get("settings", {}),
                "runtime": {
                    "host": self.config.host,
                    "port": self.config.port,
                    "secure_cookies": self.config.secure_cookies,
                    "session_ttl_s": self.config.session_ttl_s,
                    "api_token_ttl_s": self.config.api_token_ttl_s,
                    "max_body_bytes": self.config.max_body_bytes,
                    "rate_limit_per_min": self.config.rate_limit_per_min,
                    "login_rate_limit_per_min": self.config.login_rate_limit_per_min,
                    "sandbox_timeout_s": self.config.sandbox_timeout_s,
                    "forge_max_k": self.config.forge_max_k,
                    "forge_max_generations": self.config.forge_max_generations,
                    "allow_workbuddy": self.config.allow_workbuddy,
                    "allow_remote_insecure_loopback": self.config.allow_remote_insecure_loopback,
                    "workspace_classification": self.config.workspace_classification,
                },
            }
        )

    def h_patch_config(self, ctx: AuthContext, params, query, body) -> ApiResult:
        kwargs: dict[str, Any] = {"actor": ctx.user_id}
        for key in ("name", "description", "classification", "settings"):
            if key in body:
                kwargs[key] = body[key]
        workspace = self.identity.update_workspace(ctx.workspace_id, **kwargs)
        return ApiResult({"workspace": workspace, "classification": workspace["classification"]})

    # ------------------------------------------------------------------ hybrid deployment
    def h_deploy_local(self, ctx: AuthContext, params, query, body) -> ApiResult:
        return ApiResult(self.local_deployment.prepare())

    def h_list_workers(self, ctx: AuthContext, params, query, body) -> ApiResult:
        include_revoked = self._bool_query(query, "include_revoked", False)
        workers = self.deployer.list_workers(
            ctx.workspace_id, include_revoked=include_revoked
        )
        return ApiResult(workers, meta={"count": len(workers)})

    def h_register_worker(self, ctx: AuthContext, params, query, body) -> ApiResult:
        result = self.deployer.register_worker(
            ctx.workspace_id,
            body.get("name"),
            body.get("endpoint"),
            ttl_s=body.get("ttl_s", 600),
            loopback_opt_in=bool(body.get("loopback_opt_in", False)),
            actor=ctx.user_id,
            actor_role=ctx.role,
        )
        return ApiResult(result, status=201)

    def h_revoke_worker(self, ctx: AuthContext, params, query, body) -> ApiResult:
        self.deployer.revoke_worker(
            ctx.workspace_id, params["worker_id"], actor=ctx.user_id
        )
        return ApiResult({"worker_id": params["worker_id"], "revoked": True})

    def h_submit_worker_job(self, ctx: AuthContext, params, query, body) -> ApiResult:
        classification = body.get("classification", "internal")
        if "job" in body:
            job = body.get("job")
        else:
            job = {k: v for k, v in body.items() if k != "classification"}
        result = self.deployer.submit_job(
            ctx.workspace_id,
            params["worker_id"],
            job,
            classification=classification,
            actor=ctx.user_id,
            actor_role=ctx.role,
        )
        return ApiResult(result, status=201)

    def h_sync_plan(self, ctx: AuthContext, params, query, body) -> ApiResult:
        plan = self.deployer.sync_plan(
            ctx.workspace_id,
            items=body.get("items") or [],
            requested=body.get("requested"),
        )
        return ApiResult(plan)

    def h_list_backups(self, ctx: AuthContext, params, query, body) -> ApiResult:
        return ApiResult(self.deployer.list_backups())

    def h_create_backup(self, ctx: AuthContext, params, query, body) -> ApiResult:
        result = self.deployer.create_backup(label=str(body.get("label", "")))
        return ApiResult(result, status=201)

    def _backup_path(self, raw: Any) -> Path:
        if not isinstance(raw, str) or not raw.strip():
            raise ValidationError("path is required", fields={"path": "required"})
        backups = self.config.backups_dir.resolve()
        candidate = Path(raw.strip())
        if not candidate.is_absolute():
            candidate = backups / candidate.name
        try:
            resolved = candidate.resolve()
        except OSError as exc:
            raise ValidationError("Invalid backup path", fields={"path": "invalid"}) from exc
        if resolved.parent != backups or resolved.suffix != ".sqlite3":
            raise ValidationError(
                "Backup path must be a direct file inside the backups directory",
                fields={"path": "outside backups directory"},
            )
        if not resolved.is_file():
            raise NotFoundError("Backup not found")
        return resolved

    def h_verify_backup(self, ctx: AuthContext, params, query, body) -> ApiResult:
        path = self._backup_path(body.get("path"))
        return ApiResult(self.deployer.verify_backup(path))

    def h_restore_backup(self, ctx: AuthContext, params, query, body) -> ApiResult:
        path = self._backup_path(body.get("path"))
        result = self.deployer.restore_backup(path, actor=ctx.user_id)
        try:
            self.audit.append(
                ctx.workspace_id,
                actor=ctx.user_id,
                action="backup.restored",
                resource_type="backup",
                resource_id=path.name,
                risk="HIGH",
                metadata={"backup": path.name},
            )
        except Exception:
            pass
        return ApiResult(result)


class NexusRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "HarnessNexus"
    sys_version = ""
    app: NexusApp

    def setup(self) -> None:
        super().setup()
        try:
            self.connection.settimeout(float(self.server.app.config.request_timeout_s))  # type: ignore[attr-defined]
        except Exception:
            pass

    def version_string(self) -> str:
        return f"HarnessNexus/{__version__}"

    def log_message(self, format: str, *args: Any) -> None:
        return

    def do_GET(self) -> None:
        self._handle("GET")

    def do_HEAD(self) -> None:
        self._handle("HEAD")

    def do_POST(self) -> None:
        self._handle("POST")

    def do_PATCH(self) -> None:
        self._handle("PATCH")

    def do_PUT(self) -> None:
        self._handle("PUT")

    def do_DELETE(self) -> None:
        self._handle("DELETE")

    def do_OPTIONS(self) -> None:
        self._handle("OPTIONS")

    def _request_id(self) -> str:
        return "req_" + uuid.uuid4().hex

    def _write(self, response: HttpResponse) -> None:
        self.send_response(response.status)
        for key, value in response.headers:
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(response.body)))
        self.end_headers()
        if self.command != "HEAD" and response.body:
            self.wfile.write(response.body)

    def _handle(self, method: str) -> None:
        app: NexusApp = self.server.app  # type: ignore[attr-defined]
        request_id = self._request_id()
        headers: dict[str, str] = {}
        for key, value in self.headers.items():
            headers[key.lower()] = value
        client_ip = self.client_address[0] if self.client_address else "unknown"
        length_values = self.headers.get_all("Content-Length") or []
        if len(length_values) > 1:
            self.close_connection = True
            self._write(
                app.error_response(
                    NexusError("Invalid Content-Length", status=400, code="bad_request"),
                    request_id,
                )
            )
            return
        if self.headers.get("Transfer-Encoding"):
            self.close_connection = True
            self._write(
                app.error_response(
                    NexusError(
                        "Transfer-Encoding is not supported", status=400, code="bad_request"
                    ),
                    request_id,
                )
            )
            return
        raw_length = length_values[0] if length_values else "0"
        try:
            length = int(raw_length)
        except (TypeError, ValueError):
            self.close_connection = True
            self._write(
                app.error_response(
                    NexusError("Invalid Content-Length", status=400, code="bad_request"),
                    request_id,
                )
            )
            return
        if length < 0:
            self.close_connection = True
            self._write(
                app.error_response(
                    NexusError("Invalid Content-Length", status=400, code="bad_request"),
                    request_id,
                )
            )
            return
        if length > app.config.max_body_bytes:
            self.close_connection = True
            self._write(
                app.error_response(
                    PayloadTooLargeError("Request body exceeds the allowed size"),
                    request_id,
                )
            )
            return
        try:
            raw_body = self.rfile.read(length) if length else b""
        except OSError:
            self.close_connection = True
            self._write(
                app.error_response(
                    NexusError("Unable to read request body", status=400, code="bad_request"),
                    request_id,
                )
            )
            return
        try:
            split = urlsplit(self.path)
        except ValueError:
            self._write(
                app.error_response(
                    NexusError("Invalid request target", status=400, code="bad_request"),
                    request_id,
                )
            )
            return
        if len(split.path) > MAX_PATH_CHARS or len(split.query) > MAX_QUERY_CHARS:
            self._write(
                app.error_response(
                    NexusError("Request target is too long", status=400, code="bad_request"),
                    request_id,
                )
            )
            return
        query = parse_qs(split.query, keep_blank_values=True)
        request = HttpRequest(
            method=method,
            path=split.path or "/",
            query=query,
            headers=headers,
            raw_body=raw_body,
            client_ip=client_ip,
            request_id=request_id,
        )
        try:
            response = app.dispatch(request)
        except Exception:
            response = app.error_response(
                NexusError("Internal server error", status=500, code="internal_error"),
                request_id,
            )
        try:
            self._write(response)
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True


def create_http_server(
    app: NexusApp, *, host: str | None = None, port: int | None = None
) -> ThreadingHTTPServer:
    bind_host = host if host is not None else app.config.host
    bind_port = int(port if port is not None else app.config.port)
    server = ThreadingHTTPServer((bind_host, bind_port), NexusRequestHandler)
    server.app = app  # type: ignore[attr-defined]
    server.daemon_threads = True
    return server


def serve_http(app: NexusApp, *, host: str | None = None, port: int | None = None) -> None:
    server = create_http_server(app, host=host, port=port)
    actual_host, actual_port = server.server_address[:2]
    app.logger.info(
        "server.started",
        host=str(actual_host),
        port=int(actual_port),
        version=__version__,
        local_first=True,
    )
    try:
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


__all__ = [
    "BASE_SECURITY_HEADERS",
    "CSP_POLICY",
    "ApiResult",
    "AuthContext",
    "HttpRequest",
    "HttpResponse",
    "NexusApp",
    "NexusRequestHandler",
    "RateLimiter",
    "create_http_server",
    "serve_http",
]
