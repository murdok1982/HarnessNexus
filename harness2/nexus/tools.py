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

"""Tool Ecosystem: registry, declarative plugins, skills and MCP stdio client.

Tools are workspace-scoped capability records with risk, permissions and
provenance. Plugins are strictly declarative JSON manifests bound to a small
allowlist of safe operations; arbitrary plugin code is never loaded. Skills are
loaded from harness ``skills/*.md`` files. The MCP client speaks newline-delimited
JSON-RPC 2.0 to a local stdio server with timeouts and process-group cleanup.
"""

from __future__ import annotations

import hashlib
import json
import os
import queue
import re
import signal
import subprocess
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from .audit import AuditLedger
from .config import NexusConfig
from .errors import (
    ApprovalRequiredError,
    ConflictError,
    ForbiddenError,
    NotFoundError,
    PolicyError,
    SandboxError,
    SandboxTimeoutError,
    ValidationError,
)
from .events import EventBus
from .harness import validate_skill
from .security.policy import PolicyEngine, ToolPermissionManager
from .security.sandbox import SandboxManager, SandboxProfile, safe_http_request
from .security.scanner import validate_license_id
from .storage import Store, utc_now
from .validation import (
    RISKS,
    ensure_bool,
    ensure_dict,
    ensure_enum,
    ensure_int,
    ensure_list,
    ensure_str,
    validate_id,
)
from .workflows import ExecutionRegistry

PLUGIN_PERMISSIONS = (
    "read:workspace",
    "write:memory",
    "tool:call",
    "sandbox:execute",
    "network:http",
)
PLUGIN_OPERATIONS = (
    "text.uppercase",
    "text.lowercase",
    "text.stats",
    "json.pretty",
    "identity",
)
_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")
_SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?$")


BUILTIN_TOOL_DEFS: tuple[dict[str, Any], ...] = (
    {
        "name": "text_stats",
        "version": "1.0.0",
        "description": "Return character, word and line counts for text.",
        "risk": "LOW",
        "permissions": [],
        "operation": "text.stats",
    },
    {
        "name": "json_validate",
        "version": "1.0.0",
        "description": "Validate a JSON document and report parse status.",
        "risk": "LOW",
        "permissions": [],
        "operation": "json.validate",
    },
    {
        "name": "sha256_hash",
        "version": "1.0.0",
        "description": "Compute the SHA-256 hex digest of UTF-8 text.",
        "risk": "LOW",
        "permissions": [],
        "operation": "hash.sha256",
    },
    {
        "name": "workspace_search",
        "version": "1.0.0",
        "description": "Search active workspace memory entries by keyword.",
        "risk": "LOW",
        "permissions": ["read:workspace"],
        "operation": "workspace.search",
    },
    {
        "name": "sandbox_python",
        "version": "1.0.0",
        "description": "Execute a short Python script inside the local sandbox.",
        "risk": "HIGH",
        "permissions": ["sandbox:execute"],
        "operation": "sandbox.python",
    },
    {
        "name": "web_fetch",
        "version": "1.0.0",
        "description": "Fetch an HTTP(S) URL through the SSRF-safe URL policy.",
        "risk": "HIGH",
        "permissions": ["network:http"],
        "operation": "web.fetch",
    },
)


def validate_plugin_manifest(manifest: Any) -> dict[str, Any]:
    """Validate a declarative plugin manifest. Rejects executable/untrusted entries."""
    obj = ensure_dict(manifest, "manifest")
    allowed = {"name", "version", "description", "license", "source", "risk", "permissions", "tools"}
    unknown = set(obj) - allowed
    if unknown:
        raise ValidationError(
            "Unknown plugin manifest fields",
            fields={k: "unknown field" for k in sorted(unknown)},
        )
    name = obj.get("name")
    if not isinstance(name, str) or not _SLUG_RE.fullmatch(name):
        raise ValidationError("Invalid plugin name", fields={"name": "lowercase slug required"})
    version = obj.get("version")
    if not isinstance(version, str) or not _SEMVER_RE.fullmatch(version):
        raise ValidationError("Invalid plugin version", fields={"version": "semver required"})
    description = ensure_str(
        obj.get("description", ""), "description", max_len=500, allow_empty=True
    ) if obj.get("description") else ""
    license_value = validate_license_id(obj.get("license"))
    source = ensure_str(obj.get("source", ""), "source", min_len=1, max_len=300)
    if "workbuddy" in source.lower():
        from .security.scanner import enforce_workbuddy_allowed

        enforce_workbuddy_allowed(False)
    risk = ensure_enum(obj.get("risk", "MEDIUM"), "risk", RISKS)
    if risk == "CRITICAL":
        raise ValidationError("Plugins cannot register CRITICAL risk tools", fields={"risk": "max HIGH"})
    permissions_raw = ensure_list(obj.get("permissions", []), "permissions", max_items=16, item_type=str)
    permissions: list[str] = []
    for i, perm in enumerate(permissions_raw):
        if perm not in PLUGIN_PERMISSIONS:
            raise ValidationError(
                "Unknown plugin permission",
                fields={f"permissions[{i}]": f"one of {', '.join(PLUGIN_PERMISSIONS)}"},
            )
        if perm not in permissions:
            permissions.append(perm)
    tools_raw = ensure_list(obj.get("tools"), "tools", max_items=32)
    if not tools_raw:
        raise ValidationError("Plugin must declare at least one tool", fields={"tools": "non-empty"})
    tools: list[dict[str, Any]] = []
    tool_names: set[str] = set()
    for i, raw_tool in enumerate(tools_raw):
        if not isinstance(raw_tool, dict):
            raise ValidationError("Tool entry must be an object", fields={f"tools[{i}]": "must be object"})
        allowed_tool = {"name", "description", "risk", "operation", "input_schema"}
        extra = set(raw_tool) - allowed_tool
        if extra:
            raise ValidationError(
                "Unknown plugin tool fields",
                fields={f"tools[{i}]": "unknown fields: " + ", ".join(sorted(extra))},
            )
        tname = raw_tool.get("name")
        if not isinstance(tname, str) or not _TOOL_NAME_RE.fullmatch(tname):
            raise ValidationError("Invalid tool name", fields={f"tools[{i}].name": "invalid format"})
        if tname in tool_names:
            raise ValidationError("Duplicate tool name", fields={f"tools[{i}].name": "duplicate"})
        tdesc = ensure_str(
            raw_tool.get("description", ""),
            f"tools[{i}].description",
            max_len=300,
            allow_empty=True,
        ) if raw_tool.get("description") else ""
        trisk = ensure_enum(raw_tool.get("risk", risk), f"tools[{i}].risk", RISKS)
        if trisk == "CRITICAL":
            raise ValidationError("Plugin tools cannot be CRITICAL risk", fields={f"tools[{i}].risk": "max HIGH"})
        op = raw_tool.get("operation")
        if op not in PLUGIN_OPERATIONS:
            raise ValidationError(
                "Unknown plugin operation",
                fields={f"tools[{i}].operation": f"one of {', '.join(PLUGIN_OPERATIONS)}"},
            )
        schema = raw_tool.get("input_schema", {})
        if not isinstance(schema, dict):
            raise ValidationError(
                "input_schema must be an object", fields={f"tools[{i}].input_schema": "must be object"}
            )
        props = schema.get("properties", {})
        required = schema.get("required", [])
        if not isinstance(props, dict) or not isinstance(required, list) or any(
            not isinstance(r, str) for r in required
        ):
            raise ValidationError(
                "Invalid input_schema", fields={f"tools[{i}].input_schema": "invalid schema"}
            )
        if len(props) > 20:
            raise ValidationError(
                "input_schema too large", fields={f"tools[{i}].input_schema": "max 20 properties"}
            )
        for pname, pspec in props.items():
            if not isinstance(pname, str) or not isinstance(pspec, dict):
                raise ValidationError(
                    "Invalid input_schema property",
                    fields={f"tools[{i}].input_schema": "invalid property"},
                )
            ptype = pspec.get("type", "string")
            if ptype not in ("string", "integer", "number", "boolean", "array", "object"):
                raise ValidationError(
                    "Unsupported input_schema type",
                    fields={f"tools[{i}].input_schema": "unsupported type"},
                )
        tool_names.add(tname)
        tools.append(
            {
                "name": tname,
                "description": tdesc,
                "risk": trisk,
                "operation": op,
                "input_schema": schema,
            }
        )
    return {
        "name": name,
        "version": version,
        "description": description,
        "license": license_value,
        "source": source,
        "risk": risk,
        "permissions": permissions,
        "tools": tools,
    }


def load_skills_from_tree(tree: dict[str, Any]) -> list[dict[str, Any]]:
    skills: list[dict[str, Any]] = []
    for path, content in sorted(tree.items()):
        if not isinstance(path, str) or not path.startswith("skills/") or not path.endswith(".md"):
            continue
        if not isinstance(content, str):
            continue
        try:
            meta = validate_skill(path, content)
        except ValidationError:
            continue
        skills.append(
            {
                "name": meta["name"],
                "description": meta["description"],
                "path": path,
                "content": content,
                "loaded": False,
            }
        )
    return skills


def _validate_args(arguments: Any, schema: dict[str, Any] | None = None) -> dict[str, Any]:
    obj = ensure_dict(arguments or {}, "arguments")
    if schema:
        props = schema.get("properties", {})
        required = schema.get("required", [])
        errors: dict[str, str] = {}
        for key in obj:
            if props and key not in props and schema.get("additionalProperties") is False:
                errors[key] = "unknown argument"
        for key in required:
            if key not in obj:
                errors[key] = "required"
        for key, value in obj.items():
            spec = props.get(key)
            if not isinstance(spec, dict):
                continue
            ptype = spec.get("type")
            if ptype == "string" and not isinstance(value, str):
                errors[key] = "must be string"
            elif ptype == "integer" and (isinstance(value, bool) or not isinstance(value, int)):
                errors[key] = "must be integer"
            elif ptype == "number" and (
                isinstance(value, bool) or not isinstance(value, (int, float))
            ):
                errors[key] = "must be number"
            elif ptype == "boolean" and not isinstance(value, bool):
                errors[key] = "must be boolean"
            elif ptype == "array" and not isinstance(value, list):
                errors[key] = "must be list"
            elif ptype == "object" and not isinstance(value, dict):
                errors[key] = "must be object"
        if errors:
            raise ValidationError("Invalid tool arguments", fields=errors)
    return obj


class ToolRegistry:
    def __init__(
        self,
        store: Store,
        config: NexusConfig | None = None,
        audit: AuditLedger | None = None,
        events: EventBus | None = None,
        policy: PolicyEngine | None = None,
        sandbox: SandboxManager | None = None,
        memory: Any | None = None,
        executions: ExecutionRegistry | None = None,
    ):
        self.store = store
        self.config = config or store.config or NexusConfig.from_env()
        self.audit = audit or AuditLedger(store)
        self.events = events
        self.policy = policy or PolicyEngine(store, self.config, self.audit)
        self.permissions = ToolPermissionManager(self.policy)
        self.sandbox = sandbox or SandboxManager(self.config.artifacts_dir)
        self.memory = memory
        self.executions = executions or ExecutionRegistry(store, self.config, self.audit, events)

    def _emit(self, ws: str, event_type: str, payload: dict[str, Any], actor: str) -> None:
        if self.events is not None:
            try:
                self.events.publish(ws, event_type, payload, actor=actor)
            except Exception:
                pass

    def ensure_builtins(self, workspace_id: str) -> None:
        ws = validate_id(workspace_id, "workspace_id")
        now = utc_now()
        with self.store.tx(immediate=True) as conn:
            for definition in BUILTIN_TOOL_DEFS:
                exists = conn.execute(
                    "SELECT 1 FROM tools WHERE workspace_id=? AND name=? AND version=?",
                    (ws, definition["name"], definition["version"]),
                ).fetchone()
                if exists:
                    continue
                conn.execute(
                    "INSERT INTO tools(id, workspace_id, name, version, type, description, "
                    "schema_json, risk, permissions_json, provenance_json, status, enabled, "
                    "config_json, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        "tool_" + uuid.uuid4().hex,
                        ws,
                        definition["name"],
                        definition["version"],
                        "builtin",
                        definition["description"],
                        json.dumps(_builtin_schema(definition["name"])),
                        definition["risk"],
                        json.dumps(definition["permissions"]),
                        json.dumps({"builtin": True, "origin": "harness-nexus"}),
                        "active",
                        1,
                        json.dumps({"operation": definition["operation"]}),
                        now,
                    ),
                )

    @staticmethod
    def _parse_tool(row: Any) -> dict[str, Any]:
        item = dict(row)
        for key, dest, default in (
            ("schema_json", "schema", {}),
            ("permissions_json", "permissions", []),
            ("provenance_json", "provenance", {}),
            ("config_json", "config", {}),
        ):
            try:
                item[dest] = json.loads(item.pop(key, None) or json.dumps(default))
            except (ValueError, TypeError):
                item[dest] = default
        item["enabled"] = bool(item.get("enabled"))
        return item

    def list_tools(
        self, workspace_id: str, *, include_disabled: bool = True, limit: int = 500
    ) -> list[dict[str, Any]]:
        ws = validate_id(workspace_id, "workspace_id")
        self.ensure_builtins(ws)
        sql = "SELECT * FROM tools WHERE workspace_id=? AND status='active'"
        params: list[Any] = [ws]
        if not include_disabled:
            sql += " AND enabled=1"
        sql += " ORDER BY name ASC, created_at DESC LIMIT ?"
        params.append(int(limit))
        with self.store.connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [self._parse_tool(r) for r in rows]

    def _resolve_tool_on(self, conn: Any, ws: str, name: str) -> Any:
        row = conn.execute(
            "SELECT * FROM tools WHERE workspace_id=? AND name=? AND status='active' "
            "ORDER BY created_at DESC, id DESC LIMIT 1",
            (ws, name),
        ).fetchone()
        if not row:
            raise NotFoundError("Tool not found")
        return row

    def get_tool(self, workspace_id: str, name: str) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        tool_name = ensure_str(name, "name", max_len=64)
        self.ensure_builtins(ws)
        with self.store.connect() as conn:
            row = self._resolve_tool_on(conn, ws, tool_name)
        return self._parse_tool(row)

    def register_plugin(
        self,
        workspace_id: str,
        manifest: Any,
        *,
        actor: str = "admin",
        provenance: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        clean = validate_plugin_manifest(manifest)
        self.ensure_builtins(ws)
        manifest_hash = hashlib.sha256(
            json.dumps(clean, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        now = utc_now()
        registered: list[dict[str, Any]] = []
        with self.store.tx(immediate=True) as conn:
            if not conn.execute("SELECT 1 FROM workspaces WHERE id=?", (ws,)).fetchone():
                raise NotFoundError("Workspace not found")
            for tool in clean["tools"]:
                exists = conn.execute(
                    "SELECT 1 FROM tools WHERE workspace_id=? AND name=? AND version=?",
                    (ws, tool["name"], clean["version"]),
                ).fetchone()
                if exists:
                    raise ConflictError(f"Tool {tool['name']} version {clean['version']} already exists")
            for tool in clean["tools"]:
                tool_id = "tool_" + uuid.uuid4().hex
                prov = {
                    "origin": "plugin",
                    "plugin": clean["name"],
                    "plugin_version": clean["version"],
                    "license": clean["license"],
                    "source": clean["source"],
                    "manifest_hash": manifest_hash,
                    **(provenance or {}),
                }
                conn.execute(
                    "INSERT INTO tools(id, workspace_id, name, version, type, description, "
                    "schema_json, risk, permissions_json, provenance_json, status, enabled, "
                    "config_json, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        tool_id,
                        ws,
                        tool["name"],
                        clean["version"],
                        "plugin",
                        tool["description"],
                        json.dumps(tool["input_schema"], sort_keys=True),
                        tool["risk"],
                        json.dumps(clean["permissions"]),
                        json.dumps(prov, sort_keys=True),
                        "active",
                        1,
                        json.dumps({"operation": tool["operation"], "plugin": clean["name"]}),
                        now,
                    ),
                )
                registered.append(
                    {
                        "id": tool_id,
                        "workspace_id": ws,
                        "name": tool["name"],
                        "version": clean["version"],
                        "type": "plugin",
                        "description": tool["description"],
                        "risk": tool["risk"],
                        "permissions": list(clean["permissions"]),
                        "provenance": prov,
                        "status": "active",
                        "enabled": True,
                        "config": {"operation": tool["operation"], "plugin": clean["name"]},
                        "schema": tool["input_schema"],
                    }
                )
            self.audit.append(
                ws,
                actor=actor,
                action="plugin.registered",
                resource_type="plugin",
                resource_id=clean["name"],
                risk="HIGH",
                metadata={
                    "version": clean["version"],
                    "license": clean["license"],
                    "tools": [t["name"] for t in clean["tools"]],
                    "manifest_hash": manifest_hash,
                },
                conn=conn,
            )
        self._emit(
            ws,
            "plugin.registered",
            {"plugin": clean["name"], "tools": [t["name"] for t in clean["tools"]]},
            actor,
        )
        return {
            "plugin": {
                "name": clean["name"],
                "version": clean["version"],
                "license": clean["license"],
                "source": clean["source"],
                "risk": clean["risk"],
                "permissions": clean["permissions"],
                "manifest_hash": manifest_hash,
            },
            "tools": registered,
        }

    def update_tool(
        self,
        workspace_id: str,
        name: str,
        *,
        enabled: bool | None = None,
        description: str | None = None,
        risk: str | None = None,
        permissions: list[str] | None = None,
        actor: str = "admin",
    ) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        tool_name = ensure_str(name, "name", max_len=64)
        sets: list[str] = []
        params: list[Any] = []
        meta: dict[str, Any] = {}
        if enabled is not None:
            sets.append("enabled=?")
            params.append(int(ensure_bool(enabled, "enabled")))
            meta["enabled"] = bool(enabled)
        if description is not None:
            sets.append("description=?")
            params.append(ensure_str(description, "description", max_len=300, allow_empty=True))
            meta["description"] = True
        if risk is not None:
            clean_risk = ensure_enum(risk, "risk", RISKS)
            if clean_risk == "CRITICAL":
                raise ForbiddenError("CRITICAL risk tools are not configurable")
            sets.append("risk=?")
            params.append(clean_risk)
            meta["risk"] = clean_risk
        if permissions is not None:
            perms = ensure_list(permissions, "permissions", max_items=16, item_type=str)
            for perm in perms:
                if perm not in PLUGIN_PERMISSIONS:
                    raise ValidationError("Unknown permission", fields={"permissions": "invalid"})
            sets.append("permissions_json=?")
            params.append(json.dumps(sorted(set(perms))))
            meta["permissions"] = sorted(set(perms))
        self.ensure_builtins(ws)
        if not sets:
            return self.get_tool(ws, tool_name)
        params.extend([ws, tool_name])
        with self.store.tx(immediate=True) as conn:
            self._resolve_tool_on(conn, ws, tool_name)
            conn.execute(  # nosec NEX-SEC-009: parameterized query, static column fragments
                f"UPDATE tools SET {', '.join(sets)} WHERE workspace_id=? AND name=?", params
            )
            self.audit.append(
                ws,
                actor=actor,
                action="tool.updated",
                resource_type="tool",
                resource_id=tool_name,
                risk="MEDIUM",
                metadata=meta,
                conn=conn,
            )
        self._emit(ws, "tool.updated", {"name": tool_name, "fields": sorted(meta)}, actor)
        return self.get_tool(ws, tool_name)

    def list_plugins(self, workspace_id: str) -> list[dict[str, Any]]:
        tools = [t for t in self.list_tools(workspace_id) if t["type"] == "plugin"]
        grouped: dict[str, dict[str, Any]] = {}
        for tool in tools:
            prov = tool.get("provenance") or {}
            key = str(prov.get("plugin", "unknown"))
            entry = grouped.setdefault(
                key,
                {
                    "name": key,
                    "version": prov.get("plugin_version", ""),
                    "license": prov.get("license", ""),
                    "source": prov.get("source", ""),
                    "manifest_hash": prov.get("manifest_hash", ""),
                    "tools": [],
                },
            )
            entry["tools"].append(
                {"name": tool["name"], "risk": tool["risk"], "enabled": tool["enabled"]}
            )
        return [grouped[k] for k in sorted(grouped)]

    def load_skills(self, agent: dict[str, Any]) -> list[dict[str, Any]]:
        harness = agent.get("harness") if isinstance(agent, dict) else None
        if not isinstance(harness, dict):
            return []
        return load_skills_from_tree(harness)

    def _execute_operation(
        self, ws: str, tool: dict[str, Any], args: dict[str, Any]
    ) -> dict[str, Any]:
        config = tool.get("config") or {}
        operation = config.get("operation") or ""
        if operation == "text.stats":
            _validate_args(args, {"properties": {"text": {"type": "string"}}, "required": ["text"], "additionalProperties": False})
            text = str(args["text"])
            if len(text) > 100_000:
                raise ValidationError("text too long", fields={"text": "max 100000"})
            return {
                "chars": len(text),
                "words": len(text.split()),
                "lines": len(text.splitlines()),
            }
        if operation == "text.uppercase":
            _validate_args(args, {"properties": {"text": {"type": "string"}}, "required": ["text"], "additionalProperties": False})
            return {"text": str(args["text"]).upper()[:100_000]}
        if operation == "text.lowercase":
            _validate_args(args, {"properties": {"text": {"type": "string"}}, "required": ["text"], "additionalProperties": False})
            return {"text": str(args["text"]).lower()[:100_000]}
        if operation == "json.pretty":
            _validate_args(args, {"properties": {"text": {"type": "string"}}, "required": ["text"], "additionalProperties": False})
            try:
                parsed = json.loads(str(args["text"]))
            except ValueError as exc:
                raise ValidationError("Invalid JSON input", fields={"text": "invalid JSON"}) from exc
            return {"text": json.dumps(parsed, indent=2, sort_keys=True)}
        if operation == "identity":
            _validate_args(args, {"properties": {"value": {}}, "required": ["value"]})
            return {"value": args["value"]}
        if operation == "json.validate":
            _validate_args(args, {"properties": {"text": {"type": "string"}}, "required": ["text"], "additionalProperties": False})
            text = str(args["text"])
            if len(text) > 100_000:
                raise ValidationError("text too long", fields={"text": "max 100000"})
            try:
                json.loads(text)
                return {"valid": True, "error": ""}
            except ValueError as exc:
                return {"valid": False, "error": f"invalid JSON at position {getattr(exc, 'pos', 0)}"}
        if operation == "hash.sha256":
            _validate_args(args, {"properties": {"text": {"type": "string"}}, "required": ["text"], "additionalProperties": False})
            text = str(args["text"])
            if len(text) > 100_000:
                raise ValidationError("text too long", fields={"text": "max 100000"})
            return {"sha256": hashlib.sha256(text.encode("utf-8")).hexdigest()}
        if operation == "workspace.search":
            _validate_args(args, {"properties": {"query": {"type": "string"}, "limit": {"type": "integer"}}, "required": ["query"], "additionalProperties": False})
            query = ensure_str(args["query"], "query", min_len=1, max_len=200)
            limit = ensure_int(args.get("limit", 10), "limit", minimum=1, maximum=50)
            if self.memory is None:
                return {"results": []}
            results = self.memory.search(ws, query, limit=limit)
            return {"results": results}
        if operation == "sandbox.python":
            _validate_args(args, {"properties": {"script": {"type": "string"}}, "required": ["script"], "additionalProperties": False})
            script = ensure_str(args["script"], "script", min_len=1, max_len=200_000, allow_empty=False)
            profile = SandboxProfile(timeout_s=float(min(self.config.sandbox_timeout_s, 10)), max_cpu_s=5)
            result = self.sandbox.run_python(script, profile=profile)
            return {
                "ok": result["ok"],
                "returncode": result["returncode"],
                "stdout": result["stdout"],
                "stderr": result["stderr"],
                "timed_out": result["timed_out"],
                "duration_ms": result["duration_ms"],
            }
        if operation == "web.fetch":
            _validate_args(args, {"properties": {"url": {"type": "string"}}, "required": ["url"], "additionalProperties": False})
            url = ensure_str(args["url"], "url", min_len=1, max_len=2048)
            response = safe_http_request(url, timeout=float(min(self.config.request_timeout_s, 10)))
            return {
                "status": response.status,
                "url": response.url,
                "body": response.text()[:20_000],
                "truncated": response.truncated,
            }
        if operation in PLUGIN_OPERATIONS:
            return self._execute_operation(
                ws,
                {**tool, "config": {**config, "operation": operation.replace("text.", "text.")}},
                args,
            )
        raise PolicyError("Tool operation is not executable")

    def invoke(
        self,
        workspace_id: str,
        name: str,
        arguments: dict[str, Any] | None = None,
        *,
        actor: str = "admin",
        actor_kind: str = "user",
        actor_role: str = "member",
        permissions: list[str] | tuple[str, ...] | None = None,
        allowed_tools: list[str] | tuple[str, ...] | None = None,
        approval_id: str | None = None,
        approval_token: str | None = None,
        requester_agent: str = "",
    ) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        tool_name = ensure_str(name, "name", max_len=64)
        args = ensure_dict(arguments or {}, "arguments")
        self.ensure_builtins(ws)
        with self.store.connect() as conn:
            tool_row = self._resolve_tool_on(conn, ws, tool_name)
        tool = self._parse_tool(tool_row)
        if not tool["enabled"]:
            raise PolicyError("Tool is disabled")
        if actor_kind == "agent" and allowed_tools is None:
            raise PolicyError("Agent tool allowlist is required")
        decision = self.permissions.check(
            ws,
            actor=actor,
            tool_name=tool_name,
            tool_risk=tool["risk"],
            actor_kind=actor_kind,
            actor_role=actor_role,
            required_permissions=tool["permissions"],
            granted_permissions=permissions,
            allowed_tools=allowed_tools,
            payload=args,
            requester_agent=requester_agent,
        )
        if not decision.allowed:
            if decision.requires_approval:
                if approval_id and approval_token:
                    self.policy.consume_approval(
                        ws,
                        approval_id,
                        approval_token,
                        action="tool.invoke",
                        payload=args,
                        actor=actor,
                    )
                    self.audit.append(
                        ws,
                        actor=actor,
                        action="tool.approval_consumed",
                        resource_type="tool",
                        resource_id=tool_name,
                        risk=decision.risk,
                        metadata={"approval_id": approval_id},
                    )
                else:
                    raise ApprovalRequiredError(
                        decision.reason,
                        fields={"approval_id": decision.approval_id or ""},
                        details={"approval_id": decision.approval_id},
                    )
            else:
                raise PolicyError(decision.reason, details=decision.to_dict())
        exec_record = self.executions.start(
            ws,
            "tool",
            agent_id=requester_agent or (actor if actor_kind == "agent" else ""),
            objective=f"tool:{tool_name}",
            input_data={"tool": tool_name, "arguments": args},
            actor=actor,
        )
        try:
            if tool["type"] == "plugin":
                schema = tool.get("schema") or {}
                _validate_args(args, schema if schema else None)
            result = self._execute_operation(ws, tool, args)
        except Exception as exc:
            self.executions.finish(
                ws, exec_record["id"], status="failed", error=f"{type(exc).__name__}: {exc}", actor=actor
            )
            self.audit.append(
                ws,
                actor=actor,
                action="tool.invoke",
                resource_type="tool",
                resource_id=tool_name,
                risk=tool["risk"],
                outcome="failed",
                metadata={"error": type(exc).__name__},
            )
            raise
        self.executions.finish(ws, exec_record["id"], status="completed", output={"result": result}, actor=actor)
        self.audit.append(
            ws,
            actor=actor,
            action="tool.invoke",
            resource_type="tool",
            resource_id=tool_name,
            risk=tool["risk"],
            outcome="success",
            metadata={"type": tool["type"], "version": tool["version"]},
        )
        self._emit(ws, "tool.invoked", {"tool": tool_name, "actor_kind": actor_kind}, actor)
        return {
            "tool": tool_name,
            "version": tool["version"],
            "type": tool["type"],
            "result": result,
            "risk": tool["risk"],
        }


def _builtin_schema(name: str) -> dict[str, Any]:
    schemas = {
        "text_stats": {"properties": {"text": {"type": "string"}}, "required": ["text"], "additionalProperties": False},
        "json_validate": {"properties": {"text": {"type": "string"}}, "required": ["text"], "additionalProperties": False},
        "sha256_hash": {"properties": {"text": {"type": "string"}}, "required": ["text"], "additionalProperties": False},
        "workspace_search": {"properties": {"query": {"type": "string"}, "limit": {"type": "integer"}}, "required": ["query"], "additionalProperties": False},
        "sandbox_python": {"properties": {"script": {"type": "string"}}, "required": ["script"], "additionalProperties": False},
        "web_fetch": {"properties": {"url": {"type": "string"}}, "required": ["url"], "additionalProperties": False},
    }
    return schemas.get(name, {})


class MCPClient:
    """Minimal MCP stdio client using newline-delimited JSON-RPC 2.0."""

    def __init__(
        self,
        command: list[str] | tuple[str, ...],
        *,
        cwd: Path | str | None = None,
        env: dict[str, str] | None = None,
        timeout_s: float = 5.0,
        max_response_bytes: int = 1_048_576,
    ):
        if not isinstance(command, (list, tuple)) or not command:
            raise ValidationError("MCP command must be a non-empty argv list", fields={"command": "invalid"})
        argv: list[str] = []
        for i, part in enumerate(command):
            if not isinstance(part, str) or not part or len(part) > 512 or any(c in part for c in "\n\r\x00"):
                raise ValidationError("Invalid MCP command argument", fields={f"command[{i}]": "invalid"})
            argv.append(part)
        if not 0.1 <= float(timeout_s) <= 60:
            raise ValidationError("timeout_s out of range", fields={"timeout_s": "0.1..60"})
        self.command = argv
        self.cwd = Path(cwd) if cwd else None
        if self.cwd is not None and not self.cwd.is_dir():
            raise ValidationError("MCP cwd must be a directory", fields={"cwd": "not found"})
        self.timeout_s = float(timeout_s)
        self.max_response_bytes = int(max_response_bytes)
        allowed_env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "HOME": str(self.cwd) if self.cwd else tempfile.gettempdir(),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        for key, value in (env or {}).items():
            if not isinstance(key, str) or not isinstance(value, str):
                raise ValidationError("MCP env must contain strings", fields={"env": "invalid"})
            if len(key) > 64 or len(value) > 1024 or "\n" in key or "\x00" in key or "\x00" in value:
                raise ValidationError("Invalid MCP env entry", fields={"env": key[:40]})
            allowed_env[key] = value
        self.env = allowed_env
        self._proc: subprocess.Popen[bytes] | None = None
        self._queue: queue.Queue[bytes | None] = queue.Queue()
        self._stderr_lines: list[bytes] = []
        self._next_id = 1
        self._lock = threading.Lock()
        self._closed = True

    def start(self) -> dict[str, Any]:
        if self._proc is not None and self._proc.poll() is None:
            return self._initialize_handshake()
        self._queue = queue.Queue()
        self._stderr_lines = []
        try:
            self._proc = subprocess.Popen(
                self.command,
                cwd=str(self.cwd) if self.cwd else None,
                env=self.env,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                shell=False,
                start_new_session=True,
                close_fds=True,
            )
        except OSError as exc:
            raise SandboxError("Unable to start MCP server") from exc
        self._closed = False
        proc = self._proc

        def _read_stdout() -> None:
            assert proc.stdout is not None
            total = 0
            try:
                while True:
                    line = proc.stdout.readline()
                    if not line:
                        break
                    total += len(line)
                    if total > self.max_response_bytes:
                        self._queue.put(b"")
                        break
                    self._queue.put(line)
            except Exception:
                pass
            self._queue.put(None)

        def _read_stderr() -> None:
            assert proc.stderr is not None
            try:
                while True:
                    line = proc.stderr.readline()
                    if not line:
                        break
                    if len(self._stderr_lines) < 50:
                        self._stderr_lines.append(line[:500])
            except Exception:
                pass

        threading.Thread(target=_read_stdout, daemon=True).start()
        threading.Thread(target=_read_stderr, daemon=True).start()
        return self._initialize_handshake()

    def _initialize_handshake(self) -> dict[str, Any]:
        result = self.request(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "harness-nexus", "version": "0.2.0"},
            },
        )
        if not isinstance(result, dict):
            raise SandboxError("Invalid MCP initialize response")
        self.notify("notifications/initialized", {})
        return result

    def _send(self, payload: dict[str, Any]) -> None:
        assert self._proc is not None and self._proc.stdin is not None
        data = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8") + b"\n"
        if len(data) > self.max_response_bytes:
            raise ValidationError("MCP request too large")
        try:
            self._proc.stdin.write(data)
            self._proc.stdin.flush()
        except (BrokenPipeError, OSError) as exc:
            raise SandboxError("MCP server connection is closed") from exc

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        self._send({"jsonrpc": "2.0", "method": method, "params": params or {}})

    def request(self, method: str, params: dict[str, Any] | None = None) -> Any:
        if self._proc is None or self._proc.poll() is not None:
            raise SandboxError("MCP server is not running")
        with self._lock:
            request_id = self._next_id
            self._next_id += 1
            self._send({"jsonrpc": "2.0", "id": request_id, "method": method, "params": params or {}})
            deadline = time.monotonic() + self.timeout_s
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    self.close(kill=True)
                    raise SandboxTimeoutError("MCP request timed out")
                try:
                    line = self._queue.get(timeout=remaining)
                except queue.Empty as exc:
                    self.close(kill=True)
                    raise SandboxTimeoutError("MCP request timed out") from exc
                if line is None:
                    stderr = b"".join(self._stderr_lines).decode("utf-8", errors="replace")
                    raise SandboxError(
                        "MCP server exited unexpectedly" + (": " + stderr[-200:] if stderr else "")
                    )
                if line == b"":
                    self.close(kill=True)
                    raise SandboxError("MCP response exceeded size limit")
                try:
                    message = json.loads(line.decode("utf-8"))
                except (UnicodeDecodeError, ValueError):
                    continue
                if not isinstance(message, dict):
                    continue
                if message.get("id") != request_id:
                    continue
                if "error" in message:
                    err = message.get("error") or {}
                    raise SandboxError(
                        f"MCP error {err.get('code', 'unknown')}: {str(err.get('message', ''))[:200]}"
                    )
                return message.get("result")

    def list_tools(self) -> list[dict[str, Any]]:
        result = self.request("tools/list", {})
        if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
            raise SandboxError("Invalid tools/list response")
        tools: list[dict[str, Any]] = []
        for item in result["tools"][:200]:
            if not isinstance(item, dict) or not isinstance(item.get("name"), str):
                continue
            tools.append(
                {
                    "name": item["name"],
                    "description": str(item.get("description", ""))[:500],
                    "inputSchema": item.get("inputSchema", {}),
                }
            )
        return tools

    def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        tool_name = ensure_str(name, "name", min_len=1, max_len=128)
        args = ensure_dict(arguments or {}, "arguments")
        result = self.request("tools/call", {"name": tool_name, "arguments": args})
        if not isinstance(result, dict):
            raise SandboxError("Invalid tools/call response")
        return result

    def close(self, *, kill: bool = False) -> None:
        proc = self._proc
        self._proc = None
        if proc is None:
            return
        try:
            if proc.stdin:
                proc.stdin.close()
        except Exception:
            pass
        if proc.poll() is None:
            try:
                if not kill:
                    proc.wait(timeout=0.5)
            except Exception:
                pass
        if proc.poll() is None:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except (ProcessLookupError, PermissionError, OSError):
                try:
                    proc.kill()
                except OSError:
                    pass
            try:
                proc.wait(timeout=2)
            except Exception:
                pass
        self._closed = True

    def __enter__(self) -> MCPClient:
        self.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


class MCPToolBridge:
    """Applies Nexus tool permissions/policy before calling an MCP tool."""

    def __init__(
        self,
        client: MCPClient,
        policy: PolicyEngine,
        workspace_id: str,
        *,
        tool_risks: dict[str, str] | None = None,
    ):
        self.client = client
        self.permission_manager = ToolPermissionManager(policy)
        self.workspace_id = validate_id(workspace_id, "workspace_id")
        self.tool_risks = dict(tool_risks or {})

    def invoke(
        self,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        *,
        actor: str,
        actor_kind: str = "user",
        actor_role: str = "member",
        permissions: list[str] | tuple[str, ...] | None = None,
        allowed_tools: list[str] | tuple[str, ...] | None = None,
        requester_agent: str = "",
    ) -> dict[str, Any]:
        if actor_kind == "agent" and allowed_tools is None:
            raise PolicyError("Agent tool allowlist is required")
        risk = self.tool_risks.get(tool_name, "HIGH")
        decision = self.permission_manager.check(
            self.workspace_id,
            actor=actor,
            tool_name=f"mcp:{tool_name}",
            tool_risk=risk,
            actor_kind=actor_kind,
            actor_role=actor_role,
            required_permissions=["tool:call"],
            granted_permissions=permissions,
            allowed_tools=(
                [f"mcp:{tool_name}" if t == tool_name else t for t in allowed_tools]
                if allowed_tools is not None
                else None
            ),
            payload=arguments or {},
            requester_agent=requester_agent,
        )
        if not decision.allowed:
            if decision.requires_approval:
                raise ApprovalRequiredError(decision.reason, details={"approval_id": decision.approval_id})
            raise PolicyError(decision.reason)
        return self.client.call_tool(tool_name, arguments or {})


__all__ = [
    "BUILTIN_TOOL_DEFS",
    "MCPClient",
    "MCPToolBridge",
    "PLUGIN_OPERATIONS",
    "PLUGIN_PERMISSIONS",
    "ToolRegistry",
    "load_skills_from_tree",
    "validate_plugin_manifest",
]
