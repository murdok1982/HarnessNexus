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

"""Agent Factory: templates, immutable harness/config versions, export/import."""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from typing import Any

from .audit import AuditLedger
from .config import NexusConfig
from .errors import ConflictError, NotFoundError, ValidationError
from .events import EventBus
from .harness import TEMPLATE_BUILDERS, NexusSurface
from .storage import Store, utc_now
from .validation import (
    canonical_json,
    ensure_dict,
    ensure_int,
    ensure_list,
    ensure_number,
    ensure_str,
    validate_harness_tree,
    validate_id,
    validate_name,
    validate_slug,
)

EXPORT_FORMAT = "harness-nexus.agent/v1"
_PERMISSION_RE = re.compile(r"^[a-z0-9][a-z0-9_.:*-]{0,63}$")
_TOOL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")
_MAX_HARNESS_JSON_BYTES = 600_000

DEFAULT_AGENT_CONFIG: dict[str, Any] = {
    "model": "",
    "provider": "",
    "allowed_tools": ["text_stats", "json_validate"],
    "permissions": ["memory.write", "tool:use"],
    "budget_usd": 1.0,
    "max_steps": 20,
    "temperature": 0.2,
}


def _slugify(name: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:48] or "agent"
    if not re.match(r"^[a-z0-9]", base):
        base = "a-" + base
    return base[:64]


def validate_agent_config(raw: Any, *, base: dict[str, Any] | None = None) -> dict[str, Any]:
    obj = ensure_dict(raw if raw is not None else {}, "config")
    unknown = set(obj) - set(DEFAULT_AGENT_CONFIG)
    if unknown:
        raise ValidationError(
            "Unknown agent configuration keys",
            fields={k: "unknown field" for k in sorted(unknown)},
        )
    merged = dict(DEFAULT_AGENT_CONFIG if base is None else base)
    if "model" in obj:
        merged["model"] = ensure_str(
            obj["model"], "config.model", max_len=200, allow_empty=True
        ) if obj["model"] else ""
    if "provider" in obj:
        merged["provider"] = ensure_str(
            obj["provider"], "config.provider", max_len=100, allow_empty=True
        ) if obj["provider"] else ""
    for key in ("allowed_tools", "permissions"):
        if key in obj:
            items = ensure_list(obj[key], f"config.{key}", max_items=64, item_type=str)
            pattern = _TOOL_RE if key == "allowed_tools" else _PERMISSION_RE
            cleaned = []
            for i, item in enumerate(items):
                if not pattern.fullmatch(item):
                    raise ValidationError(
                        f"Invalid {key} entry",
                        fields={f"config.{key}[{i}]": "invalid format"},
                    )
                if item not in cleaned:
                    cleaned.append(item)
            merged[key] = cleaned
    if "budget_usd" in obj:
        merged["budget_usd"] = ensure_number(
            obj["budget_usd"], "config.budget_usd", minimum=0.0, maximum=1000.0
        )
    if "max_steps" in obj:
        merged["max_steps"] = ensure_int(obj["max_steps"], "config.max_steps", minimum=1, maximum=1000)
    if "temperature" in obj:
        merged["temperature"] = ensure_number(
            obj["temperature"], "config.temperature", minimum=0.0, maximum=2.0
        )
    return merged


def content_hash(harness: dict[str, str], config: dict[str, Any]) -> str:
    payload = {"harness": harness, "config": config}
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


class AgentFactory:
    def __init__(
        self,
        store: Store,
        config: NexusConfig | None = None,
        audit: AuditLedger | None = None,
        events: EventBus | None = None,
        surface: NexusSurface | None = None,
        memory: Any | None = None,
    ):
        self.store = store
        self.config = config or store.config or NexusConfig.from_env()
        self.audit = audit or AuditLedger(store)
        self.events = events
        self.surface = surface or NexusSurface(self.config)
        self.memory = memory

    def _emit(self, ws: str, event_type: str, payload: dict[str, Any], actor: str) -> None:
        if self.events is not None:
            try:
                self.events.publish(ws, event_type, payload, actor=actor)
            except Exception:
                pass

    @staticmethod
    def _parse_version_row(row: Any) -> dict[str, Any]:
        item = dict(row)
        try:
            item["harness"] = json.loads(item.pop("harness_json"))
        except (ValueError, TypeError):
            item["harness"] = {}
        try:
            item["config"] = json.loads(item.pop("config_json"))
        except (ValueError, TypeError):
            item["config"] = {}
        return item

    @staticmethod
    def _parse_agent_row(row: Any) -> dict[str, Any]:
        item = dict(row)
        try:
            item["config"] = json.loads(item.pop("config_json") or "{}")
        except (ValueError, TypeError):
            item["config"] = {}
        return item

    def _load_version_on(self, conn: Any, ws: str, agent_id: str, version: int) -> dict[str, Any]:
        row = conn.execute(
            "SELECT * FROM agent_versions WHERE workspace_id=? AND agent_id=? AND version=?",
            (ws, agent_id, int(version)),
        ).fetchone()
        if not row:
            raise NotFoundError("Agent version not found")
        return self._parse_version_row(row)

    def get_version(self, workspace_id: str, agent_id: str, version: int) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        aid = validate_id(agent_id, "agent_id")
        ver = ensure_int(version, "version", minimum=1)
        with self.store.connect() as conn:
            return self._load_version_on(conn, ws, aid, ver)

    def create_agent(
        self,
        workspace_id: str,
        name: str,
        *,
        template: str = "general",
        description: str = "",
        config: dict[str, Any] | None = None,
        harness: dict[str, Any] | None = None,
        slug: str | None = None,
        created_by: str = "system",
        actor: str | None = None,
    ) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        clean_name = validate_name(name, "name")
        if template not in TEMPLATE_BUILDERS:
            raise ValidationError(
                "Unknown agent template",
                fields={"template": f"one of {', '.join(sorted(TEMPLATE_BUILDERS))}"},
            )
        clean_desc = (
            ensure_str(description, "description", max_len=1000, allow_empty=True)
            if description
            else ""
        )
        clean_config = validate_agent_config(config or {})
        tree_source = harness if harness is not None else self.surface.template(template)
        validation = self.surface.validate(tree_source)
        clean_harness = validate_harness_plain(tree_source)
        slug_value = validate_slug(slug, "slug") if slug else _slugify(clean_name)
        digest = content_hash(clean_harness, clean_config)
        agent_id = "agt_" + uuid.uuid4().hex
        version_id = "agv_" + uuid.uuid4().hex
        now = utc_now()
        actor_name = actor or created_by
        with self.store.tx(immediate=True) as conn:
            if not conn.execute("SELECT 1 FROM workspaces WHERE id=?", (ws,)).fetchone():
                raise NotFoundError("Workspace not found")
            if conn.execute(
                "SELECT 1 FROM agents WHERE workspace_id=? AND slug=?", (ws, slug_value)
            ).fetchone():
                raise ConflictError("An agent with this slug already exists")
            conn.execute(
                "INSERT INTO agents(id, workspace_id, name, slug, description, template, status, "
                "current_version, config_json, created_by, created_at, updated_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    agent_id,
                    ws,
                    clean_name,
                    slug_value,
                    clean_desc,
                    template,
                    "active",
                    1,
                    json.dumps(clean_config, sort_keys=True),
                    created_by,
                    now,
                    now,
                ),
            )
            conn.execute(
                "INSERT INTO agent_versions(id, agent_id, workspace_id, version, harness_json, "
                "config_json, message, content_hash, created_by, created_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?)",
                (
                    version_id,
                    agent_id,
                    ws,
                    1,
                    json.dumps(clean_harness, sort_keys=True, ensure_ascii=False),
                    json.dumps(clean_config, sort_keys=True),
                    "Initial version",
                    digest,
                    created_by,
                    now,
                ),
            )
            self.audit.append(
                ws,
                actor=actor_name,
                action="agent.created",
                resource_type="agent",
                resource_id=agent_id,
                risk="MEDIUM",
                metadata={
                    "name": clean_name,
                    "template": template,
                    "content_hash": digest,
                    "stats": validation.get("stats", {}),
                },
                conn=conn,
            )
        self._emit(
            ws,
            "agent.created",
            {"agent_id": agent_id, "name": clean_name, "version": 1},
            actor_name,
        )
        return self.get_agent(ws, agent_id)

    def get_agent(self, workspace_id: str, agent_id: str) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        aid = validate_id(agent_id, "agent_id")
        with self.store.connect() as conn:
            row = conn.execute(
                "SELECT * FROM agents WHERE workspace_id=? AND id=?", (ws, aid)
            ).fetchone()
            if not row or row["status"] == "archived":
                raise NotFoundError("Agent not found")
            agent = self._parse_agent_row(row)
            version = self._load_version_on(conn, ws, aid, int(agent["current_version"]))
        agent["harness"] = version["harness"]
        agent["harness_version"] = version["version"]
        agent["content_hash"] = version["content_hash"]
        agent["version_message"] = version["message"]
        agent["version_created_at"] = version["created_at"]
        try:
            agent["stats"] = self.surface.census(
                {str(k): str(v) for k, v in version["harness"].items()}
            )
        except Exception:
            agent["stats"] = {"ok": False}
        return agent

    def list_agents(
        self,
        workspace_id: str,
        *,
        include_archived: bool = False,
        query: str | None = None,
        limit: int = 200,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        ws = validate_id(workspace_id, "workspace_id")
        clauses = ["workspace_id=?"]
        params: list[Any] = [ws]
        if not include_archived:
            clauses.append("status != 'archived'")
        if query:
            like = "%" + str(query).strip().lower()[:80] + "%"
            clauses.append("(lower(name) LIKE ? OR lower(description) LIKE ? OR slug LIKE ?)")
            params.extend([like, like, like])
        params.extend([int(limit), int(offset)])
        with self.store.connect() as conn:
            rows = conn.execute(  # nosec NEX-SEC-009: parameterized query, static column fragments
                f"SELECT * FROM agents WHERE {' AND '.join(clauses)} "
                "ORDER BY updated_at DESC, name ASC LIMIT ? OFFSET ?",
                params,
            ).fetchall()
            out = []
            for row in rows:
                agent = self._parse_agent_row(row)
                version = conn.execute(
                    "SELECT content_hash, json_extract(config_json, '$') AS cfg FROM agent_versions "
                    "WHERE workspace_id=? AND agent_id=? AND version=?",
                    (ws, agent["id"], int(agent["current_version"])),
                ).fetchone()
                agent["content_hash"] = str(version["content_hash"]) if version else ""
                out.append(agent)
        return out

    def list_versions(self, workspace_id: str, agent_id: str) -> list[dict[str, Any]]:
        ws = validate_id(workspace_id, "workspace_id")
        aid = validate_id(agent_id, "agent_id")
        with self.store.connect() as conn:
            if not conn.execute(
                "SELECT 1 FROM agents WHERE workspace_id=? AND id=? AND status != 'archived'",
                (ws, aid),
            ).fetchone():
                raise NotFoundError("Agent not found")
            rows = conn.execute(
                "SELECT * FROM agent_versions WHERE workspace_id=? AND agent_id=? "
                "ORDER BY version DESC",
                (ws, aid),
            ).fetchall()
        return [self._parse_version_row(row) for row in rows]

    def update_agent(
        self,
        workspace_id: str,
        agent_id: str,
        *,
        actor: str = "system",
        name: str | None = None,
        description: str | None = None,
        config: dict[str, Any] | None = None,
        harness: dict[str, Any] | None = None,
        message: str = "",
    ) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        aid = validate_id(agent_id, "agent_id")
        current = self.get_agent(ws, aid)
        new_name = current["name"] if name is None else validate_name(name, "name")
        new_desc = (
            current["description"]
            if description is None
            else ensure_str(description, "description", max_len=1000, allow_empty=True)
        )
        new_config = (
            validate_agent_config(config, base=current["config"])
            if config is not None
            else current["config"]
        )
        if harness is not None:
            self.surface.validate(harness)
            new_harness = validate_harness_plain(harness)
        else:
            new_harness = {str(k): str(v) for k, v in current["harness"].items()}
        clean_message = ensure_str(message, "message", max_len=300, allow_empty=True) if message else ""
        next_version = int(current["current_version"]) + 1
        digest = content_hash(new_harness, new_config)
        now = utc_now()
        with self.store.tx(immediate=True) as conn:
            row = conn.execute(
                "SELECT status FROM agents WHERE workspace_id=? AND id=?", (ws, aid)
            ).fetchone()
            if not row or row["status"] == "archived":
                raise NotFoundError("Agent not found")
            conn.execute(
                "INSERT INTO agent_versions(id, agent_id, workspace_id, version, harness_json, "
                "config_json, message, content_hash, created_by, created_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?)",
                (
                    "agv_" + uuid.uuid4().hex,
                    aid,
                    ws,
                    next_version,
                    json.dumps(new_harness, sort_keys=True, ensure_ascii=False),
                    json.dumps(new_config, sort_keys=True),
                    clean_message or "Updated harness/config",
                    digest,
                    actor,
                    now,
                ),
            )
            conn.execute(
                "UPDATE agents SET name=?, description=?, config_json=?, current_version=?, "
                "updated_at=? WHERE workspace_id=? AND id=?",
                (
                    new_name,
                    new_desc,
                    json.dumps(new_config, sort_keys=True),
                    next_version,
                    now,
                    ws,
                    aid,
                ),
            )
            self.audit.append(
                ws,
                actor=actor,
                action="agent.updated",
                resource_type="agent",
                resource_id=aid,
                risk="MEDIUM",
                metadata={
                    "version": next_version,
                    "content_hash": digest,
                    "harness_changed": harness is not None,
                    "config_changed": config is not None,
                },
                conn=conn,
            )
        self._emit(
            ws,
            "agent.updated",
            {"agent_id": aid, "version": next_version, "content_hash": digest},
            actor,
        )
        return self.get_agent(ws, aid)

    def clone_agent(
        self,
        workspace_id: str,
        agent_id: str,
        new_name: str,
        *,
        actor: str = "system",
    ) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        source = self.get_agent(ws, agent_id)
        return self.create_agent(
            ws,
            new_name,
            template=source["template"],
            description=source["description"],
            config=source["config"],
            harness=source["harness"],
            created_by=actor,
            actor=actor,
        )

    def delete_agent(self, workspace_id: str, agent_id: str, *, actor: str = "system") -> bool:
        ws = validate_id(workspace_id, "workspace_id")
        aid = validate_id(agent_id, "agent_id")
        now = utc_now()
        with self.store.tx(immediate=True) as conn:
            row = conn.execute(
                "SELECT 1 FROM agents WHERE workspace_id=? AND id=? AND status != 'archived'",
                (ws, aid),
            ).fetchone()
            if not row:
                raise NotFoundError("Agent not found")
            conn.execute(
                "UPDATE agents SET status='archived', updated_at=? WHERE workspace_id=? AND id=?",
                (now, ws, aid),
            )
            self.audit.append(
                ws,
                actor=actor,
                action="agent.archived",
                resource_type="agent",
                resource_id=aid,
                risk="MEDIUM",
                conn=conn,
            )
        self._emit(ws, "agent.archived", {"agent_id": aid}, actor)
        return True

    def rollback_version(
        self,
        workspace_id: str,
        agent_id: str,
        target_version: int,
        *,
        actor: str = "system",
        reason: str = "",
    ) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        aid = validate_id(agent_id, "agent_id")
        target = ensure_int(target_version, "version", minimum=1)
        current = self.get_agent(ws, aid)
        source = self.get_version(ws, aid, target)
        next_version = int(current["current_version"]) + 1
        now = utc_now()
        clean_reason = ensure_str(reason, "reason", max_len=300, allow_empty=True) if reason else ""
        digest = content_hash(source["harness"], source["config"])
        with self.store.tx(immediate=True) as conn:
            row = conn.execute(
                "SELECT status FROM agents WHERE workspace_id=? AND id=?", (ws, aid)
            ).fetchone()
            if not row or row["status"] == "archived":
                raise NotFoundError("Agent not found")
            conn.execute(
                "INSERT INTO agent_versions(id, agent_id, workspace_id, version, harness_json, "
                "config_json, message, content_hash, created_by, created_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?)",
                (
                    "agv_" + uuid.uuid4().hex,
                    aid,
                    ws,
                    next_version,
                    json.dumps(source["harness"], sort_keys=True, ensure_ascii=False),
                    json.dumps(source["config"], sort_keys=True),
                    clean_reason or f"Rollback to v{target}",
                    digest,
                    actor,
                    now,
                ),
            )
            conn.execute(
                "UPDATE agents SET current_version=?, config_json=?, updated_at=? "
                "WHERE workspace_id=? AND id=?",
                (
                    next_version,
                    json.dumps(source["config"], sort_keys=True),
                    now,
                    ws,
                    aid,
                ),
            )
            self.audit.append(
                ws,
                actor=actor,
                action="agent.rollback",
                resource_type="agent",
                resource_id=aid,
                risk="MEDIUM",
                metadata={"from_version": current["current_version"], "restored_from": target,
                          "new_version": next_version},
                conn=conn,
            )
        self._emit(
            ws,
            "agent.rollback",
            {"agent_id": aid, "target_version": target, "new_version": next_version},
            actor,
        )
        return self.get_agent(ws, aid)

    def export_agent(self, workspace_id: str, agent_id: str) -> dict[str, Any]:
        agent = self.get_agent(workspace_id, agent_id)
        payload: dict[str, Any] = {
            "format": EXPORT_FORMAT,
            "name": agent["name"],
            "description": agent["description"],
            "template": agent["template"],
            "version": agent["current_version"],
            "config": agent["config"],
            "harness": agent["harness"],
            "content_hash": agent["content_hash"],
            "exported_at": utc_now(),
        }
        payload["export_hash"] = hashlib.sha256(
            canonical_json(payload).encode("utf-8")
        ).hexdigest()
        return payload

    def import_agent(
        self, workspace_id: str, payload: Any, *, actor: str = "system"
    ) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        obj = ensure_dict(payload, "export")
        allowed = {
            "format",
            "name",
            "description",
            "template",
            "version",
            "config",
            "harness",
            "content_hash",
            "exported_at",
            "export_hash",
        }
        unknown = set(obj) - allowed
        if unknown:
            raise ValidationError(
                "Unknown export fields", fields={k: "unknown field" for k in sorted(unknown)}
            )
        if obj.get("format") != EXPORT_FORMAT:
            raise ValidationError("Unsupported agent export format", fields={"format": "invalid format"})
        export_hash = obj.get("export_hash")
        if not isinstance(export_hash, str) or len(export_hash) != 64:
            raise ValidationError(
                "Export integrity check failed", fields={"export_hash": "required sha256 hash"}
            )
        unsigned = {k: v for k, v in obj.items() if k != "export_hash"}
        expected = hashlib.sha256(canonical_json(unsigned).encode("utf-8")).hexdigest()
        if export_hash != expected:
            raise ValidationError(
                "Export integrity check failed", fields={"export_hash": "hash mismatch"}
            )
        template = obj.get("template", "general")
        if template not in TEMPLATE_BUILDERS:
            raise ValidationError("Unknown agent template", fields={"template": "invalid"})
        base_slug = _slugify(str(obj.get("name") or "agent"))[:56] or "agent"
        slug_value = base_slug
        with self.store.connect() as conn:
            existing_slugs = {
                str(r["slug"])
                for r in conn.execute(
                    "SELECT slug FROM agents WHERE workspace_id=?", (ws,)
                ).fetchall()
            }
        suffix = 2
        while slug_value in existing_slugs:
            tail = f"-{suffix}"
            slug_value = base_slug[: 64 - len(tail)] + tail
            suffix += 1
        agent = self.create_agent(
            ws,
            obj.get("name"),
            template=template,
            description=obj.get("description", ""),
            config=obj.get("config") if isinstance(obj.get("config"), dict) else None,
            harness=obj.get("harness"),
            slug=slug_value,
            created_by=actor,
            actor=actor,
        )
        recorded = obj.get("content_hash")
        if recorded and agent["content_hash"] != recorded:
            # Content hash in export should match validated normalized tree and config.
            raise ValidationError(
                "Export content hash does not match imported content",
                fields={"content_hash": "mismatch"},
            )
        return agent


def validate_harness_plain(tree: Any) -> dict[str, str]:
    """Validate path/size limits and return a plain ``dict[str, str]`` copy."""
    clean = validate_harness_tree(tree, max_files=100, max_file_bytes=512 * 1024, max_total_bytes=600_000)
    return {str(k): str(v) for k, v in clean.items()}


__all__ = [
    "AgentFactory",
    "DEFAULT_AGENT_CONFIG",
    "EXPORT_FORMAT",
    "content_hash",
    "validate_agent_config",
    "validate_harness_plain",
]
