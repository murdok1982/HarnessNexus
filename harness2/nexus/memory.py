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

"""Memory Intelligence: five memory kinds, provenance, TTL, versioning and graph.

Supported kinds: ``episodic``, ``semantic``, ``procedural``, ``strategic`` and
``negative``. Records carry provenance, confidence, importance, tags and an
optional expiry. Updates create history entries; semantic facts with the same
subject/predicate but a different object are flagged as contradictions and
linked in the knowledge graph.
"""

from __future__ import annotations

import json
import math
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from .audit import AuditLedger
from .config import NexusConfig
from .errors import NotFoundError, ValidationError
from .events import EventBus
from .redaction import redact_obj
from .storage import Store, parse_ts, utc_now
from .validation import (
    MEMORY_KINDS,
    MEMORY_STATUSES,
    ensure_dict,
    ensure_enum,
    ensure_int,
    ensure_number,
    ensure_str,
    validate_id,
    validate_tags,
)

_WORD_RE = re.compile(r"[a-z0-9_]{2,}", re.I)
_REL_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
MAX_CONTENT = 20_000


def _tokens(text: str) -> set[str]:
    return {m.group(0).lower() for m in _WORD_RE.finditer(str(text or ""))}


def _parse_expiry(expires_at: Any, ttl_s: Any) -> str | None:
    if expires_at not in (None, ""):
        value = ensure_str(expires_at, "expires_at", max_len=64)
        parsed = parse_ts(value)
        if parsed is None:
            raise ValidationError(
                "expires_at must be an ISO-8601 timestamp", fields={"expires_at": "invalid timestamp"}
            )
        return parsed.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
    if ttl_s not in (None, ""):
        ttl = ensure_int(ttl_s, "ttl_s", minimum=1, maximum=365 * 24 * 3600)
        moment = datetime.now(timezone.utc) + timedelta(seconds=ttl)
        return moment.isoformat(timespec="microseconds").replace("+00:00", "Z")
    return None


class MemoryStore:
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

    def _emit(self, ws: str, event_type: str, payload: dict[str, Any], actor: str) -> None:
        if self.events is not None:
            try:
                self.events.publish(ws, event_type, payload, actor=actor)
            except Exception:
                pass

    @staticmethod
    def _parse(row: Any) -> dict[str, Any]:
        item = dict(row)
        for key, dest, default in (
            ("provenance_json", "provenance", {}),
            ("tags_json", "tags", []),
        ):
            raw = item.pop(key, None)
            try:
                item[dest] = json.loads(raw or json.dumps(default))
            except (ValueError, TypeError):
                item[dest] = default
        return item

    def _check_ws(self, conn: Any, ws: str) -> None:
        if not conn.execute("SELECT 1 FROM workspaces WHERE id=?", (ws,)).fetchone():
            raise NotFoundError("Workspace not found")

    def purge_expired(self, workspace_id: str | None = None) -> int:
        now = utc_now()
        with self.store.tx(immediate=True) as conn:
            if workspace_id:
                ws = validate_id(workspace_id, "workspace_id")
                rows = conn.execute(
                    "SELECT id, workspace_id FROM memory_entries WHERE workspace_id=? "
                    "AND status='active' AND expires_at IS NOT NULL AND expires_at <= ?",
                    (ws, now),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT id, workspace_id FROM memory_entries WHERE status='active' "
                    "AND expires_at IS NOT NULL AND expires_at <= ?",
                    (now,),
                ).fetchall()
            for row in rows:
                conn.execute(
                    "UPDATE memory_entries SET status='expired', updated_at=?, version=version+1 WHERE id=?",
                    (now, row["id"]),
                )
                conn.execute(
                    "INSERT INTO memory_history(id, memory_id, workspace_id, version, content, confidence, "
                    "status, changed_by, change_reason, created_at) "
                    "SELECT 'memh_' || lower(hex(randomblob(16))), id, workspace_id, version, content, "
                    "confidence, 'expired', 'system', 'TTL expired', ? FROM memory_entries WHERE id=?",
                    (now, row["id"]),
                )
                self.audit.append(
                    row["workspace_id"], actor="system", action="memory.expired",
                    resource_type="memory", resource_id=row["id"], risk="LOW",
                    outcome="expired", conn=conn,
                )
            return len(rows)

    def add(
        self,
        workspace_id: str,
        *,
        kind: str,
        content: str,
        key: str = "",
        subject: str = "",
        predicate: str = "",
        object_value: str = "",
        confidence: float = 0.6,
        importance: float = 0.5,
        source: str = "",
        provenance: dict[str, Any] | None = None,
        tags: list[str] | None = None,
        expires_at: str | None = None,
        ttl_s: int | None = None,
        actor: str = "system",
    ) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        clean_kind = ensure_enum(kind, "kind", MEMORY_KINDS)
        clean_content = ensure_str(content, "content", min_len=1, max_len=MAX_CONTENT)
        clean_key = ensure_str(key, "key", max_len=160, allow_empty=True) if key else ""
        clean_subject = ensure_str(subject, "subject", max_len=160, allow_empty=True) if subject else ""
        clean_predicate = (
            ensure_str(predicate, "predicate", max_len=160, allow_empty=True) if predicate else ""
        )
        clean_object = (
            ensure_str(object_value, "object", max_len=2000, allow_empty=True) if object_value else ""
        )
        clean_conf = ensure_number(confidence, "confidence", minimum=0.0, maximum=1.0)
        clean_imp = ensure_number(importance, "importance", minimum=0.0, maximum=1.0)
        clean_source = ensure_str(source, "source", max_len=300, allow_empty=True) if source else ""
        clean_prov = ensure_dict(redact_obj(provenance or {}), "provenance")
        clean_tags = validate_tags(tags or []) if tags else []
        expires = _parse_expiry(expires_at, ttl_s)
        mem_id = "mem_" + uuid.uuid4().hex
        now = utc_now()
        contradicting = ""
        if clean_kind == "semantic" and clean_subject and clean_predicate:
            with self.store.connect() as conn:
                existing = conn.execute(
                    "SELECT id, object, content FROM memory_entries WHERE workspace_id=? AND "
                    "kind='semantic' AND status='active' AND lower(subject)=lower(?) AND "
                    "lower(predicate)=lower(?) AND lower(object)<>lower(?) ORDER BY created_at LIMIT 1",
                    (ws, clean_subject, clean_predicate, clean_object),
                ).fetchone()
            if existing:
                contradicting = str(existing["id"])
        status = "contradicted" if contradicting else "active"
        with self.store.tx(immediate=True) as conn:
            self._check_ws(conn, ws)
            conn.execute(
                "INSERT INTO memory_entries(id, workspace_id, kind, key, content, subject, predicate, "
                "object, confidence, importance, source, provenance_json, tags_json, valid_from, "
                "expires_at, version, status, supersedes_id, created_at, updated_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    mem_id, ws, clean_kind, clean_key, clean_content, clean_subject, clean_predicate,
                    clean_object, clean_conf, clean_imp, clean_source,
                    json.dumps(clean_prov, sort_keys=True, ensure_ascii=False),
                    json.dumps(clean_tags), now, expires, 1, status, None, now, now,
                ),
            )
            conn.execute(
                "INSERT INTO memory_history(id, memory_id, workspace_id, version, content, confidence, "
                "status, changed_by, change_reason, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                ("memh_" + uuid.uuid4().hex, mem_id, ws, 1, clean_content, clean_conf, status,
                 actor, "created", now),
            )
            if contradicting:
                conn.execute(
                    "INSERT OR IGNORE INTO memory_relations(id, workspace_id, from_id, to_id, relation, "
                    "weight, created_at) VALUES (?,?,?,?,?,?,?)",
                    ("memr_" + uuid.uuid4().hex, ws, mem_id, contradicting, "contradicts", 1.0, now),
                )
            self.audit.append(
                ws, actor=actor, action="memory.created", resource_type="memory",
                resource_id=mem_id, risk="LOW",
                metadata={"kind": clean_kind, "status": status, "contradicts": contradicting},
                conn=conn,
            )
        self._emit(ws, "memory.created",
                   {"memory_id": mem_id, "kind": clean_kind, "status": status}, actor)
        return self.get(ws, mem_id)

    def get(self, workspace_id: str, memory_id: str) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        mid = validate_id(memory_id, "memory_id")
        self.purge_expired(ws)
        with self.store.connect() as conn:
            row = conn.execute(
                "SELECT * FROM memory_entries WHERE workspace_id=? AND id=?", (ws, mid)
            ).fetchone()
        if not row or str(row["status"]) == "expired":
            raise NotFoundError("Memory entry not found")
        return self._parse(row)

    def list(
        self,
        workspace_id: str,
        *,
        kind: str | None = None,
        status: str | None = None,
        tag: str | None = None,
        subject: str | None = None,
        query: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        ws = validate_id(workspace_id, "workspace_id")
        self.purge_expired(ws)
        clauses = ["workspace_id=?"]
        params: list[Any] = [ws]
        if kind:
            clauses.append("kind=?")
            params.append(ensure_enum(kind, "kind", MEMORY_KINDS))
        if status:
            clauses.append("status=?")
            params.append(ensure_enum(status, "status", MEMORY_STATUSES))
        if subject:
            clauses.append("lower(subject)=lower(?)")
            params.append(ensure_str(subject, "subject", max_len=160))
        if query:
            like = "%" + str(query).strip().lower()[:200] + "%"
            clauses.append("(lower(content) LIKE ? OR lower(key) LIKE ? OR lower(subject) LIKE ?)")
            params.extend([like, like, like])
        params.extend([int(limit), int(offset)])
        with self.store.connect() as conn:
            rows = conn.execute(  # nosec NEX-SEC-009: parameterized query, static column fragments
                f"SELECT * FROM memory_entries WHERE {' AND '.join(clauses)} "
                "ORDER BY updated_at DESC, id DESC LIMIT ? OFFSET ?",
                params,
            ).fetchall()
        items = [self._parse(r) for r in rows]
        if tag:
            items = [item for item in items if tag in (item.get("tags") or [])]
        return items

    def search(
        self,
        workspace_id: str,
        query: str,
        *,
        kinds: list[str] | None = None,
        limit: int = 10,
        include_inactive: bool = False,
    ) -> list[dict[str, Any]]:
        ws = validate_id(workspace_id, "workspace_id")
        text = ensure_str(query, "query", min_len=1, max_len=500)
        self.purge_expired(ws)
        now = datetime.now(timezone.utc)
        with self.store.connect() as conn:
            if include_inactive:
                rows = conn.execute(
                    "SELECT * FROM memory_entries WHERE workspace_id=? ORDER BY updated_at DESC LIMIT 2000",
                    (ws,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM memory_entries WHERE workspace_id=? AND status='active' "
                    "ORDER BY updated_at DESC LIMIT 2000", (ws,),
                ).fetchall()
        query_tokens = _tokens(text)
        query_low = text.lower()
        filtered_kinds = {ensure_enum(k, "kinds", MEMORY_KINDS) for k in kinds} if kinds else None
        scored: list[tuple[float, dict[str, Any]]] = []
        for row in rows:
            entry = self._parse(row)
            if filtered_kinds is not None and entry["kind"] not in filtered_kinds:
                continue
            haystack = " ".join(
                str(entry.get(k, "")) for k in ("content", "key", "subject", "predicate", "object")
            )
            entry_tokens = _tokens(haystack)
            overlap = len(query_tokens & entry_tokens)
            if query_tokens:
                coverage = overlap / max(1, len(query_tokens))
            else:
                coverage = 0.0
            substring = 1.0 if query_low in haystack.lower() else 0.0
            if overlap == 0 and substring == 0.0:
                continue
            updated = parse_ts(entry.get("updated_at"))
            age_days = max(0.0, (now - updated).total_seconds() / 86400.0) if updated else 0.0
            recency = 1.0 / (1.0 + math.log1p(age_days))
            score = (
                2.5 * coverage
                + 1.5 * substring
                + 1.0 * float(entry.get("importance", 0.5))
                + 0.75 * float(entry.get("confidence", 0.5))
                + 0.35 * recency
            )
            scored.append((round(score, 6), entry))
        scored.sort(key=lambda pair: (-pair[0], str(pair[1]["id"])))
        out = []
        for score, entry in scored[: int(limit)]:
            entry["score"] = score
            out.append(entry)
        return out

    def update(
        self,
        workspace_id: str,
        memory_id: str,
        *,
        content: str | None = None,
        confidence: float | None = None,
        importance: float | None = None,
        tags: list[str] | None = None,
        expires_at: str | None = None,
        ttl_s: int | None = None,
        object_value: str | None = None,
        actor: str = "system",
        reason: str = "updated",
    ) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        mid = validate_id(memory_id, "memory_id")
        clean_reason = ensure_str(reason, "reason", max_len=300, allow_empty=True) if reason else ""
        existing = self.get(ws, mid)
        if existing["status"] not in ("active", "contradicted"):
            raise ValidationError(
                "Only active or contradicted memory entries can be updated",
                fields={"status": "not updatable"},
            )
        new_content = existing["content"] if content is None else ensure_str(content, "content", min_len=1, max_len=MAX_CONTENT)
        new_conf = existing["confidence"] if confidence is None else ensure_number(confidence, "confidence", minimum=0.0, maximum=1.0)
        new_imp = existing["importance"] if importance is None else ensure_number(importance, "importance", minimum=0.0, maximum=1.0)
        new_tags = existing["tags"] if tags is None else validate_tags(tags)
        new_object = existing["object"] if object_value is None else ensure_str(object_value, "object", max_len=2000, allow_empty=True)
        new_expiry = existing.get("expires_at")
        if expires_at is not None or ttl_s is not None:
            new_expiry = _parse_expiry(expires_at, ttl_s)
        new_version = int(existing["version"]) + 1
        now = utc_now()
        with self.store.tx(immediate=True) as conn:
            conn.execute(
                "UPDATE memory_entries SET content=?, confidence=?, importance=?, tags_json=?, "
                "object=?, expires_at=?, version=?, updated_at=? WHERE workspace_id=? AND id=?",
                (new_content, new_conf, new_imp, json.dumps(new_tags), new_object, new_expiry,
                 new_version, now, ws, mid),
            )
            conn.execute(
                "INSERT INTO memory_history(id, memory_id, workspace_id, version, content, confidence, "
                "status, changed_by, change_reason, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                ("memh_" + uuid.uuid4().hex, mid, ws, new_version, new_content, new_conf,
                 existing["status"], actor, clean_reason, now),
            )
            self.audit.append(
                ws, actor=actor, action="memory.updated", resource_type="memory",
                resource_id=mid, risk="MEDIUM", metadata={"version": new_version}, conn=conn,
            )
        self._emit(ws, "memory.updated", {"memory_id": mid, "version": new_version}, actor)
        return self.get(ws, mid)

    def _set_status(
        self, workspace_id: str, memory_id: str, status: str, *, actor: str, reason: str
    ) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        mid = validate_id(memory_id, "memory_id")
        clean_status = ensure_enum(status, "status", MEMORY_STATUSES)
        now = utc_now()
        with self.store.tx(immediate=True) as conn:
            row = conn.execute(
                "SELECT * FROM memory_entries WHERE workspace_id=? AND id=?", (ws, mid)
            ).fetchone()
            if not row:
                raise NotFoundError("Memory entry not found")
            new_version = int(row["version"]) + 1
            conn.execute(
                "UPDATE memory_entries SET status=?, version=?, updated_at=? WHERE workspace_id=? AND id=?",
                (clean_status, new_version, now, ws, mid),
            )
            conn.execute(
                "INSERT INTO memory_history(id, memory_id, workspace_id, version, content, confidence, "
                "status, changed_by, change_reason, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                ("memh_" + uuid.uuid4().hex, mid, ws, new_version, row["content"],
                 float(row["confidence"]), clean_status, actor, str(reason)[:300], now),
            )
            self.audit.append(
                ws, actor=actor, action=f"memory.{clean_status}", resource_type="memory",
                resource_id=mid, risk="LOW",
                metadata={"from": row["status"], "to": clean_status}, conn=conn,
            )
        self._emit(ws, "memory.invalidated", {"memory_id": mid, "status": clean_status}, actor)
        return self.get(ws, mid)

    def invalidate(
        self, workspace_id: str, memory_id: str, *, reason: str = "", actor: str = "system"
    ) -> dict[str, Any]:
        return self._set_status(workspace_id, memory_id, "invalidated", actor=actor, reason=reason)

    def resolve_contradiction(
        self, workspace_id: str, memory_id: str, *, actor: str = "system", reason: str = ""
    ) -> dict[str, Any]:
        """Activate one contradicting fact and invalidate its semantic rivals."""
        ws = validate_id(workspace_id, "workspace_id")
        mid = validate_id(memory_id, "memory_id")
        target = self.get(ws, mid)
        now = utc_now()
        rivals: list[str] = []
        with self.store.tx(immediate=True) as conn:
            if target["kind"] == "semantic" and target["subject"] and target["predicate"]:
                rows = conn.execute(
                    "SELECT id FROM memory_entries WHERE workspace_id=? AND kind='semantic' "
                    "AND id<>? AND status IN ('active','contradicted') "
                    "AND lower(subject)=lower(?) AND lower(predicate)=lower(?)",
                    (ws, mid, target["subject"], target["predicate"]),
                ).fetchall()
                for row in rows:
                    rivals.append(str(row["id"]))
                    conn.execute(
                        "UPDATE memory_entries SET status='invalidated', version=version+1, updated_at=? "
                        "WHERE workspace_id=? AND id=?",
                        (now, ws, row["id"]),
                    )
                    conn.execute(
                        "INSERT INTO memory_history(id, memory_id, workspace_id, version, content, confidence, "
                        "status, changed_by, change_reason, created_at) "
                        "SELECT ?, id, workspace_id, version, content, confidence, 'invalidated', ?, ?, ? "
                        "FROM memory_entries WHERE id=?",
                        ("memh_" + uuid.uuid4().hex, actor, reason or "contradiction resolved",
                         now, row["id"]),
                    )
            conn.execute(
                "UPDATE memory_entries SET status='active', version=version+1, updated_at=? "
                "WHERE workspace_id=? AND id=?",
                (now, ws, mid),
            )
            conn.execute(
                "INSERT INTO memory_history(id, memory_id, workspace_id, version, content, confidence, "
                "status, changed_by, change_reason, created_at) "
                "SELECT ?, id, workspace_id, version, content, confidence, 'active', ?, ?, ? "
                "FROM memory_entries WHERE id=?",
                ("memh_" + uuid.uuid4().hex, actor, reason or "contradiction resolved", now, mid),
            )
            conn.execute(
                "UPDATE memory_relations SET relation='resolved_against' WHERE workspace_id=? "
                "AND from_id=? AND relation='contradicts'",
                (ws, mid),
            )
            self.audit.append(
                ws, actor=actor, action="memory.contradiction_resolved", resource_type="memory",
                resource_id=mid, risk="LOW", metadata={"rivals": rivals}, conn=conn,
            )
        return {"resolved": self.get(ws, mid), "invalidated": rivals}

    def contradictions(self, workspace_id: str) -> list[dict[str, Any]]:
        ws = validate_id(workspace_id, "workspace_id")
        with self.store.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM memory_entries WHERE workspace_id=? AND status='contradicted' "
                "ORDER BY created_at DESC", (ws,),
            ).fetchall()
        return [self._parse(r) for r in rows]

    def forget(
        self, workspace_id: str, memory_id: str, *, actor: str = "system"
    ) -> bool:
        ws = validate_id(workspace_id, "workspace_id")
        mid = validate_id(memory_id, "memory_id")
        with self.store.tx(immediate=True) as conn:
            row = conn.execute(
                "SELECT 1 FROM memory_entries WHERE workspace_id=? AND id=?", (ws, mid)
            ).fetchone()
            if not row:
                raise NotFoundError("Memory entry not found")
            conn.execute(
                "DELETE FROM memory_relations WHERE workspace_id=? AND (from_id=? OR to_id=?)",
                (ws, mid, mid),
            )
            conn.execute("DELETE FROM memory_history WHERE workspace_id=? AND memory_id=?", (ws, mid))
            conn.execute("DELETE FROM memory_entries WHERE workspace_id=? AND id=?", (ws, mid))
            self.audit.append(
                ws, actor=actor, action="memory.forgotten", resource_type="memory",
                resource_id=mid, risk="MEDIUM", conn=conn,
            )
        self._emit(ws, "memory.forgotten", {"memory_id": mid}, actor)
        return True

    def history(self, workspace_id: str, memory_id: str) -> list[dict[str, Any]]:
        ws = validate_id(workspace_id, "workspace_id")
        mid = validate_id(memory_id, "memory_id")
        with self.store.connect() as conn:
            if not conn.execute(
                "SELECT 1 FROM memory_entries WHERE workspace_id=? AND id=?", (ws, mid)
            ).fetchone():
                raise NotFoundError("Memory entry not found")
            rows = conn.execute(
                "SELECT * FROM memory_history WHERE workspace_id=? AND memory_id=? "
                "ORDER BY version DESC, created_at DESC", (ws, mid),
            ).fetchall()
        return [dict(r) for r in rows]

    def link(
        self,
        workspace_id: str,
        from_id: str,
        to_id: str,
        *,
        relation: str = "related",
        weight: float = 1.0,
        actor: str = "system",
    ) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        src = validate_id(from_id, "from_id")
        dst = validate_id(to_id, "to_id")
        if src == dst:
            raise ValidationError("A memory cannot link to itself", fields={"to_id": "invalid"})
        rel = ensure_str(relation, "relation", max_len=32, pattern=_REL_RE)
        w = ensure_number(weight, "weight", minimum=0.0, maximum=10.0)
        with self.store.tx(immediate=True) as conn:
            for mid in (src, dst):
                if not conn.execute(
                    "SELECT 1 FROM memory_entries WHERE workspace_id=? AND id=?", (ws, mid)
                ).fetchone():
                    raise NotFoundError("Memory entry not found")
            existing = conn.execute(
                "SELECT * FROM memory_relations WHERE workspace_id=? AND from_id=? AND to_id=? AND relation=?",
                (ws, src, dst, rel),
            ).fetchone()
            if existing:
                conn.execute("UPDATE memory_relations SET weight=? WHERE id=?", (w, existing["id"]))
                rel_id = existing["id"]
            else:
                rel_id = "memr_" + uuid.uuid4().hex
                conn.execute(
                    "INSERT INTO memory_relations(id, workspace_id, from_id, to_id, relation, weight, created_at) "
                    "VALUES (?,?,?,?,?,?,?)",
                    (rel_id, ws, src, dst, rel, w, utc_now()),
                )
            self.audit.append(
                ws, actor=actor, action="memory.linked", resource_type="memory",
                resource_id=src, risk="LOW", metadata={"to": dst, "relation": rel}, conn=conn,
            )
        return {
            "id": rel_id, "workspace_id": ws, "from_id": src, "to_id": dst,
            "relation": rel, "weight": w,
        }

    def graph(self, workspace_id: str, *, include_inactive: bool = True) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        self.purge_expired(ws)
        with self.store.connect() as conn:
            if include_inactive:
                node_rows = conn.execute(
                    "SELECT * FROM memory_entries WHERE workspace_id=? ORDER BY id", (ws,)
                ).fetchall()
            else:
                node_rows = conn.execute(
                    "SELECT * FROM memory_entries WHERE workspace_id=? AND status='active' ORDER BY id",
                    (ws,),
                ).fetchall()
            edges = conn.execute(
                "SELECT * FROM memory_relations WHERE workspace_id=? ORDER BY id", (ws,)
            ).fetchall()
        nodes = []
        known = set()
        for row in node_rows:
            item = self._parse(row)
            known.add(item["id"])
            nodes.append(item)
        edge_list = [dict(e) for e in edges if e["from_id"] in known and e["to_id"] in known]
        return {"nodes": nodes, "edges": edge_list}

    def neighbors(
        self, workspace_id: str, memory_id: str, *, depth: int = 1, limit: int = 50
    ) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        mid = validate_id(memory_id, "memory_id")
        hops = ensure_int(depth, "depth", minimum=1, maximum=5)
        self.get(ws, mid)
        graph = self.graph(ws)
        by_id = {n["id"]: n for n in graph["nodes"]}
        visited = {mid}
        frontier = {mid}
        edges_used: list[dict[str, Any]] = []
        for _ in range(hops):
            next_frontier: set[str] = set()
            for edge in graph["edges"]:
                if edge["from_id"] in frontier and edge["to_id"] not in visited:
                    next_frontier.add(edge["to_id"])
                    edges_used.append(edge)
                elif edge["to_id"] in frontier and edge["from_id"] not in visited:
                    next_frontier.add(edge["from_id"])
                    edges_used.append(edge)
                elif edge["from_id"] in visited and edge["to_id"] in visited:
                    if edge not in edges_used:
                        edges_used.append(edge)
            visited |= next_frontier
            frontier = next_frontier
            if not frontier:
                break
        nodes = [by_id[i] for i in sorted(visited) if i in by_id][: int(limit)]
        return {"root": mid, "nodes": nodes, "edges": edges_used[: int(limit) * 2]}


__all__ = ["MemoryStore"]
