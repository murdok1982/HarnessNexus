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

"""Structured logs, traces/spans, metrics, timeline, cost monitor and diagnostics."""

from __future__ import annotations

import contextvars
import json
import threading
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from .audit import AuditLedger
from .config import NexusConfig
from .redaction import is_sensitive_key as _is_sensitive_log_key
from .redaction import redact, redact_obj
from .storage import Store, utc_now
from .validation import validate_id

_request_id: contextvars.ContextVar[str] = contextvars.ContextVar("nexus_request_id", default="")
_trace_id: contextvars.ContextVar[str] = contextvars.ContextVar("nexus_trace_id", default="")
_span_id: contextvars.ContextVar[str] = contextvars.ContextVar("nexus_span_id", default="")
_workspace_id: contextvars.ContextVar[str] = contextvars.ContextVar("nexus_workspace_id", default="")

_LEVELS = {"DEBUG": 10, "INFO": 20, "WARNING": 30, "ERROR": 40}


def new_trace_id() -> str:
    return "tr_" + uuid.uuid4().hex


def current_trace_id() -> str:
    return _trace_id.get()


def current_span_id() -> str:
    return _span_id.get()


def current_request_id() -> str:
    return _request_id.get()


class RequestContext:
    """Sets request/workspace correlation for one HTTP request or CLI operation."""

    def __init__(self, *, request_id: str | None = None, workspace_id: str = ""):
        self.request_id = request_id or ("req_" + uuid.uuid4().hex[:20])
        self.workspace_id = workspace_id
        self._tokens: list[tuple[contextvars.ContextVar[str], contextvars.Token[str]]] = []

    def __enter__(self) -> RequestContext:
        self._tokens.append((_request_id, _request_id.set(self.request_id)))
        if self.workspace_id:
            self._tokens.append((_workspace_id, _workspace_id.set(self.workspace_id)))
        return self

    def __exit__(self, *exc: Any) -> None:
        for var, token in reversed(self._tokens):
            try:
                var.reset(token)
            except ValueError:
                pass
        self._tokens.clear()


class StructuredLogger:
    """JSON-lines logger with redaction and correlation fields."""

    def __init__(self, config: NexusConfig, *, path: Path | str | None = None):
        self.config = config
        self.path = Path(path) if path else config.logs_dir / "nexus.jsonl"
        self._lock = threading.Lock()
        self._threshold = _LEVELS.get(str(config.log_level).upper(), 20)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def log(self, level: str, event: str, **fields: Any) -> dict[str, Any]:
        lvl = str(level).upper()
        if _LEVELS.get(lvl, 20) < self._threshold:
            return {}
        record: dict[str, Any] = {
            "ts": utc_now(),
            "level": lvl,
            "event": str(event),
            "request_id": _request_id.get(),
            "trace_id": _trace_id.get(),
            "span_id": _span_id.get(),
            "workspace_id": _workspace_id.get(),
        }
        for key, value in fields.items():
            key_text = str(key)
            if _is_sensitive_log_key(key_text) and not isinstance(value, (dict, list)):
                record[key_text] = "[REDACTED]" if value not in (None, "") else value
            else:
                record[key_text] = redact_obj(value)
        line = json.dumps(record, ensure_ascii=False, default=str)
        if len(line) > 131_072:
            line = json.dumps(
                {"ts": record["ts"], "level": lvl, "event": str(event), "truncated": True},
                ensure_ascii=False,
            )
        with self._lock:
            try:
                with open(self.path, "a", encoding="utf-8") as fh:
                    fh.write(line + "\n")
            except OSError:
                pass
        return record

    def debug(self, event: str, **fields: Any) -> dict[str, Any]:
        return self.log("DEBUG", event, **fields)

    def info(self, event: str, **fields: Any) -> dict[str, Any]:
        return self.log("INFO", event, **fields)

    def warning(self, event: str, **fields: Any) -> dict[str, Any]:
        return self.log("WARNING", event, **fields)

    def error(self, event: str, **fields: Any) -> dict[str, Any]:
        return self.log("ERROR", event, **fields)

    def recent(self, limit: int = 100) -> list[dict[str, Any]]:
        if not self.path.is_file():
            return []
        try:
            lines = self.path.read_text(encoding="utf-8", errors="replace").splitlines()[-limit:]
        except OSError:
            return []
        out = []
        for line in lines:
            try:
                out.append(json.loads(line))
            except ValueError:
                continue
        return out


class Tracer:
    def __init__(self, store: Store, logger: StructuredLogger | None = None):
        self.store = store
        self.logger = logger

    @staticmethod
    def new_span_id() -> str:
        return "sp_" + uuid.uuid4().hex

    @contextmanager
    def span(
        self,
        workspace_id: str,
        name: str,
        *,
        trace_id: str | None = None,
        parent_id: str | None = None,
        kind: str = "internal",
        attributes: dict[str, Any] | None = None,
    ) -> Iterator[dict[str, Any]]:
        ws = validate_id(workspace_id, "workspace_id")
        tr = trace_id or _trace_id.get() or new_trace_id()
        parent = parent_id if parent_id is not None else _span_id.get()
        span_id = self.new_span_id()
        start_ts = utc_now()
        start_mono = time.monotonic()
        attrs = redact_obj(attributes or {})
        with self.store.tx(immediate=True) as conn:
            conn.execute(
                "INSERT INTO spans(id, workspace_id, trace_id, span_id, parent_id, name, kind, "
                "start_ts, status, attributes_json) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (
                    "spanrow_" + uuid.uuid4().hex,
                    ws,
                    tr,
                    span_id,
                    parent or "",
                    str(name)[:160],
                    str(kind)[:40],
                    start_ts,
                    "running",
                    json.dumps(attrs, sort_keys=True, ensure_ascii=False, default=str),
                ),
            )
        t_trace = _trace_id.set(tr)
        t_span = _span_id.set(span_id)
        status = "ok"
        events: list[dict[str, Any]] = []
        try:
            yield {"trace_id": tr, "span_id": span_id, "parent_id": parent or ""}
        except BaseException as exc:
            status = "error"
            events.append({"ts": utc_now(), "event": "exception", "type": type(exc).__name__})
            raise
        finally:
            end_ts = utc_now()
            duration_ms = round((time.monotonic() - start_mono) * 1000, 2)
            try:
                with self.store.tx(immediate=True) as conn:
                    conn.execute(
                        "UPDATE spans SET end_ts=?, status=?, attributes_json=?, events_json=? "
                        "WHERE workspace_id=? AND span_id=?",
                        (
                            end_ts,
                            status,
                            json.dumps(
                                {**attrs, "duration_ms": duration_ms},
                                sort_keys=True,
                                ensure_ascii=False,
                                default=str,
                            ),
                            json.dumps(events, ensure_ascii=False),
                            ws,
                            span_id,
                        ),
                    )
            except Exception:
                pass
            if self.logger:
                self.logger.info(
                    "span.end", name=str(name), trace_id=tr, span_id=span_id, status=status,
                    duration_ms=duration_ms,
                )
            _trace_id.reset(t_trace)
            _span_id.reset(t_span)

    def list_spans(
        self, workspace_id: str, *, trace_id: str | None = None, limit: int = 200
    ) -> list[dict[str, Any]]:
        ws = validate_id(workspace_id, "workspace_id")
        sql = "SELECT * FROM spans WHERE workspace_id=?"
        params: list[Any] = [ws]
        if trace_id:
            sql += " AND trace_id=?"
            params.append(trace_id)
        sql += " ORDER BY start_ts ASC LIMIT ?"
        params.append(int(limit))
        with self.store.connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        out = []
        for row in rows:
            item = dict(row)
            for key, dest in (("attributes_json", "attributes"), ("events_json", "events")):
                raw = item.pop(key, "{}")
                try:
                    item[dest] = json.loads(raw or ("{}" if dest == "attributes" else "[]"))
                except (ValueError, TypeError):
                    item[dest] = {}
            out.append(item)
        return out

    def get_trace(self, workspace_id: str, trace_id: str) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        tid = validate_id(trace_id, "trace_id")
        spans = self.list_spans(ws, trace_id=tid, limit=500)
        with self.store.connect() as conn:
            exec_rows = conn.execute(
                "SELECT * FROM executions WHERE workspace_id=? AND trace_id=? ORDER BY created_at",
                (ws, tid),
            ).fetchall()
        executions = []
        for row in exec_rows:
            item = dict(row)
            for key in ("input_json", "output_json"):
                try:
                    item[key.replace("_json", "")] = json.loads(item.pop(key) or "{}")
                except (ValueError, TypeError):
                    item[key.replace("_json", "")] = {}
            executions.append(item)
        return {"trace_id": tid, "spans": spans, "executions": executions}


class Metrics:
    def __init__(self, store: Store):
        self.store = store

    def record(
        self,
        workspace_id: str,
        name: str,
        value: float,
        *,
        kind: str = "counter",
        labels: dict[str, Any] | None = None,
    ) -> None:
        ws = validate_id(workspace_id, "workspace_id")
        if kind not in ("counter", "gauge", "histogram"):
            kind = "counter"
        with self.store.tx(immediate=True) as conn:
            conn.execute(
                "INSERT INTO metrics(workspace_id, name, kind, value, labels_json, ts) VALUES (?,?,?,?,?,?)",
                (
                    ws,
                    str(name)[:100],
                    kind,
                    float(value),
                    json.dumps(redact_obj(labels or {}), sort_keys=True, ensure_ascii=False),
                    utc_now(),
                ),
            )

    def list(self, workspace_id: str, *, name: str | None = None, limit: int = 500) -> list[dict[str, Any]]:
        ws = validate_id(workspace_id, "workspace_id")
        sql = "SELECT * FROM metrics WHERE workspace_id=?"
        params: list[Any] = [ws]
        if name:
            sql += " AND name=?"
            params.append(name)
        sql += " ORDER BY id DESC LIMIT ?"
        params.append(int(limit))
        with self.store.connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        out = []
        for row in rows:
            item = dict(row)
            try:
                item["labels"] = json.loads(item.pop("labels_json") or "{}")
            except (ValueError, TypeError):
                item["labels"] = {}
            out.append(item)
        return out

    def aggregate(self, workspace_id: str) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        with self.store.connect() as conn:
            rows = conn.execute(
                "SELECT name, kind, COUNT(*) AS count, SUM(value) AS total, AVG(value) AS avg, "
                "MIN(value) AS min, MAX(value) AS max FROM metrics WHERE workspace_id=? "
                "GROUP BY name, kind ORDER BY name",
                (ws,),
            ).fetchall()
        return {
            row["name"]: {
                "kind": row["kind"],
                "count": int(row["count"]),
                "total": float(row["total"] or 0),
                "avg": float(row["avg"] or 0),
                "min": float(row["min"] or 0),
                "max": float(row["max"] or 0),
            }
            for row in rows
        }


class CostMonitor:
    def __init__(self, store: Store):
        self.store = store

    def summary(self, workspace_id: str) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        with self.store.connect() as conn:
            total_row = conn.execute(
                "SELECT COUNT(*) AS runs, COALESCE(SUM(cost_usd),0) AS cost, "
                "COALESCE(SUM(tokens_in),0) AS tin, COALESCE(SUM(tokens_out),0) AS tout, "
                "COALESCE(AVG(latency_ms),0) AS avg_latency FROM executions WHERE workspace_id=?",
                (ws,),
            ).fetchone()
            by_kind = conn.execute(
                "SELECT kind, COUNT(*) AS runs, COALESCE(SUM(cost_usd),0) AS cost, "
                "COALESCE(SUM(tokens_in),0) AS tin, COALESCE(SUM(tokens_out),0) AS tout "
                "FROM executions WHERE workspace_id=? GROUP BY kind ORDER BY cost DESC",
                (ws,),
            ).fetchall()
            by_agent = conn.execute(
                "SELECT agent_id, COUNT(*) AS runs, COALESCE(SUM(cost_usd),0) AS cost, "
                "COALESCE(SUM(tokens_in),0) AS tin, COALESCE(SUM(tokens_out),0) AS tout "
                "FROM executions WHERE workspace_id=? GROUP BY agent_id ORDER BY cost DESC LIMIT 50",
                (ws,),
            ).fetchall()
            by_day = conn.execute(
                "SELECT substr(created_at,1,10) AS day, COUNT(*) AS runs, "
                "COALESCE(SUM(cost_usd),0) AS cost FROM executions WHERE workspace_id=? "
                "GROUP BY day ORDER BY day DESC LIMIT 30",
                (ws,),
            ).fetchall()
        return {
            "totals": {
                "runs": int(total_row["runs"]),
                "cost_usd": round(float(total_row["cost"]), 6),
                "tokens_in": int(total_row["tin"]),
                "tokens_out": int(total_row["tout"]),
                "avg_latency_ms": round(float(total_row["avg_latency"]), 2),
            },
            "by_kind": [dict(r) for r in by_kind],
            "by_agent": [dict(r) for r in by_agent],
            "by_day": [dict(r) for r in by_day],
        }


class Diagnostics:
    def __init__(self, store: Store, config: NexusConfig, audit: AuditLedger | None = None):
        self.store = store
        self.config = config
        self.audit = audit or AuditLedger(store)

    def report(self) -> dict[str, Any]:
        integrity = self.store.integrity_check()
        audit_result = self.audit.verify()
        counts: dict[str, int] = {}
        with self.store.connect() as conn:
            for table in (
                "workspaces", "users", "agents", "agent_versions", "executions", "workflows",
                "memory_entries", "experiments", "candidates", "benchmark_runs", "tools",
                "model_providers", "secrets", "approvals", "security_findings", "events", "spans",
            ):
                try:
                    row = conn.execute(f"SELECT COUNT(*) AS c FROM {table}").fetchone()  # nosec NEX-SEC-009: parameterized query, static column fragments
                    counts[table] = int(row["c"]) if row else 0
                except Exception:
                    counts[table] = -1
        return {
            "ok": bool(integrity == "ok" and audit_result["ok"]),
            "database": {
                "path": str(self.store.path),
                "schema_version": self.store.schema_version(),
                "journal_mode": self.store.journal_mode(),
                "integrity_check": integrity,
            },
            "audit": audit_result,
            "counts": counts,
            "home": str(self.config.home),
        }


def timeline(store: Store, workspace_id: str, *, limit: int = 100) -> list[dict[str, Any]]:
    ws = validate_id(workspace_id, "workspace_id")
    items: list[dict[str, Any]] = []
    with store.connect() as conn:
        for row in conn.execute(
            "SELECT id, type, actor, payload_json, ts FROM events WHERE workspace_id=? "
            "ORDER BY id DESC LIMIT ?", (ws, limit),
        ).fetchall():
            try:
                payload = json.loads(row["payload_json"] or "{}")
            except (ValueError, TypeError):
                payload = {}
            items.append({
                "kind": "event", "id": f"evt_{row['id']}", "ts": row["ts"],
                "title": row["type"], "actor": row["actor"], "status": "ok", "detail": payload,
            })
        for row in conn.execute(
            "SELECT id, kind, status, objective, created_at, latency_ms, cost_usd, trace_id "
            "FROM executions WHERE workspace_id=? ORDER BY created_at DESC LIMIT ?", (ws, limit),
        ).fetchall():
            items.append({
                "kind": "execution", "id": row["id"], "ts": row["created_at"],
                "title": f"{row['kind']}: {row['objective'][:80]}", "actor": "system",
                "status": row["status"],
                "detail": {
                    "latency_ms": row["latency_ms"], "cost_usd": row["cost_usd"],
                    "trace_id": row["trace_id"],
                },
            })
        for row in conn.execute(
            "SELECT span_id, trace_id, name, kind, start_ts, status, attributes_json FROM spans "
            "WHERE workspace_id=? ORDER BY start_ts DESC LIMIT ?", (ws, limit),
        ).fetchall():
            try:
                attrs = json.loads(row["attributes_json"] or "{}")
            except (ValueError, TypeError):
                attrs = {}
            items.append({
                "kind": "span", "id": row["span_id"], "ts": row["start_ts"],
                "title": row["name"], "actor": row["kind"], "status": row["status"],
                "detail": {"trace_id": row["trace_id"], **attrs},
            })
        for row in conn.execute(
            "SELECT seq, action, actor, risk, outcome, ts, resource_type, resource_id FROM audit_log "
            "WHERE workspace_id=? ORDER BY seq DESC LIMIT ?", (ws, limit),
        ).fetchall():
            items.append({
                "kind": "audit", "id": f"aud_{row['seq']}", "ts": row["ts"],
                "title": row["action"], "actor": row["actor"], "status": row["outcome"],
                "detail": {
                    "risk": row["risk"], "resource_type": row["resource_type"],
                    "resource_id": row["resource_id"],
                },
            })
    items.sort(key=lambda x: str(x["ts"]), reverse=True)
    return items[:limit]


__all__ = [
    "CostMonitor",
    "Diagnostics",
    "Metrics",
    "RequestContext",
    "StructuredLogger",
    "Tracer",
    "current_request_id",
    "current_span_id",
    "current_trace_id",
    "new_trace_id",
    "redact",
    "timeline",
]
