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

"""Persisted event bus with in-process subscribers for live platform updates."""

from __future__ import annotations

import json
import sqlite3
import threading
from typing import Any, Callable

from .errors import ValidationError
from .redaction import redact_obj
from .storage import Store, utc_now
from .validation import ensure_str, validate_id

Subscriber = Callable[[dict[str, Any]], None]


class EventBus:
    def __init__(self, store: Store):
        self.store = store
        self._subscribers: list[tuple[str, Subscriber]] = []
        self._lock = threading.RLock()

    @staticmethod
    def _match(pattern: str, event_type: str) -> bool:
        if pattern in ("*", event_type):
            return True
        if pattern.endswith(".*"):
            return event_type.startswith(pattern[:-1])
        if pattern.endswith("*"):
            return event_type.startswith(pattern[:-1])
        return False

    def subscribe(self, pattern: str, callback: Subscriber) -> Callable[[], None]:
        if not callable(callback):
            raise ValidationError("Subscriber must be callable")
        entry = (str(pattern or "*"), callback)
        with self._lock:
            self._subscribers.append(entry)

        def _unsubscribe() -> None:
            with self._lock:
                try:
                    self._subscribers.remove(entry)
                except ValueError:
                    pass

        return _unsubscribe

    def publish(
        self,
        workspace_id: str,
        event_type: str,
        payload: dict[str, Any] | None = None,
        *,
        actor: str = "system",
        correlation_id: str = "",
        conn: sqlite3.Connection | None = None,
    ) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        etype = ensure_str(event_type, "type", min_len=1, max_len=96)
        safe_payload = redact_obj(payload or {})
        ts = utc_now()
        data = json.dumps(safe_payload, sort_keys=True, ensure_ascii=False, default=str)
        if conn is not None:
            cur = conn.execute(
                "INSERT INTO events(workspace_id, type, actor, payload_json, correlation_id, ts) "
                "VALUES (?,?,?,?,?,?)",
                (ws, etype, str(actor)[:128], data, str(correlation_id)[:128], ts),
            )
            event_id = int(cur.lastrowid)
        else:
            with self.store.tx(immediate=True) as tx:
                cur = tx.execute(
                    "INSERT INTO events(workspace_id, type, actor, payload_json, correlation_id, ts) "
                    "VALUES (?,?,?,?,?,?)",
                    (ws, etype, str(actor)[:128], data, str(correlation_id)[:128], ts),
                )
                event_id = int(cur.lastrowid)
        event = {
            "id": event_id,
            "workspace_id": ws,
            "type": etype,
            "actor": str(actor)[:128],
            "payload": safe_payload,
            "correlation_id": str(correlation_id)[:128],
            "ts": ts,
        }
        with self._lock:
            targets = [(p, cb) for p, cb in self._subscribers if self._match(p, etype)]
        for _pattern, callback in targets:
            try:
                callback(event)
            except Exception:
                # Subscribers must never break the producer.
                continue
        return event

    def list_events(
        self,
        workspace_id: str,
        *,
        after_id: int = 0,
        event_type: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        ws = validate_id(workspace_id, "workspace_id")
        sql = "SELECT * FROM events WHERE workspace_id=? AND id>?"
        params: list[Any] = [ws, int(after_id)]
        if event_type:
            sql += " AND type=?"
            params.append(event_type)
        sql += " ORDER BY id ASC LIMIT ?"
        params.append(int(limit))
        with self.store.connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        out = []
        for row in rows:
            item = dict(row)
            try:
                item["payload"] = json.loads(item.pop("payload_json") or "{}")
            except (ValueError, TypeError):
                item["payload"] = {}
            out.append(item)
        return out

    def latest_id(self, workspace_id: str) -> int:
        with self.store.connect() as conn:
            row = conn.execute(
                "SELECT COALESCE(MAX(id),0) AS m FROM events WHERE workspace_id=?",
                (workspace_id,),
            ).fetchone()
        return int(row["m"]) if row else 0


__all__ = ["EventBus"]
