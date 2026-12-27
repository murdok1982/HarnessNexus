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

"""Append-only, hash-chained audit ledger with redacted metadata.

Each entry hashes the previous entry hash plus a canonical JSON view of its own
fields. SQLite triggers forbid UPDATE/DELETE; ``verify()`` recomputes the complete
chain and pinpoints any modification or gap.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from typing import Any

from .redaction import redact_obj
from .storage import Store, utc_now
from .validation import canonical_json

GENESIS_HASH = "0" * 64


class AuditLedger:
    def __init__(self, store: Store):
        self.store = store

    @staticmethod
    def _hash_payload(payload: dict[str, Any]) -> str:
        return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()

    def _last_hash(self, conn: sqlite3.Connection) -> str:
        row = conn.execute(
            "SELECT entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        return str(row["entry_hash"]) if row else GENESIS_HASH

    def append(
        self,
        workspace_id: str,
        *,
        actor: str,
        action: str,
        resource_type: str = "",
        resource_id: str = "",
        risk: str = "LOW",
        outcome: str = "success",
        metadata: dict[str, Any] | None = None,
        conn: sqlite3.Connection | None = None,
    ) -> dict[str, Any]:
        """Append one entry. Pass ``conn`` to include the audit entry in a caller transaction."""
        if conn is not None:
            return self._append_on(conn, workspace_id, actor, action, resource_type,
                                   resource_id, risk, outcome, metadata)
        with self.store.tx(immediate=True) as tx:
            return self._append_on(tx, workspace_id, actor, action, resource_type,
                                   resource_id, risk, outcome, metadata)

    def _append_on(
        self,
        conn: sqlite3.Connection,
        workspace_id: str,
        actor: str,
        action: str,
        resource_type: str,
        resource_id: str,
        risk: str,
        outcome: str,
        metadata: dict[str, Any] | None,
    ) -> dict[str, Any]:
        ts = utc_now()
        safe_meta = redact_obj(metadata or {})
        prev_hash = self._last_hash(conn)
        payload = {
            "workspace_id": str(workspace_id),
            "ts": ts,
            "actor": str(actor),
            "action": str(action),
            "resource_type": str(resource_type),
            "resource_id": str(resource_id),
            "risk": str(risk),
            "outcome": str(outcome),
            "metadata": safe_meta,
            "prev_hash": prev_hash,
        }
        entry_hash = self._hash_payload(payload)
        cur = conn.execute(
            """
            INSERT INTO audit_log
              (workspace_id, ts, actor, action, resource_type, resource_id, risk, outcome,
               prev_hash, entry_hash, metadata_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                workspace_id,
                ts,
                actor,
                action,
                resource_type,
                resource_id,
                risk,
                outcome,
                prev_hash,
                entry_hash,
                json.dumps(safe_meta, sort_keys=True, ensure_ascii=False),
            ),
        )
        return {
            "seq": int(cur.lastrowid),
            "ts": ts,
            "entry_hash": entry_hash,
            "prev_hash": prev_hash,
        }

    def verify(self, *, conn: sqlite3.Connection | None = None) -> dict[str, Any]:
        """Recompute the whole chain. Returns ``{ok, checked, head, broken_at, reason}``."""
        if conn is not None:
            return self._verify_on(conn)
        with self.store.connect() as c:
            return self._verify_on(c)

    def _verify_on(self, conn: sqlite3.Connection) -> dict[str, Any]:
        rows = conn.execute(
            "SELECT seq, workspace_id, ts, actor, action, resource_type, resource_id, "
            "risk, outcome, prev_hash, entry_hash, metadata_json FROM audit_log ORDER BY seq"
        ).fetchall()
        expected_prev = GENESIS_HASH
        last_seq = 0
        for row in rows:
            seq = int(row["seq"])
            if seq != last_seq + 1:
                return {
                    "ok": False,
                    "checked": last_seq,
                    "broken_at": seq,
                    "reason": "audit sequence gap",
                    "head": expected_prev,
                }
            try:
                metadata = json.loads(row["metadata_json"])
            except (ValueError, TypeError):
                return {
                    "ok": False,
                    "checked": last_seq,
                    "broken_at": seq,
                    "reason": "invalid metadata JSON",
                    "head": expected_prev,
                }
            payload = {
                "workspace_id": row["workspace_id"],
                "ts": row["ts"],
                "actor": row["actor"],
                "action": row["action"],
                "resource_type": row["resource_type"],
                "resource_id": row["resource_id"],
                "risk": row["risk"],
                "outcome": row["outcome"],
                "metadata": metadata,
                "prev_hash": expected_prev,
            }
            recomputed = self._hash_payload(payload)
            if row["prev_hash"] != expected_prev or row["entry_hash"] != recomputed:
                return {
                    "ok": False,
                    "checked": last_seq,
                    "broken_at": seq,
                    "reason": "hash chain mismatch",
                    "head": expected_prev,
                }
            expected_prev = recomputed
            last_seq = seq
        return {
            "ok": True,
            "checked": last_seq,
            "broken_at": None,
            "reason": "",
            "head": expected_prev,
        }

    def list_entries(
        self,
        workspace_id: str | None = None,
        *,
        limit: int = 100,
        offset: int = 0,
        action: str | None = None,
        risk: str | None = None,
        conn: sqlite3.Connection | None = None,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if workspace_id is not None:
            clauses.append("workspace_id = ?")
            params.append(workspace_id)
        if action:
            clauses.append("action = ?")
            params.append(action)
        if risk:
            clauses.append("risk = ?")
            params.append(risk)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        sql = (
            "SELECT seq, workspace_id, ts, actor, action, resource_type, resource_id, risk, "
            "outcome, prev_hash, entry_hash, metadata_json FROM audit_log"
            + where
            + " ORDER BY seq DESC LIMIT ? OFFSET ?"
        )
        params.extend([int(limit), int(offset)])

        def _run(c: sqlite3.Connection) -> list[dict[str, Any]]:
            out = []
            for row in c.execute(sql, params).fetchall():
                item = dict(row)
                try:
                    item["metadata"] = json.loads(item.pop("metadata_json"))
                except (ValueError, TypeError):
                    item["metadata"] = {}
                out.append(item)
            return out

        if conn is not None:
            return _run(conn)
        with self.store.connect() as c:
            return _run(c)

    def head(self, conn: sqlite3.Connection | None = None) -> dict[str, Any]:
        result = self.verify(conn=conn)
        return {"head": result["head"], "entries": result["checked"], "ok": result["ok"]}


__all__ = ["AuditLedger", "GENESIS_HASH"]
