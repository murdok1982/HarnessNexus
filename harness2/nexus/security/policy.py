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

"""Policy Engine: risk matrix, external approvals and tool permissions.

Autonomy is high for LOW/MEDIUM work, but HIGH actions requested by an agent
become pending approvals decided by an authorized human who is not the requester.
CRITICAL actions are unconditionally denied for agents and through the API; the
risk matrix and security controls are immutable constants.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from ..audit import AuditLedger
from ..config import NexusConfig
from ..errors import ApprovalRequiredError, NotFoundError, PolicyError, ValidationError
from ..storage import Store, parse_ts, utc_now
from ..validation import RISKS, ROLES, canonical_json, ensure_enum, validate_id

# Non-modifiable security policy. No endpoint or agent can alter these mappings.
RISK_MATRIX: dict[str, str] = {
    # LOW: analysis, reports, proposals, evaluations, candidate creation
    "analyze": "LOW",
    "read": "LOW",
    "list": "LOW",
    "report": "LOW",
    "propose": "LOW",
    "evaluate": "LOW",
    "create_candidate": "LOW",
    "forge.run": "LOW",
    # MEDIUM: benchmarks, agent creation, unprivileged changes, authorized tools
    "run_benchmark": "MEDIUM",
    "benchmark.run": "MEDIUM",
    "create_agent": "MEDIUM",
    "edit_agent": "MEDIUM",
    "edit_harness": "MEDIUM",
    "use_tool": "MEDIUM",
    "tool.invoke": "MEDIUM",
    "mesh.run": "MEDIUM",
    "memory.write": "MEDIUM",
    "promote": "MEDIUM",
    # HIGH: external network, plugin install, production changes, policy changes, sensitive info
    "network_access": "HIGH",
    "http_request": "HIGH",
    "external_network": "HIGH",
    "install_plugin": "HIGH",
    "plugin.install": "HIGH",
    "production_change": "HIGH",
    "deploy.production": "HIGH",
    "modify_policy": "HIGH",
    "sensitive_access": "HIGH",
    "secret.reveal": "HIGH",
    "model.configure": "HIGH",
    "workspace.manage": "HIGH",
    # Hybrid worker dispatch is governed by classification and TLS policy; workspace members
    # may submit non-confidential jobs while worker registration remains admin-only.
    "deploy.worker.register": "MEDIUM",
    "deploy.worker.job": "MEDIUM",
    "deploy.worker.revoke": "MEDIUM",
    # CRITICAL: privilege escalation, unauthorized secrets, disabling audit, altering controls/evaluations/evidence
    "privilege_escalation": "CRITICAL",
    "secret_unauthorized": "CRITICAL",
    "disable_audit": "CRITICAL",
    "audit.disable": "CRITICAL",
    "modify_security": "CRITICAL",
    "security.modify": "CRITICAL",
    "delete_evidence": "CRITICAL",
    "evidence.delete": "CRITICAL",
    "alter_evaluation": "CRITICAL",
    "evaluation.alter": "CRITICAL",
    "self_approve": "CRITICAL",
    "approval.self": "CRITICAL",
}

CRITICAL_HARD_DENY = frozenset(
    {
        "privilege_escalation",
        "secret_unauthorized",
        "disable_audit",
        "audit.disable",
        "modify_security",
        "security.modify",
        "delete_evidence",
        "evidence.delete",
        "alter_evaluation",
        "evaluation.alter",
        "self_approve",
        "approval.self",
    }
)

ROLE_ORDER = {name: idx for idx, name in enumerate(ROLES)}


def classify_action(action: str) -> str:
    """Return risk level for an action. Unknown external actions fail-safe to HIGH."""
    key = str(action or "").strip().lower()
    if key in RISK_MATRIX:
        return RISK_MATRIX[key]
    if key.startswith(("read.", "list.", "get.", "analyze.", "report.", "propose.")):
        return "LOW"
    if key.startswith(("tool.", "memory.", "agent.", "forge.", "mesh.")):
        return "MEDIUM"
    if key.startswith(("security.", "audit.", "secret.", "deploy.", "plugin.", "model.")):
        return "CRITICAL" if key in CRITICAL_HARD_DENY else "HIGH"
    return "HIGH"


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


@dataclass
class PolicyDecision:
    allowed: bool
    risk: str
    outcome: str
    reason: str
    requires_approval: bool = False
    approval_id: str | None = None
    approval_token: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        out = {
            "allowed": self.allowed,
            "risk": self.risk,
            "outcome": self.outcome,
            "reason": self.reason,
            "requires_approval": self.requires_approval,
        }
        if self.approval_id:
            out["approval_id"] = self.approval_id
        return out


class PolicyEngine:
    def __init__(
        self,
        store: Store,
        config: NexusConfig | None = None,
        audit: AuditLedger | None = None,
    ):
        self.store = store
        self.config = config or store.config or NexusConfig.from_env()
        self.audit = audit or AuditLedger(store)

    # ------------------------------------------------------------------ authorization
    def authorize(
        self,
        workspace_id: str,
        *,
        actor: str,
        action: str,
        risk: str | None = None,
        actor_kind: str = "user",
        actor_role: str = "member",
        resource_type: str = "",
        resource_id: str = "",
        payload: dict[str, Any] | None = None,
        requester_agent: str = "",
        permissions: set[str] | list[str] | None = None,
        tool_name: str = "",
        audit: bool = True,
    ) -> PolicyDecision:
        ws = validate_id(workspace_id, "workspace_id")
        action_key = str(action or "").strip().lower()
        if action_key in CRITICAL_HARD_DENY:
            decision = PolicyDecision(
                False, "CRITICAL", "denied", "Critical actions are permanently denied to agents and APIs"
            )
            self._audit(ws, actor, action_key, decision, resource_type, resource_id, payload, audit)
            return decision
        level = risk or classify_action(action_key)
        if level not in RISKS:
            raise ValidationError("Invalid risk level", fields={"risk": f"one of {', '.join(RISKS)}"})
        if actor_kind not in ("user", "agent", "system"):
            raise ValidationError("Invalid actor kind", fields={"actor_kind": "user/agent/system"})
        if actor_role not in ROLE_ORDER and actor_kind != "system":
            raise ValidationError("Invalid role", fields={"actor_role": "invalid"})

        if level == "CRITICAL":
            decision = PolicyDecision(
                False, level, "denied", "CRITICAL risk actions are not permitted"
            )
            self._audit(ws, actor, action_key, decision, resource_type, resource_id, payload, audit)
            return decision

        if actor_kind == "agent" and permissions is not None:
            perms = {str(p) for p in permissions}
            needed = {f"tool:{tool_name}"} if tool_name else set()
            if not (
                "*" in perms
                or action_key in perms
                or f"action:{action_key}" in perms
                or (needed and needed <= perms)
                or any(p.endswith("*") and action_key.startswith(p[:-1]) for p in perms)
            ):
                decision = PolicyDecision(
                    False, level, "denied", "Permission scope does not allow this action"
                )
                self._audit(ws, actor, action_key, decision, resource_type, resource_id, payload, audit)
                return decision

        if actor_kind == "agent":
            if level == "HIGH":
                approval = self.request_approval(
                    ws,
                    action=action_key,
                    risk=level,
                    requested_by=actor,
                    requester_agent=requester_agent or actor,
                    payload=payload or {},
                    resource_type=resource_type,
                    resource_id=resource_id,
                    audit=audit,
                )
                decision = PolicyDecision(
                    False,
                    level,
                    "pending_approval",
                    "HIGH risk action requires external human approval",
                    requires_approval=True,
                    approval_id=approval["id"],
                    metadata=approval,
                )
                self._audit(
                    ws, actor, action_key, decision, resource_type, resource_id,
                    {**(payload or {}), "approval_id": approval["id"]}, audit,
                )
                return decision
            # LOW/MEDIUM allowed for an authenticated agent with permission scope
            decision = PolicyDecision(True, level, "allowed", "Agent authorized for LOW/MEDIUM action")
            self._audit(ws, actor, action_key, decision, resource_type, resource_id, payload, audit)
            return decision

        if actor_kind == "system":
            decision = PolicyDecision(True, level, "allowed", "Internal system action")
            self._audit(ws, actor, action_key, decision, resource_type, resource_id, payload, audit)
            return decision

        # Human user: admin/owner may perform HIGH directly (external authorization).
        role_rank = ROLE_ORDER.get(actor_role, 0)
        if level == "HIGH" and role_rank < ROLE_ORDER["admin"]:
            approval = self.request_approval(
                ws,
                action=action_key,
                risk=level,
                requested_by=actor,
                requester_agent="",
                payload=payload or {},
                resource_type=resource_type,
                resource_id=resource_id,
                audit=audit,
            )
            decision = PolicyDecision(
                False,
                level,
                "pending_approval",
                "HIGH risk action requires admin/owner authorization",
                requires_approval=True,
                approval_id=approval["id"],
                metadata=approval,
            )
            self._audit(
                ws, actor, action_key, decision, resource_type, resource_id,
                {**(payload or {}), "approval_id": approval["id"]}, audit,
            )
            return decision
        decision = PolicyDecision(True, level, "allowed", "Authorized by role and policy")
        self._audit(ws, actor, action_key, decision, resource_type, resource_id, payload, audit)
        return decision

    def enforce(self, workspace_id: str, **kwargs: Any) -> PolicyDecision:
        decision = self.authorize(workspace_id, **kwargs)
        if decision.allowed:
            return decision
        if decision.requires_approval:
            raise ApprovalRequiredError(
                decision.reason,
                fields={"approval_id": decision.approval_id or ""},
                details={"approval_id": decision.approval_id},
            )
        raise PolicyError(decision.reason, details=decision.to_dict())

    def _audit(
        self,
        workspace_id: str,
        actor: str,
        action: str,
        decision: PolicyDecision,
        resource_type: str,
        resource_id: str,
        payload: dict[str, Any] | None,
        enabled: bool,
    ) -> None:
        if not enabled:
            return
        meta: dict[str, Any] = {
            "reason": decision.reason,
            "outcome": decision.outcome,
            "payload_keys": sorted((payload or {}).keys())[:50],
        }
        if decision.approval_id:
            meta["approval_id"] = decision.approval_id
        self.audit.append(
            workspace_id,
            actor=actor,
            action=f"policy.{action}",
            resource_type=resource_type or "policy",
            resource_id=resource_id,
            risk=decision.risk,
            outcome=decision.outcome,
            metadata=meta,
        )

    # ------------------------------------------------------------------ approvals
    def request_approval(
        self,
        workspace_id: str,
        *,
        action: str,
        risk: str = "HIGH",
        requested_by: str,
        requester_agent: str = "",
        payload: dict[str, Any] | None = None,
        resource_type: str = "",
        resource_id: str = "",
        ttl_s: int = 3600,
        audit: bool = True,
    ) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        level = ensure_enum(risk, "risk", RISKS)
        if level in ("LOW", "MEDIUM"):
            raise ValidationError("Only HIGH or CRITICAL actions need approval", fields={"risk": "must be HIGH/CRITICAL"})
        if level == "CRITICAL":
            raise PolicyError("CRITICAL actions cannot be approved")
        if not 1 <= int(ttl_s) <= 7 * 24 * 3600:
            raise ValidationError("ttl_s out of range", fields={"ttl_s": "1..604800"})
        now = datetime.now(timezone.utc)
        expires = (now + timedelta(seconds=int(ttl_s))).isoformat(timespec="microseconds").replace("+00:00", "Z")
        approval_id = "apr_" + uuid.uuid4().hex
        raw_payload = payload or {}
        if not isinstance(raw_payload, dict):
            raise ValidationError("payload must be an object", fields={"payload": "must be object"})
        from ..redaction import redact_obj

        safe_payload = redact_obj(raw_payload)
        payload_hash = hashlib.sha256(canonical_json(raw_payload).encode()).hexdigest()
        action_key = str(action or "").strip()
        if not action_key or len(action_key) > 100:
            raise ValidationError("action is required", fields={"action": "invalid"})
        with self.store.tx(immediate=True) as conn:
            conn.execute(
                "INSERT INTO approvals(id, workspace_id, action, risk, requested_by, requester_agent, "
                "payload_json, status, created_at, expires_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (
                    approval_id,
                    ws,
                    action_key,
                    level,
                    str(requested_by),
                    str(requester_agent),
                    json.dumps({"payload": safe_payload, "payload_hash": payload_hash,
                                "resource_type": resource_type, "resource_id": resource_id},
                               sort_keys=True, ensure_ascii=False),
                    "pending",
                    utc_now(),
                    expires,
                ),
            )
            if audit:
                self.audit.append(
                    ws,
                    actor=requested_by,
                    action="approval.requested",
                    resource_type="approval",
                    resource_id=approval_id,
                    risk=level,
                    outcome="pending",
                    metadata={"action": action, "requester_agent": requester_agent},
                    conn=conn,
                )
        return self.get_approval(ws, approval_id)

    def get_approval(self, workspace_id: str, approval_id: str) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        aid = validate_id(approval_id, "approval_id")
        with self.store.connect() as conn:
            row = conn.execute(
                "SELECT * FROM approvals WHERE workspace_id=? AND id=?", (ws, aid)
            ).fetchone()
        if not row:
            raise NotFoundError("Approval not found")
        return self._public_approval(dict(row))

    @staticmethod
    def _public_approval(row: dict[str, Any]) -> dict[str, Any]:
        row.pop("approval_token_hash", None)
        try:
            payload = json.loads(row.pop("payload_json", "{}"))
        except (ValueError, TypeError):
            payload = {}
        row["payload"] = payload.get("payload", {})
        row["payload_hash"] = payload.get("payload_hash", "")
        row["resource_type"] = payload.get("resource_type", "")
        row["resource_id"] = payload.get("resource_id", "")
        return row

    def list_approvals(
        self, workspace_id: str, *, status: str | None = None, limit: int = 100
    ) -> list[dict[str, Any]]:
        ws = validate_id(workspace_id, "workspace_id")
        sql = "SELECT * FROM approvals WHERE workspace_id=?"
        params: list[Any] = [ws]
        if status:
            sql += " AND status=?"
            params.append(status)
        sql += " ORDER BY created_at DESC LIMIT ?"
        params.append(int(limit))
        with self.store.connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [self._public_approval(dict(r)) for r in rows]

    def decide_approval(
        self,
        workspace_id: str,
        approval_id: str,
        *,
        approver_user_id: str,
        approver_role: str,
        decision: str,
        reason: str = "",
    ) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        aid = validate_id(approval_id, "approval_id")
        if decision not in ("approved", "denied"):
            raise ValidationError("decision must be approved or denied", fields={"decision": "approved/denied"})
        if approver_role not in ("admin", "owner"):
            raise PolicyError("Only workspace admin/owner may decide approvals")
        clean_reason = str(reason or "").strip()[:500]
        error: Exception | None = None
        denied = False
        raw_token = ""
        with self.store.tx(immediate=True) as conn:
            row = conn.execute(
                "SELECT * FROM approvals WHERE workspace_id=? AND id=?", (ws, aid)
            ).fetchone()
            if not row:
                raise NotFoundError("Approval not found")
            if row["status"] != "pending":
                raise PolicyError("Approval is not pending")
            expires = parse_ts(row["expires_at"])
            if expires and expires <= datetime.now(timezone.utc):
                conn.execute("UPDATE approvals SET status='expired' WHERE id=?", (aid,))
                self.audit.append(
                    ws, actor=approver_user_id, action="approval.expired",
                    resource_type="approval", resource_id=aid, risk=row["risk"],
                    outcome="expired", conn=conn,
                )
                error = PolicyError("Approval request expired")
            elif approver_user_id == row["requested_by"] or (
                row["requester_agent"] and approver_user_id == row["requester_agent"]
            ):
                self.audit.append(
                    ws, actor=approver_user_id, action="approval.self_approve_denied",
                    resource_type="approval", resource_id=aid, risk="CRITICAL",
                    outcome="denied", metadata={"requester": row["requested_by"]}, conn=conn,
                )
                error = PolicyError("Requesters and agents cannot approve their own actions")
            elif decision == "denied":
                conn.execute(
                    "UPDATE approvals SET status='denied', decided_by=?, decision_reason=?, decided_at=? WHERE id=?",
                    (approver_user_id, clean_reason, utc_now(), aid),
                )
                self.audit.append(
                    ws, actor=approver_user_id, action="approval.denied",
                    resource_type="approval", resource_id=aid, risk=row["risk"],
                    outcome="denied", metadata={"reason": clean_reason}, conn=conn,
                )
                denied = True
            else:
                raw_token = "nxappr_" + secrets.token_urlsafe(32)
                token_hash = hash_token(raw_token)
                token_expires = (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat(
                    timespec="microseconds"
                ).replace("+00:00", "Z")
                conn.execute(
                    "UPDATE approvals SET status='approved', decided_by=?, decision_reason=?, decided_at=?, "
                    "approval_token_hash=?, token_expires_at=? WHERE id=?",
                    (approver_user_id, clean_reason, utc_now(), token_hash, token_expires, aid),
                )
                self.audit.append(
                    ws, actor=approver_user_id, action="approval.approved",
                    resource_type="approval", resource_id=aid, risk=row["risk"],
                    outcome="approved", metadata={"reason": clean_reason}, conn=conn,
                )
        if error is not None:
            raise error
        if denied:
            return self.get_approval(ws, aid)
        out = self.get_approval(ws, aid)
        out["approval_token"] = raw_token
        return out

    def consume_approval(
        self,
        workspace_id: str,
        approval_id: str,
        token: str,
        *,
        action: str,
        payload: dict[str, Any] | None = None,
        actor: str = "system",
    ) -> bool:
        ws = validate_id(workspace_id, "workspace_id")
        aid = validate_id(approval_id, "approval_id")
        supplied_hash = hash_token(str(token))
        with self.store.tx(immediate=True) as conn:
            row = conn.execute(
                "SELECT * FROM approvals WHERE workspace_id=? AND id=?", (ws, aid)
            ).fetchone()
            if not row:
                raise NotFoundError("Approval not found")
            if row["status"] != "approved":
                raise PolicyError("Approval is not in approved state")
            if row["action"] != action:
                raise PolicyError("Approval action does not match")
            token_exp = parse_ts(row["token_expires_at"])
            if token_exp and token_exp <= datetime.now(timezone.utc):
                raise PolicyError("Approval token expired")
            if not row["approval_token_hash"] or not hmac.compare_digest(
                supplied_hash, row["approval_token_hash"]
            ):
                raise PolicyError("Approval token is invalid")
            stored = json.loads(row["payload_json"] or "{}")
            if payload is not None:
                want = hashlib.sha256(canonical_json(payload).encode()).hexdigest()
                if stored.get("payload_hash") and stored["payload_hash"] != want:
                    raise PolicyError("Approval payload does not match request")
            conn.execute("UPDATE approvals SET status='consumed' WHERE id=?", (aid,))
            self.audit.append(
                ws, actor=actor, action="approval.consumed",
                resource_type="approval", resource_id=aid, risk=row["risk"],
                outcome="success", metadata={"action": action}, conn=conn,
            )
        return True


class ToolPermissionManager:
    """Checks agent tool allowlists, permission scopes and risk policy."""

    def __init__(self, policy: PolicyEngine):
        self.policy = policy

    def check(
        self,
        workspace_id: str,
        *,
        actor: str,
        action: str = "tool.invoke",
        actor_kind: str = "agent",
        actor_role: str = "member",
        tool_name: str,
        tool_risk: str = "MEDIUM",
        required_permissions: list[str] | tuple[str, ...] = (),
        granted_permissions: list[str] | tuple[str, ...] | None = None,
        allowed_tools: list[str] | tuple[str, ...] | None = None,
        payload: dict[str, Any] | None = None,
        requester_agent: str = "",
    ) -> PolicyDecision:
        if allowed_tools is not None and tool_name not in allowed_tools and "*" not in allowed_tools:
            decision = PolicyDecision(False, tool_risk, "denied", "Tool is not in the agent allowlist")
            self.policy._audit(
                workspace_id, actor, action, decision, "tool", tool_name, payload, True
            )
            return decision
        granted = set(granted_permissions or [])
        missing = [p for p in required_permissions if p not in granted and "*" not in granted]
        if missing:
            decision = PolicyDecision(
                False, tool_risk, "denied", "Missing required tool permissions: " + ", ".join(missing)
            )
            self.policy._audit(workspace_id, actor, action, decision, "tool", tool_name, payload, True)
            return decision
        return self.policy.authorize(
            workspace_id,
            actor=actor,
            action=action,
            risk=tool_risk,
            actor_kind=actor_kind,
            actor_role=actor_role,
            resource_type="tool",
            resource_id=tool_name,
            payload=payload,
            requester_agent=requester_agent,
            permissions=None,
        )


__all__ = [
    "CRITICAL_HARD_DENY",
    "PolicyDecision",
    "PolicyEngine",
    "RISK_MATRIX",
    "ToolPermissionManager",
    "classify_action",
    "hash_token",
]
