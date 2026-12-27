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

"""Model Router: Ollama, llama.cpp and OpenAI-compatible adapters.

Routing selects the best eligible provider by capability match, configured
latency, cost and prior failures. Failures open a per-provider circuit breaker
that recovers after a cooldown; requests fall back across eligible providers.
Responses are cached with a TTL, budgets are enforced before spending and all
network calls go through the SSRF-safe HTTP client with an explicit per-provider
host allowlist.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
import urllib.parse
import uuid
from typing import Any

from .audit import AuditLedger
from .config import NexusConfig
from .errors import (
    ConflictError,
    NotFoundError,
    PolicyError,
    ProviderError,
    ValidationError,
)
from .events import EventBus
from .redaction import redact, redact_obj
from .security.policy import PolicyEngine
from .security.sandbox import SandboxError, safe_http_request, validate_url
from .security.secrets import SecretManager
from .storage import Store, utc_now
from .validation import (
    PROVIDER_KINDS,
    ensure_bool,
    ensure_dict,
    ensure_enum,
    ensure_int,
    ensure_list,
    ensure_number,
    ensure_str,
    validate_id,
)

_PROVIDER_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.:-]{0,63}$")
_SECRET_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")
_CAPABILITY_RE = re.compile(r"^[a-z0-9][a-z0-9_.:-]{0,31}$")
_MAX_MESSAGES = 64
_MAX_MESSAGE_CHARS = 32_000
_DEFAULT_CACHE_TTL = 60
_DEFAULT_CIRCUIT_THRESHOLD = 3
_DEFAULT_CIRCUIT_COOLDOWN = 20.0


class CircuitBreaker:
    """In-process per-provider circuit breaker with cooldown and half-open trial."""

    def __init__(self, threshold: int = _DEFAULT_CIRCUIT_THRESHOLD, cooldown_s: float = _DEFAULT_CIRCUIT_COOLDOWN):
        self.threshold = int(threshold)
        self.cooldown_s = float(cooldown_s)
        self._state: dict[str, dict[str, Any]] = {}

    def is_open(self, key: str, now: float | None = None) -> bool:
        info = self._state.get(key)
        if not info or not info.get("open_until"):
            return False
        current = time.monotonic() if now is None else now
        return current < float(info["open_until"])

    def failure(self, key: str, *, now: float | None = None) -> None:
        current = time.monotonic() if now is None else now
        info = self._state.setdefault(key, {"failures": 0, "open_until": 0.0})
        info["failures"] += 1
        if info["failures"] >= self.threshold:
            info["open_until"] = current + self.cooldown_s

    def success(self, key: str) -> None:
        self._state[key] = {"failures": 0, "open_until": 0.0}

    def state(self, key: str) -> dict[str, Any]:
        info = self._state.get(key, {"failures": 0, "open_until": 0.0})
        return {
            "failures": int(info["failures"]),
            "open": self.is_open(key),
            "open_until": float(info.get("open_until", 0.0)),
        }


class ModelRouter:
    def __init__(
        self,
        store: Store,
        config: NexusConfig | None = None,
        audit: AuditLedger | None = None,
        events: EventBus | None = None,
        secrets: SecretManager | None = None,
        policy: PolicyEngine | None = None,
        cache_ttl_s: int = _DEFAULT_CACHE_TTL,
        circuit_threshold: int = _DEFAULT_CIRCUIT_THRESHOLD,
        circuit_cooldown_s: float = _DEFAULT_CIRCUIT_COOLDOWN,
    ):
        self.store = store
        self.config = config or store.config or NexusConfig.from_env()
        self.audit = audit or AuditLedger(store)
        self.events = events
        self.secrets = secrets or SecretManager(store, self.config)
        self.policy = policy or PolicyEngine(store, self.config, self.audit)
        self.cache_ttl_s = int(cache_ttl_s)
        self.breaker = CircuitBreaker(circuit_threshold, circuit_cooldown_s)
        self._ensure_cache_table()

    def _ensure_cache_table(self) -> None:
        with self.store.tx(immediate=True) as conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS model_cache ("
                "workspace_id TEXT NOT NULL, cache_key TEXT NOT NULL, response_json TEXT NOT NULL, "
                "provider_id TEXT NOT NULL DEFAULT '', cost_usd REAL NOT NULL DEFAULT 0, "
                "expires_at TEXT NOT NULL, created_at TEXT NOT NULL, "
                "PRIMARY KEY (workspace_id, cache_key))"
            )

    def _emit(self, ws: str, event_type: str, payload: dict[str, Any], actor: str) -> None:
        if self.events is not None:
            try:
                self.events.publish(ws, event_type, payload, actor=actor)
            except Exception:
                pass

    # ------------------------------------------------------------------ provider CRUD
    @staticmethod
    def _parse(row: Any) -> dict[str, Any]:
        item = dict(row)
        for key, dest, default in (
            ("capabilities_json", "capabilities", []),
            ("config_json", "config", {}),
        ):
            try:
                item[dest] = json.loads(item.pop(key, None) or json.dumps(default))
            except (ValueError, TypeError):
                item[dest] = default
        item["enabled"] = bool(item.get("enabled"))
        return item

    def _validate_base_url(self, base_url: str, kind: str) -> str:
        text = ensure_str(base_url, "base_url", min_len=8, max_len=500)
        try:
            parsed = urllib.parse.urlsplit(text)
        except ValueError as exc:
            raise ValidationError("Invalid base_url", fields={"base_url": "invalid URL"}) from exc
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValidationError("base_url must be http(s)", fields={"base_url": "invalid scheme/host"})
        if parsed.username or parsed.password:
            raise ValidationError(
                "base_url must not embed credentials", fields={"base_url": "credentials not allowed"}
            )
        if parsed.query or parsed.fragment:
            raise ValidationError("base_url must not include query/fragment", fields={"base_url": "invalid"})
        host = parsed.hostname.lower()
        is_loopback = host in ("127.0.0.1", "localhost", "::1")
        if kind != "ollama" and parsed.scheme != "https" and not is_loopback:
            raise ValidationError(
                "Remote model endpoints require HTTPS", fields={"base_url": "requires https"}
            )
        # Validate with the explicit provider configuration allowlist.
        try:
            validate_url(text, allow_private=True, allowlist=[host], resolve_dns=False)
        except SandboxError as exc:
            raise ValidationError(str(exc), fields={"base_url": "rejected by URL policy"}) from exc
        return text.rstrip("/")

    def create_provider(
        self,
        workspace_id: str,
        name: str,
        kind: str,
        base_url: str,
        model: str,
        *,
        capabilities: list[str] | None = None,
        cost_in_per_1k: float = 0.0,
        cost_out_per_1k: float = 0.0,
        latency_ms: float = 50.0,
        secret_ref: str = "",
        config: dict[str, Any] | None = None,
        enabled: bool = True,
        actor: str = "admin",
        actor_role: str = "admin",
    ) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        clean_name = ensure_str(name, "name", min_len=1, max_len=64, pattern=_PROVIDER_NAME_RE)
        clean_kind = ensure_enum(kind, "kind", PROVIDER_KINDS)
        clean_url = self._validate_base_url(base_url, clean_kind)
        clean_model = ensure_str(model, "model", min_len=1, max_len=200)
        caps_raw = ensure_list(capabilities or ["chat"], "capabilities", max_items=16, item_type=str)
        caps: list[str] = []
        for i, cap in enumerate(caps_raw):
            if not _CAPABILITY_RE.fullmatch(cap):
                raise ValidationError("Invalid capability", fields={f"capabilities[{i}]": "invalid format"})
            if cap not in caps:
                caps.append(cap)
        cin = ensure_number(cost_in_per_1k, "cost_in_per_1k", minimum=0.0, maximum=10_000.0)
        cout = ensure_number(cost_out_per_1k, "cost_out_per_1k", minimum=0.0, maximum=10_000.0)
        latency = ensure_number(latency_ms, "latency_ms", minimum=0.0, maximum=600_000.0)
        clean_secret = ""
        if secret_ref:
            clean_secret = ensure_str(secret_ref, "secret_ref", max_len=64, pattern=_SECRET_NAME_RE)
            if not self.secrets.exists(ws, clean_secret):
                raise ValidationError(
                    "secret_ref does not exist in this workspace", fields={"secret_ref": "not found"}
                )
        clean_config = ensure_dict(redact_obj(config or {}), "config")
        if len(json.dumps(clean_config)) > 4096:
            raise ValidationError("Provider config is too large", fields={"config": "max 4096 bytes"})
        clean_enabled = ensure_bool(enabled, "enabled")
        decision = self.policy.authorize(
            ws, actor=actor, action="model.configure", actor_kind="user", actor_role=actor_role,
            resource_type="provider", resource_id=clean_name, payload={"kind": clean_kind},
        )
        if not decision.allowed:
            raise PolicyError(decision.reason)
        provider_id = "prv_" + uuid.uuid4().hex
        now = utc_now()
        with self.store.tx(immediate=True) as conn:
            if not conn.execute("SELECT 1 FROM workspaces WHERE id=?", (ws,)).fetchone():
                raise NotFoundError("Workspace not found")
            if conn.execute(
                "SELECT 1 FROM model_providers WHERE workspace_id=? AND name=?", (ws, clean_name)
            ).fetchone():
                raise ConflictError("Model provider name already exists")
            conn.execute(
                "INSERT INTO model_providers(id, workspace_id, name, kind, base_url, model, "
                "capabilities_json, cost_in_per_1k, cost_out_per_1k, latency_ms, enabled, "
                "secret_ref, config_json, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    provider_id, ws, clean_name, clean_kind, clean_url, clean_model,
                    json.dumps(caps), cin, cout, latency, int(clean_enabled), clean_secret,
                    json.dumps(clean_config, sort_keys=True), now,
                ),
            )
            self.audit.append(
                ws, actor=actor, action="provider.created", resource_type="provider",
                resource_id=provider_id, risk="HIGH",
                metadata={"name": clean_name, "kind": clean_kind, "capabilities": caps},
                conn=conn,
            )
        self._emit(ws, "provider.created", {"provider_id": provider_id, "name": clean_name}, actor)
        return self.get_provider(ws, provider_id)

    def get_provider(self, workspace_id: str, provider_id: str) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        pid = validate_id(provider_id, "provider_id")
        with self.store.connect() as conn:
            row = conn.execute(
                "SELECT * FROM model_providers WHERE workspace_id=? AND id=?", (ws, pid)
            ).fetchone()
        if not row:
            raise NotFoundError("Model provider not found")
        return self._parse(row)

    def list_providers(self, workspace_id: str) -> list[dict[str, Any]]:
        ws = validate_id(workspace_id, "workspace_id")
        with self.store.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM model_providers WHERE workspace_id=? ORDER BY name ASC", (ws,)
            ).fetchall()
        return [self._parse(r) for r in rows]

    def update_provider(
        self,
        workspace_id: str,
        provider_id: str,
        *,
        base_url: str | None = None,
        model: str | None = None,
        capabilities: list[str] | None = None,
        cost_in_per_1k: float | None = None,
        cost_out_per_1k: float | None = None,
        latency_ms: float | None = None,
        enabled: bool | None = None,
        secret_ref: str | None = None,
        actor: str = "admin",
        actor_role: str = "admin",
    ) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        pid = validate_id(provider_id, "provider_id")
        current = self.get_provider(ws, pid)
        sets: list[str] = []
        params: list[Any] = []
        if base_url is not None:
            sets.append("base_url=?")
            params.append(self._validate_base_url(base_url, current["kind"]))
        if model is not None:
            sets.append("model=?")
            params.append(ensure_str(model, "model", min_len=1, max_len=200))
        if capabilities is not None:
            caps_raw = ensure_list(capabilities, "capabilities", max_items=16, item_type=str)
            caps = []
            for i, cap in enumerate(caps_raw):
                if not _CAPABILITY_RE.fullmatch(cap):
                    raise ValidationError("Invalid capability", fields={f"capabilities[{i}]": "invalid format"})
                if cap not in caps:
                    caps.append(cap)
            sets.append("capabilities_json=?")
            params.append(json.dumps(caps))
        for field, value in (
            ("cost_in_per_1k", cost_in_per_1k),
            ("cost_out_per_1k", cost_out_per_1k),
            ("latency_ms", latency_ms),
        ):
            if value is not None:
                maximum = 600_000.0 if field == "latency_ms" else 10_000.0
                sets.append(f"{field}=?")
                params.append(ensure_number(value, field, minimum=0.0, maximum=maximum))
        if enabled is not None:
            sets.append("enabled=?")
            params.append(int(ensure_bool(enabled, "enabled")))
        if secret_ref is not None:
            ref = "" if secret_ref == "" else ensure_str(secret_ref, "secret_ref", max_len=64, pattern=_SECRET_NAME_RE)
            if ref and not self.secrets.exists(ws, ref):
                raise ValidationError("secret_ref not found", fields={"secret_ref": "not found"})
            sets.append("secret_ref=?")
            params.append(ref)
        decision = self.policy.authorize(
            ws, actor=actor, action="model.configure", actor_kind="user", actor_role=actor_role,
            resource_type="provider", resource_id=pid, payload={"fields": len(sets)},
        )
        if not decision.allowed:
            raise PolicyError(decision.reason)
        if sets:
            params.extend([ws, pid])
            with self.store.tx(immediate=True) as conn:
                conn.execute(  # nosec NEX-SEC-009: parameterized query, static column fragments
                    f"UPDATE model_providers SET {', '.join(sets)} WHERE workspace_id=? AND id=?",
                    params,
                )
                self.audit.append(
                    ws, actor=actor, action="provider.updated", resource_type="provider",
                    resource_id=pid, risk="HIGH", metadata={"fields": len(sets)}, conn=conn,
                )
            self.breaker.success(pid)
        return self.get_provider(ws, pid)

    def get_budget(self, workspace_id: str) -> float | None:
        ws = validate_id(workspace_id, "workspace_id")
        with self.store.connect() as conn:
            row = conn.execute(
                "SELECT value_json FROM configs WHERE workspace_id=? AND key='model_budget_usd'", (ws,)
            ).fetchone()
        if not row:
            return None
        try:
            value = json.loads(row["value_json"])
        except (ValueError, TypeError):
            return None
        if isinstance(value, (int, float)) and not isinstance(value, bool) and value >= 0:
            return float(value)
        return None

    def set_budget(self, workspace_id: str, budget_usd: float, *, actor: str = "admin") -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        budget = ensure_number(budget_usd, "budget_usd", minimum=0.0, maximum=1_000_000.0)
        now = utc_now()
        with self.store.tx(immediate=True) as conn:
            if not conn.execute("SELECT 1 FROM workspaces WHERE id=?", (ws,)).fetchone():
                raise NotFoundError("Workspace not found")
            conn.execute(
                "INSERT INTO configs(workspace_id, key, value_json, updated_by, updated_at) "
                "VALUES (?,?,?,?,?) ON CONFLICT(workspace_id, key) DO UPDATE SET "
                "value_json=excluded.value_json, updated_by=excluded.updated_by, updated_at=excluded.updated_at",
                (ws, "model_budget_usd", json.dumps(budget), actor, now),
            )
            self.audit.append(
                ws, actor=actor, action="config.budget_updated", resource_type="config",
                resource_id="model_budget_usd", risk="MEDIUM", metadata={"budget_usd": budget}, conn=conn,
            )
        return {"budget_usd": budget}

    def spend(self, workspace_id: str) -> float:
        ws = validate_id(workspace_id, "workspace_id")
        with self.store.connect() as conn:
            row = conn.execute(
                "SELECT COALESCE(SUM(cost_usd),0) AS total FROM executions "
                "WHERE workspace_id=? AND kind='model'", (ws,),
            ).fetchone()
        return round(float(row["total"] or 0.0), 8)

    # ------------------------------------------------------------------ routing
    @staticmethod
    def _select_candidates(
        providers: list[dict[str, Any]], capability: str, max_cost_usd: float | None
    ) -> list[dict[str, Any]]:
        eligible: list[dict[str, Any]] = []
        for provider in providers:
            if not provider.get("enabled"):
                continue
            caps = provider.get("capabilities") or []
            if capability and capability not in caps and "*" not in caps:
                continue
            estimated = float(provider.get("cost_in_per_1k", 0.0))
            if max_cost_usd is not None and estimated > max_cost_usd:
                continue
            eligible.append(provider)

        def score(provider: dict[str, Any]) -> tuple[float, str]:
            cost = float(provider.get("cost_in_per_1k", 0.0)) + float(
                provider.get("cost_out_per_1k", 0.0)
            )
            latency = float(provider.get("latency_ms", 0.0))
            value = 1.0 / (1.0 + latency / 100.0) + 1.0 / (1.0 + cost * 20.0)
            return (-round(value, 8), str(provider["name"]))

        return sorted(eligible, key=score)

    @staticmethod
    def _cache_key(
        provider_id: str,
        provider_model: str,
        messages: list[dict[str, str]],
        temperature: float,
        max_tokens: int,
    ) -> str:
        payload = {
            "provider": provider_id,
            "model": provider_model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        return hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()

    def _cache_get(self, ws: str, key: str) -> dict[str, Any] | None:
        now = utc_now()
        with self.store.connect() as conn:
            row = conn.execute(
                "SELECT * FROM model_cache WHERE workspace_id=? AND cache_key=?", (ws, key)
            ).fetchone()
        if not row:
            return None
        if str(row["expires_at"]) <= now:
            with self.store.tx(immediate=True) as conn:
                conn.execute(
                    "DELETE FROM model_cache WHERE workspace_id=? AND cache_key=?", (ws, key)
                )
            return None
        try:
            cached = json.loads(row["response_json"])
        except (ValueError, TypeError):
            return None
        cached["cached"] = True
        cached["cache_created_at"] = row["created_at"]
        return cached

    def _cache_put(self, ws: str, key: str, response: dict[str, Any], provider_id: str, cost: float) -> None:
        from datetime import datetime, timedelta, timezone

        expires = (
            datetime.now(timezone.utc) + timedelta(seconds=self.cache_ttl_s)
        ).isoformat(timespec="microseconds").replace("+00:00", "Z")
        stored = {k: v for k, v in response.items() if k not in ("cached",)}
        with self.store.tx(immediate=True) as conn:
            conn.execute(
                "INSERT INTO model_cache(workspace_id, cache_key, response_json, provider_id, cost_usd, "
                "expires_at, created_at) VALUES (?,?,?,?,?,?,?) "
                "ON CONFLICT(workspace_id, cache_key) DO UPDATE SET "
                "response_json=excluded.response_json, provider_id=excluded.provider_id, "
                "cost_usd=excluded.cost_usd, expires_at=excluded.expires_at, created_at=excluded.created_at",
                (ws, key, json.dumps(stored, sort_keys=True), provider_id, cost, expires, utc_now()),
            )

    def _call_provider(
        self, provider: dict[str, Any], messages: list[dict[str, str]], *, temperature: float, max_tokens: int
    ) -> dict[str, Any]:
        kind = provider["kind"]
        base = str(provider["base_url"]).rstrip("/")
        model = str(provider["model"])
        host = urllib.parse.urlsplit(base).hostname or ""
        headers: dict[str, str] = {"Accept": "application/json", "Content-Type": "application/json"}
        if provider.get("secret_ref"):
            value = self.secrets.get_value(provider["workspace_id"], provider["secret_ref"])
            headers["Authorization"] = "Bearer " + value
        if kind == "ollama":
            url = base + "/api/chat"
            body = {
                "model": model,
                "messages": messages,
                "stream": False,
                "options": {"temperature": temperature, "num_predict": max_tokens},
            }
        else:
            url = base + "/v1/chat/completions"
            body = {
                "model": model,
                "messages": messages,
                "temperature": temperature,
                "max_tokens": max_tokens,
                "stream": False,
            }
        started = time.monotonic()
        response = safe_http_request(
            url,
            method="POST",
            headers=headers,
            body=json.dumps(body),
            timeout=min(float(self.config.request_timeout_s), 30.0),
            max_bytes=1_048_576,
            allow_private=True,
            allowlist=[host],
            resolve_dns=True,
        )
        latency_ms = round((time.monotonic() - started) * 1000, 2)
        if response.status < 200 or response.status >= 300:
            raise ProviderError(
                f"Provider returned HTTP {response.status}",
                details={"status": response.status, "provider": provider["name"]},
            )
        try:
            data = json.loads(response.text())
        except ValueError as exc:
            raise ProviderError("Provider returned invalid JSON") from exc
        if not isinstance(data, dict):
            raise ProviderError("Provider response must be a JSON object")
        content = ""
        tokens_in = 0
        tokens_out = 0
        if kind == "ollama":
            message = data.get("message")
            if isinstance(message, dict):
                content = str(message.get("content", ""))
            tokens_in = int(data.get("prompt_eval_count", 0) or 0)
            tokens_out = int(data.get("eval_count", 0) or 0)
        else:
            choices = data.get("choices")
            if isinstance(choices, list) and choices and isinstance(choices[0], dict):
                msg = choices[0].get("message")
                if isinstance(msg, dict):
                    content = str(msg.get("content", ""))
            usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
            tokens_in = int(usage.get("prompt_tokens", 0) or 0)
            tokens_out = int(usage.get("completion_tokens", 0) or 0)
        if not content:
            raise ProviderError("Provider returned empty completion")
        cost = round(
            (tokens_in / 1000.0) * float(provider.get("cost_in_per_1k", 0.0))
            + (tokens_out / 1000.0) * float(provider.get("cost_out_per_1k", 0.0)),
            8,
        )
        return {
            "content": content,
            "tokens_in": tokens_in,
            "tokens_out": tokens_out,
            "cost_usd": cost,
            "latency_ms": latency_ms,
            "provider_id": provider["id"],
            "provider": provider["name"],
            "kind": kind,
            "model": model,
            "cached": False,
        }

    def route(
        self,
        workspace_id: str,
        messages: list[dict[str, str]],
        *,
        capability: str = "chat",
        temperature: float = 0.2,
        max_tokens: int = 512,
        max_cost_usd: float | None = None,
        use_cache: bool = True,
        cache_ttl_s: int | None = None,
        actor: str = "system",
    ) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        msg_list = ensure_list(messages, "messages", max_items=_MAX_MESSAGES)
        if not msg_list:
            raise ValidationError("messages must not be empty", fields={"messages": "non-empty"})
        clean_messages: list[dict[str, str]] = []
        for i, message in enumerate(msg_list):
            if not isinstance(message, dict) or set(message) - {"role", "content"}:
                raise ValidationError("Invalid chat message", fields={f"messages[{i}]": "expected role/content"})
            role = ensure_enum(message.get("role"), f"messages[{i}].role", ("system", "user", "assistant"))
            content = ensure_str(message.get("content"), f"messages[{i}].content", min_len=1, max_len=_MAX_MESSAGE_CHARS)
            clean_messages.append({"role": role, "content": content})
        clean_cap = ensure_str(capability, "capability", max_len=32, pattern=_CAPABILITY_RE)
        clean_temp = ensure_number(temperature, "temperature", minimum=0.0, maximum=2.0)
        clean_tokens = ensure_int(max_tokens, "max_tokens", minimum=1, maximum=32_768)
        if max_cost_usd is not None:
            max_cost_usd = ensure_number(max_cost_usd, "max_cost_usd", minimum=0.0, maximum=10_000.0)
        if cache_ttl_s is not None:
            ttl = ensure_int(cache_ttl_s, "cache_ttl_s", minimum=0, maximum=86_400)
            previous_ttl = self.cache_ttl_s
            self.cache_ttl_s = ttl
        else:
            previous_ttl = None
        try:
            decision = self.policy.authorize(
                ws, actor=actor, action="read.model", risk="LOW", actor_kind="user",
                actor_role="member", resource_type="model", resource_id=clean_cap,
            )
            if not decision.allowed:
                raise PolicyError(decision.reason)
            budget = self.get_budget(ws)
            if budget is not None:
                spent = self.spend(ws)
                if spent >= budget:
                    raise PolicyError(
                        "Workspace model budget exhausted", details={"budget_usd": budget, "spent_usd": spent}
                    )
            providers = self.list_providers(ws)
            candidates = self._select_candidates(providers, clean_cap, max_cost_usd)
            if not candidates:
                raise PolicyError("No eligible model provider is configured for this capability")
            now = time.monotonic()
            available = [p for p in candidates if not self.breaker.is_open(p["id"], now)]
            if not available:
                raise ProviderError("All eligible model providers are circuit-broken")
            key = self._cache_key(available[0]["id"], available[0]["model"], clean_messages, clean_temp, clean_tokens)
            if use_cache:
                cached = self._cache_get(ws, key)
                if cached is not None:
                    return cached
            attempts: list[dict[str, Any]] = []
            last_error: Exception | None = None
            for provider in available:
                if budget is not None and self.spend(ws) >= budget:
                    last_error = PolicyError(
                        "Workspace model budget exhausted", details={"budget_usd": budget}
                    )
                    break
                try:
                    result = self._call_provider(
                        provider, clean_messages, temperature=clean_temp, max_tokens=clean_tokens
                    )
                    self.breaker.success(provider["id"])
                    result["attempts"] = attempts + [{"provider": provider["name"], "ok": True}]
                    result["budget"] = {"budget_usd": budget, "spent_usd": round(self.spend(ws) + result["cost_usd"], 8)}
                    with self.store.tx(immediate=True) as conn:
                        exec_id = "exe_" + uuid.uuid4().hex
                        now_ts = utc_now()
                        conn.execute(
                            "INSERT INTO executions(id, workspace_id, kind, agent_id, workflow_id, status, "
                            "objective, input_json, output_json, error, cost_usd, latency_ms, tokens_in, "
                            "tokens_out, trace_id, created_at, started_at, finished_at) "
                            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                            (
                                exec_id, ws, "model", actor, "", "completed", f"model:{provider['name']}",
                                "{}", json.dumps({"provider": provider["name"], "model": result["model"]}),
                                "", result["cost_usd"], result["latency_ms"], result["tokens_in"],
                                result["tokens_out"], "", now_ts, now_ts, now_ts,
                            ),
                        )
                        self.audit.append(
                            ws, actor=actor, action="model.routed", resource_type="provider",
                            resource_id=provider["id"], risk="LOW",
                            metadata={"model": result["model"], "cost_usd": result["cost_usd"],
                                      "cached": False},
                            conn=conn,
                        )
                    if use_cache and self.cache_ttl_s > 0:
                        self._cache_put(ws, key, result, provider["id"], result["cost_usd"])
                    return result
                except Exception as exc:
                    safe_error = redact(f"{type(exc).__name__}: {exc}")[:300]
                    self.breaker.failure(provider["id"])
                    attempts.append({"provider": provider["name"], "ok": False, "error": safe_error})
                    last_error = exc
                    self.audit.append(
                        ws, actor=actor, action="model.route_failed", resource_type="provider",
                        resource_id=provider["id"], risk="LOW", outcome="failed",
                        metadata={"error": safe_error},
                    )
            if isinstance(last_error, PolicyError):
                raise last_error
            # Include provider failure evidence in the error details without leaks.
            error = ProviderError(
                "All eligible model providers failed",
                details={"attempts": attempts},
            )
            raise error
        finally:
            if previous_ttl is not None:
                self.cache_ttl_s = previous_ttl


__all__ = ["CircuitBreaker", "ModelRouter"]
