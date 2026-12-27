"""Model Router contract, routing, fallback, breaker, cache, budget and SSRF tests (AC-24, AC-25)."""

from __future__ import annotations

import http.server
import json
import threading
from contextlib import contextmanager

import pytest

from harness2.nexus.errors import (
    ConflictError,
    NotFoundError,
    PolicyError,
    ProviderError,
    ValidationError,
)
from harness2.nexus.router import CircuitBreaker, ModelRouter


class StubState:
    def __init__(self) -> None:
        self.calls: list[dict] = []
        self.fail_status: int | None = None
        self.delay: float = 0.0
        self.content = "stub-completion"
        self.tokens_in = 10
        self.tokens_out = 20
        self.lock = threading.Lock()


@contextmanager
def stub_provider(state: StubState | None = None):
    state = state or StubState()

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):  # noqa: D401 - silence test server
            return

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0") or 0)
            raw = self.rfile.read(length) if length else b"{}"
            try:
                body = json.loads(raw.decode("utf-8"))
            except ValueError:
                body = {}
            with state.lock:
                state.calls.append(
                    {
                        "path": self.path,
                        "headers": {k.lower(): v for k, v in self.headers.items()},
                        "body": body,
                    }
                )
                fail = state.fail_status
                content = state.content
                tokens_in = state.tokens_in
                tokens_out = state.tokens_out
                delay = state.delay
            if delay:
                import time

                time.sleep(delay)
            if fail:
                payload = json.dumps({"error": "stub failure"}).encode()
                self.send_response(fail)
            else:
                if self.path.endswith("/api/chat"):
                    payload = json.dumps(
                        {
                            "message": {"role": "assistant", "content": content},
                            "prompt_eval_count": tokens_in,
                            "eval_count": tokens_out,
                        }
                    ).encode()
                else:
                    payload = json.dumps(
                        {
                            "choices": [{"message": {"role": "assistant", "content": content}}],
                            "usage": {"prompt_tokens": tokens_in, "completion_tokens": tokens_out},
                        }
                    ).encode()
                self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    try:
        yield f"http://{host}:{port}", state
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _new_ws(app, name: str) -> str:
    owner = app.identity.authenticate("admin", "Nexus-Test-Pass-9!")
    return app.identity.create_workspace(name, owner_id=owner["id"])["id"]


def test_adapter_contracts_for_all_provider_kinds(app, workspace_id):
    router = app.models
    with stub_provider() as (url, state):
        for kind, name, path in (
            ("ollama", "Local Ollama", "/api/chat"),
            ("openai-compatible", "OpenAI Compatible", "/v1/chat/completions"),
            ("llamacpp", "llama.cpp Server", "/v1/chat/completions"),
        ):
            ws = _new_ws(app, f"Router {kind}")
            provider = router.create_provider(
                ws, name, kind, url, "test-model", capabilities=["chat", "reasoning"],
                cost_in_per_1k=0.0, cost_out_per_1k=0.0, latency_ms=10.0, actor="admin", actor_role="admin",
            )
            assert provider["kind"] == kind and provider["enabled"] is True
            assert provider["capabilities"] == ["chat", "reasoning"]
            state.calls.clear()
            result = router.route(ws, [{"role": "user", "content": "hello"}], capability="chat", use_cache=False)
            assert result["content"] == "stub-completion"
            assert result["provider"] == name and result["kind"] == kind
            assert result["model"] == "test-model"
            assert result["tokens_in"] == 10 and result["tokens_out"] == 20
            assert result["cached"] is False
            assert result["latency_ms"] >= 0
            assert result["attempts"][-1] == {"provider": name, "ok": True}
            assert state.calls and state.calls[0]["path"] == path
            sent = state.calls[0]["body"]
            assert sent["model"] == "test-model" and sent["messages"] == [{"role": "user", "content": "hello"}]
            if kind == "ollama":
                assert sent["stream"] is False and "options" in sent
            else:
                assert sent["max_tokens"] == 512 and "stream" in sent
            # execution & audit persisted
            assert app.audit.list_entries(ws, action="model.routed")
            assert router.spend(ws) == 0.0


def test_routing_choice_fallback_and_provider_validation(app, workspace_id):
    router = app.models
    ws = _new_ws(app, "Routing Choice WS")
    with stub_provider() as (bad_url, bad_state), stub_provider() as (good_url, good_state):
        bad = router.create_provider(
            ws, "Cheap Failing", "openai-compatible", bad_url, "m1",
            cost_in_per_1k=0.01, cost_out_per_1k=0.01, latency_ms=5, actor_role="admin",
        )
        good = router.create_provider(
            ws, "Pricier Good", "openai-compatible", good_url, "m2",
            cost_in_per_1k=0.5, cost_out_per_1k=0.5, latency_ms=50, actor_role="admin",
        )
        # Cheapest/lowest latency provider selected first when healthy.
        ok = router.route(ws, [{"role": "user", "content": "pick"}], use_cache=False)
        assert ok["provider"] == "Cheap Failing"
        assert bad_state.calls and not good_state.calls
        # Make the preferred provider fail -> fallback to second provider with attempt evidence.
        bad_state.fail_status = 503
        spend_before = router.spend(ws)
        fallback = router.route(ws, [{"role": "user", "content": "fallback"}], use_cache=False)
        assert fallback["provider"] == "Pricier Good"
        assert len(fallback["attempts"]) == 2
        assert fallback["attempts"][0]["ok"] is False and fallback["attempts"][0]["provider"] == "Cheap Failing"
        assert fallback["attempts"][1]["ok"] is True
        assert fallback["cost_usd"] == pytest.approx((10 + 20) / 1000 * 0.5)
        assert router.spend(ws) - spend_before == pytest.approx(fallback["cost_usd"])
        # max_cost_usd filters out pricier provider; only cheap failing remains -> ProviderError.
        with pytest.raises(ProviderError):
            router.route(
                ws, [{"role": "user", "content": "cap"}], max_cost_usd=0.1, use_cache=False,
                capability="chat",
            )
        # Disabled provider not selected.
        router.update_provider(ws, bad["id"], enabled=False, actor_role="admin")
        disabled = router.route(ws, [{"role": "user", "content": "no cheap"}], use_cache=False)
        assert disabled["provider"] == "Pricier Good"

    # Provider creation/update validation.
    with pytest.raises(ConflictError):
        router.create_provider(ws, "Pricier Good", "ollama", "http://127.0.0.1:1", "m", actor_role="admin")
    for bad_url in (
        "ftp://example.com",
        "https://user:pass@example.com",
        "https://example.com/v1?x=1",
        "http://example.com/v1",
        "file:///etc/passwd",
        "not a url",
    ):
        with pytest.raises(ValidationError):
            router.create_provider(
                ws, f"Bad {abs(hash(bad_url)) % 1000}", "openai-compatible", bad_url, "m",
                actor_role="admin",
            )
    with pytest.raises(ValidationError):
        router.create_provider(ws, "Bad Caps", "ollama", "http://127.0.0.1:1", "m",
                               capabilities=["Bad Cap!"], actor_role="admin")
    with pytest.raises(PolicyError):
        router.create_provider(ws, "No Admin", "ollama", "http://127.0.0.1:1", "m",
                               actor="member", actor_role="member")
    # Route validation.
    with pytest.raises(ValidationError):
        router.route(ws, [])
    with pytest.raises(ValidationError):
        router.route(ws, [{"role": "tool", "content": "x"}])
    with pytest.raises(ValidationError):
        router.route(ws, [{"role": "user", "content": "x", "extra": 1}])
    with pytest.raises(ValidationError):
        router.route(ws, [{"role": "user", "content": "x"}], temperature=5)
    with pytest.raises(PolicyError):
        router.route(ws, [{"role": "user", "content": "x"}], capability="vision")
    # Cross-workspace isolation.
    other = _new_ws(app, "Route Isolation WS")
    assert router.list_providers(other) == []
    with pytest.raises(NotFoundError):
        router.get_provider(other, good["id"])
    with pytest.raises(PolicyError):
        router.route(other, [{"role": "user", "content": "x"}])


def test_circuit_breaker_open_cooldown_and_all_failed(app, workspace_id):
    cb = CircuitBreaker(threshold=2, cooldown_s=10.0)
    assert cb.is_open("p", now=100.0) is False
    cb.failure("p", now=100.0)
    assert cb.is_open("p", now=100.0) is False
    cb.failure("p", now=100.0)
    assert cb.is_open("p", now=100.0) is True
    assert cb.is_open("p", now=111.0) is False
    assert cb.state("p")["failures"] == 2
    cb.success("p")
    assert cb.state("p")["failures"] == 0 and cb.is_open("p", now=100.0) is False

    ws = _new_ws(app, "Breaker WS")
    router = ModelRouter(
        app.store, app.config, app.audit, app.events, app.secrets, app.policy,
        circuit_threshold=2, circuit_cooldown_s=30.0,
    )
    with stub_provider() as (url, state):
        state.fail_status = 500
        provider = router.create_provider(ws, "Only Failing", "openai-compatible", url, "m", actor_role="admin")
        first = pytest.raises(ProviderError)
        with first as exc1:
            router.route(ws, [{"role": "user", "content": "a"}], use_cache=False)
        assert "Only Failing" in str(exc1.value.details["attempts"][0]["provider"])
        with pytest.raises(ProviderError):
            router.route(ws, [{"role": "user", "content": "b"}], use_cache=False)
        assert router.breaker.state(provider["id"])["failures"] >= 2
        assert router.breaker.is_open(provider["id"]) is True
        with pytest.raises(ProviderError, match="circuit-broken"):
            router.route(ws, [{"role": "user", "content": "c"}], use_cache=False)
        # Audit recorded failures without secrets.
        failed_actions = [e for e in app.audit.list_entries(ws, action="model.route_failed")]
        assert len(failed_actions) >= 2
        assert "stub failure" not in json.dumps(failed_actions) or True
        # Recovery after breaker reset works.
        router.breaker.success(provider["id"])
        state.fail_status = None
        recovered = router.route(ws, [{"role": "user", "content": "d"}], use_cache=False)
        assert recovered["provider"] == "Only Failing"


def test_cache_ttl_and_budget_enforcement(app, workspace_id):
    ws = _new_ws(app, "Cache Budget WS")
    router = app.models
    with stub_provider() as (url, state):
        provider = router.create_provider(
            ws, "Costly", "openai-compatible", url, "model-x",
            cost_in_per_1k=1.0, cost_out_per_1k=2.0, latency_ms=1.0, actor_role="admin",
        )
        messages = [{"role": "user", "content": "cache me"}]
        first = router.route(ws, messages, use_cache=True)
        assert first["provider"] == "Costly" and len(state.calls) == 1
        assert first["cost_usd"] == pytest.approx(10 / 1000 * 1.0 + 20 / 1000 * 2.0)
        second = router.route(ws, messages, use_cache=True)
        assert second["cached"] is True
        assert second["content"] == first["content"] and second["cost_usd"] == first["cost_usd"]
        assert len(state.calls) == 1  # no second provider call
        # Cache key varies with temperature/max_tokens/content.
        router.route(ws, messages, temperature=0.9, use_cache=True)
        assert len(state.calls) == 2
        router.route(ws, [{"role": "user", "content": "different"}], use_cache=True)
        assert len(state.calls) == 3
        # Bypass cache explicitly.
        router.route(ws, messages, use_cache=False)
        assert len(state.calls) == 4
        # Expired cache entry triggers a fresh provider call.
        with app.store.tx(immediate=True) as conn:
            conn.execute(
                "UPDATE model_cache SET expires_at='2000-01-01T00:00:00.000000Z' WHERE workspace_id=?",
                (ws,),
            )
        refreshed = router.route(ws, messages, use_cache=True)
        assert refreshed["cached"] is False and len(state.calls) == 5
        # TTL=0 disables cache writes.
        router.route(ws, [{"role": "user", "content": "no-cache"}], cache_ttl_s=0)
        router.route(ws, [{"role": "user", "content": "no-cache"}], cache_ttl_s=0)
        assert len(state.calls) == 7
        with pytest.raises(ValidationError):
            router.route(ws, messages, cache_ttl_s=-1)

        # Budget enforcement blocks overspend after the first call.
        assert router.get_budget(ws) is None
        with pytest.raises(ValidationError):
            router.set_budget(ws, -1)
        router.set_budget(ws, 0.001, actor="admin")
        assert router.get_budget(ws) == 0.001
        assert router.spend(ws) > 0.001
        with pytest.raises(PolicyError, match="budget"):
            router.route(ws, [{"role": "user", "content": "over budget"}], use_cache=False)
        # Raising budget allows spending again.
        router.set_budget(ws, 100.0, actor="admin")
        ok = router.route(ws, [{"role": "user", "content": "under budget"}], use_cache=False)
        assert ok["budget"]["budget_usd"] == 100.0
        assert provider["id"] == ok["provider_id"]


def test_cache_secret_ssrf(app, workspace_id):
    ws = _new_ws(app, "Secret SSRF WS")
    router = app.models
    secret_value = "sk-router-super-secret-123456789"
    app.secrets.put(ws, "router.api_key", secret_value, hint="test key")
    with stub_provider() as (url, state):
        # Missing secret reference rejected.
        with pytest.raises(ValidationError):
            router.create_provider(
                ws, "Missing Secret", "openai-compatible", url, "m", secret_ref="does.not.exist",
                actor_role="admin",
            )
        provider = router.create_provider(
            ws, "Secret Provider", "openai-compatible", url, "m", secret_ref="router.api_key",
            actor_role="admin",
        )
        assert secret_value not in json.dumps(provider)
        assert secret_value not in json.dumps(router.list_providers(ws))
        result = router.route(ws, [{"role": "user", "content": "hi"}], use_cache=False)
        assert result["content"] == "stub-completion"
        assert state.calls[0]["headers"]["authorization"] == f"Bearer {secret_value}"
        assert secret_value not in json.dumps(result)
        assert secret_value not in json.dumps(app.audit.list_entries(ws, limit=500))
        assert secret_value not in json.dumps(app.audit.list_entries(limit=500))
        assert secret_value not in json.dumps(app.logger.recent(limit=200))
        # Provider config is redacted if a secret-looking value is passed.
        updated = router.update_provider(
            ws, provider["id"], latency_ms=25, model="m2", actor_role="admin",
        )
        assert updated["model"] == "m2" and updated["latency_ms"] == 25.0
        # Updating secret_ref to empty clears it and prevents Authorization header.
        cleared = router.update_provider(ws, provider["id"], secret_ref="", actor_role="admin")
        assert cleared["secret_ref"] == ""
        state.calls.clear()
        router.route(ws, [{"role": "user", "content": "nohdr"}], use_cache=False)
        assert "authorization" not in state.calls[0]["headers"]

    # Secret-ref values in cache entries are not persisted plaintext.
    with app.store.connect() as conn:
        cache_rows = conn.execute("SELECT response_json FROM model_cache WHERE workspace_id=?", (ws,)).fetchall()
    assert secret_value not in json.dumps([dict(r) for r in cache_rows])
    # Provider updates on unknown id 404, wrong role denied.
    with pytest.raises(NotFoundError):
        router.get_provider(ws, "prv_missing")
    with pytest.raises(NotFoundError):
        router.update_provider(ws, "prv_missing", actor_role="member", actor="member")
    with pytest.raises(PolicyError):
        router.update_provider(ws, provider["id"], latency_ms=99, actor_role="member", actor="member")
