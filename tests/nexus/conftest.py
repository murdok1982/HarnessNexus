"""Shared fixtures and HTTP client helpers for Nexus tests (stdlib + pytest)."""

from __future__ import annotations

import http.client
import json
import sys
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from harness2.nexus.config import NexusConfig  # noqa: E402
from harness2.nexus.server import NexusApp, create_http_server  # noqa: E402

ADMIN_PASSWORD = "Nexus-Test-Pass-9!"


@pytest.fixture()
def nexus_config(tmp_path: Path) -> NexusConfig:
    cfg = NexusConfig(home=tmp_path / "home", root=ROOT)
    cfg.ensure_home()
    return cfg


@pytest.fixture()
def app(nexus_config: NexusConfig) -> NexusApp:
    application = NexusApp(nexus_config)
    application.identity.bootstrap(
        workspace_name="Test Workspace",
        username="admin",
        password=ADMIN_PASSWORD,
        display_name="Test Admin",
    )
    return application


@pytest.fixture()
def workspace_id(app: NexusApp) -> str:
    return app.identity.list_workspaces_for_user(app.identity.list_users()[0]["id"])[0]["id"]


@pytest.fixture()
def live_server(app: NexusApp):
    server = create_http_server(app, host="127.0.0.1", port=0)
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
    )
    thread.start()
    host, port = server.server_address[:2]
    try:
        yield f"http://{host}:{port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@dataclass
class Resp:
    status: int
    headers: dict[str, list[str]]
    body: bytes
    raw_headers: list[tuple[str, str]] = field(default_factory=list)

    @property
    def json(self) -> Any:
        if not self.body:
            return None
        return json.loads(self.body.decode("utf-8"))

    @property
    def data(self) -> Any:
        payload = self.json
        return payload.get("data") if isinstance(payload, dict) else None

    @property
    def error(self) -> dict[str, Any]:
        payload = self.json
        assert isinstance(payload, dict) and "error" in payload, payload
        return payload["error"]

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    def header(self, name: str, default: str = "") -> str:
        values = self.headers.get(name.lower())
        return values[0] if values else default


class HttpClient:
    """Tiny stateful HTTP client supporting session cookies, CSRF and bearer tokens."""

    def __init__(self, base_url: str):
        without_scheme = base_url.split("://", 1)[1]
        host_port = without_scheme.split("/", 1)[0]
        host, _, port_text = host_port.partition(":")
        self.host = host
        self.port = int(port_text or "80")
        self.base_url = base_url
        self.cookies: dict[str, str] = {}
        self.csrf_token = ""
        self.workspace_id = ""
        self.bearer = ""
        self.user: dict[str, Any] | None = None
        self.extra_headers: dict[str, str] = {}

    def request(
        self,
        method: str,
        path: str,
        *,
        body: Any = None,
        json_body: Any = None,
        headers: dict[str, str] | None = None,
        csrf: bool = True,
        workspace: bool = True,
        raw: bytes | None = None,
    ) -> Resp:
        if path.startswith("http://") or path.startswith("https://"):
            url = path
            parsed = url.split("://", 1)[1]
            host_port, _, rest = parsed.partition("/")
            host, _, port_text = host_port.partition(":")
            port = int(port_text or "80")
            target = "/" + rest
        else:
            host, port = self.host, self.port
            target = path
        send_headers: dict[str, str] = {"Accept": "application/json"}
        if self.cookies:
            send_headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        if self.bearer:
            send_headers["Authorization"] = f"Bearer {self.bearer}"
        if workspace and self.workspace_id:
            send_headers["X-Workspace-ID"] = self.workspace_id
        if csrf and self.csrf_token and method.upper() not in ("GET", "HEAD", "OPTIONS"):
            send_headers["X-CSRF-Token"] = self.csrf_token
        send_headers.update(self.extra_headers)
        if headers:
            send_headers.update(headers)
        payload: bytes | None = raw
        if json_body is not None:
            payload = json.dumps(json_body).encode("utf-8")
            send_headers.setdefault("Content-Type", "application/json")
        elif body is not None:
            payload = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
            send_headers.setdefault("Content-Type", "application/json")
        conn = http.client.HTTPConnection(host, port, timeout=30)
        try:
            conn.request(method.upper(), target, body=payload, headers=send_headers)
            response = conn.getresponse()
            raw_body = response.read()
            raw_headers = response.getheaders()
        finally:
            conn.close()
        grouped: dict[str, list[str]] = {}
        for key, value in raw_headers:
            grouped.setdefault(key.lower(), []).append(value)
            if key.lower() == "set-cookie":
                pair = value.split(";", 1)[0]
                name, _, cookie_value = pair.partition("=")
                if name == "nexus_session":
                    if cookie_value:
                        self.cookies[name] = cookie_value
                    else:
                        self.cookies.pop(name, None)
        result = Resp(response.status, grouped, raw_body, raw_headers)
        try:
            parsed = json.loads(raw_body.decode("utf-8")) if raw_body else None
        except ValueError:
            parsed = None
        if isinstance(parsed, dict):
            data = parsed.get("data")
            if isinstance(data, dict) and data.get("csrf_token"):
                self.csrf_token = str(data["csrf_token"])
        return result

    def get(self, path: str, **kwargs: Any) -> Resp:
        return self.request("GET", path, **kwargs)

    def post(self, path: str, body: Any = None, **kwargs: Any) -> Resp:
        return self.request("POST", path, body=body if body is not None else {}, **kwargs)

    def patch(self, path: str, body: Any = None, **kwargs: Any) -> Resp:
        return self.request("PATCH", path, body=body if body is not None else {}, **kwargs)

    def delete(self, path: str, body: Any = None, **kwargs: Any) -> Resp:
        return self.request("DELETE", path, body=body, **kwargs)

    def login(self, username: str = "admin", password: str = ADMIN_PASSWORD) -> Resp:
        result = self.request(
            "POST", "/api/v1/auth/login", body={"username": username, "password": password}
        )
        if result.status == 200:
            data = result.data
            self.user = data["user"]
            self.workspace_id = data["workspace"]["id"]
            self.csrf_token = data["csrf_token"]
        return result


@pytest.fixture()
def client(live_server: str) -> HttpClient:
    c = HttpClient(live_server)
    result = c.login()
    assert result.status == 200, result.text
    return c


@pytest.fixture()
def anon_client(live_server: str) -> HttpClient:
    return HttpClient(live_server)


def create_member(app: NexusApp, workspace_id: str, username: str, password: str, role: str) -> dict:
    """Create a local user and add them to a workspace with the requested role."""
    user = app.identity.create_user(
        username=username, password=password, display_name=username.title(), is_system_admin=False
    )
    app.identity.add_member(workspace_id, user["id"], role, actor="test-setup", actor_role="owner")
    return user


def login_as(base_url: str, username: str, password: str) -> HttpClient:
    c = HttpClient(base_url)
    result = c.login(username, password)
    assert result.status == 200, result.text
    return c
