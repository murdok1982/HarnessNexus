"""Control Center SPA tests: views, API wiring, states, XSS safety, CSP, responsiveness (AC-29, AC-30)."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WEB = ROOT / "harness2" / "nexus" / "web"
VIEWS = WEB / "js" / "views"

EXPECTED_ROUTES = {
    "dashboard", "timeline", "costs", "agents", "explorer", "harness", "evolution",
    "mesh", "memory", "benchmarks", "security", "models", "tools", "audit", "config", "admin",
}


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def test_static_assets_served_with_security_headers(anon_client):
    index = anon_client.get("/")
    assert index.status == 200
    assert "HARNESS NEXUS" in index.text
    assert index.header("content-security-policy").startswith("default-src 'self'")
    assert index.header("x-frame-options") == "DENY"
    assert index.header("cache-control") == "no-store"
    for asset, content_type in (
        ("/js/app.js", "text/javascript"),
        ("/js/api.js", "text/javascript"),
        ("/js/ui.js", "text/javascript"),
        ("/styles.css", "text/css"),
        ("/favicon.svg", "image/svg+xml"),
    ):
        res = anon_client.get(asset)
        assert res.status == 200, asset
        assert res.header("content-type").startswith(content_type)
        assert "default-src 'self'" in res.header("content-security-policy")
        assert res.header("x-content-type-options") == "nosniff"
    for view in sorted(EXPECTED_ROUTES):
        res = anon_client.get(f"/js/views/{view}.js")
        assert res.status == 200, view
        assert "javascript" in res.header("content-type")
    # Path traversal / unknown extensions blocked.
    for bad in (
        "/js/../server.py",
        "/%2e%2e/server.py",
        "/js/views/../../cli.py",
        "/server.py",
        "/web/index.html",
        "/js/views/missing.js",
    ):
        assert anon_client.get(bad).status == 404, bad


def test_view_inventory_api_wiring_and_ui_states():
    app_js = _read(WEB / "js" / "app.js")
    api_js = _read(WEB / "js" / "api.js")
    ui_js = _read(WEB / "js" / "ui.js")
    index_html = _read(WEB / "index.html")

    view_files = {p.stem for p in VIEWS.glob("*.js")}
    assert view_files == EXPECTED_ROUTES
    route_ids = set(re.findall(r'\{ id: "([a-z]+)", label:', app_js))
    assert route_ids == EXPECTED_ROUTES
    # Every view module is imported and mapped into ROUTES with a skeleton.
    for route in EXPECTED_ROUTES:
        assert f"views/{route}.js" in app_js
        assert re.search(rf'id: "{route}".*?module: {route}.*?skeleton: "', app_js)
        source = _read(VIEWS / f"{route}.js")
        assert "export async function render" in source or "export function render" in source
        assert "api(" in source, f"{route} must call real backend API"
        assert "fetch(" not in source, "views must use the central api client, not raw fetch"
        assert "mock" not in source.lower() or route in ("dashboard", "benchmarks")
        # Shared shell handles loading skeleton and recoverable error state for every view.
        if route not in ("config",):
            assert "emptyState" in source, f"{route} needs an empty state"
    # Shell features: skeletons, error retry, top-level hashchange, workspace switcher, login.
    assert "window.addEventListener(\"hashchange\", route)" in app_js
    assert "skeleton(routeDef.skeleton)" in app_js
    assert "errorState(error, () => route())" in app_js
    assert "workspace-switcher" in app_js
    assert "setUnauthorizedHandler" in app_js
    assert "skip-link" in index_html and 'aria-live="polite"' in index_html
    assert "aria-busy" in ui_js
    assert "Retry" in ui_js
    # Real API surface usage across views (not a static mock dashboard).
    combined = "\n".join(_read(VIEWS / f"{route}.js") for route in EXPECTED_ROUTES)
    for endpoint in (
        "/dashboard", "/agents", "/experiments", "/mesh/run", "/memory", "/benchmarks",
        "/security/overview", "/models/providers", "/tools", "/timeline", "/costs",
        "/config", "/audit", "/users", "/workspaces",
    ):
        assert endpoint in combined, f"No view calls API endpoint {endpoint}"
    # API client uses same-origin credentials, CSRF header and workspace selector only.
    assert 'credentials: "same-origin"' in api_js
    assert "X-CSRF-Token" in api_js and "X-Workspace-ID" in api_js
    assert "localStorage" not in api_js
    assert "fetch(" in api_js


def test_static_assets_and_xss_safety():
    files = list((WEB / "js").rglob("*.js")) + [WEB / "index.html"]
    for path in files:
        text = _read(path)
        for forbidden in (
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "document.write",
            "eval(",
            "new Function",
            "srcdoc",
        ):
            assert forbidden not in text, f"{forbidden} used in {path}"
    # HTML shell has no inline scripts/styles or inline event handlers.
    html = _read(WEB / "index.html")
    assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html, re.I)
    assert not re.search(r"<style\b", html, re.I)
    assert not re.search(r"\son[a-z]+\s*=", html, re.I)
    assert 'type="module"' in html
    # UI renders user content through textContent/DOM APIs.
    ui_js = _read(WEB / "js" / "ui.js")
    assert "textContent" in ui_js
    assert "createTextNode" in ui_js
    assert "setAttribute(\"d\"" in ui_js
    # No hardcoded JWTs/secrets or external CDNs in the frontend.
    all_web = "\n".join(_read(p) for p in files) + _read(WEB / "styles.css")
    external_urls = set(re.findall(r"https?://[^\s\"'<>)]+", all_web))
    allowed_external = {
        "http://www.w3.org/2000/svg",
        "http://127.0.0.1:11434",
        "http://127.0.0.1:8080/v1",
        "https://api.example.com/v1",
        "https://example.invalid/team-utils",
        "https://worker.example.com:8443",
        "https://",
    }
    assert external_urls <= allowed_external, external_urls - allowed_external
    assert not re.search(r"sk-[A-Za-z0-9]{16,}", all_web)
    # Browser storage only stores workspace selection, never tokens/passwords.
    app_js = _read(WEB / "js" / "app.js")
    storage_lines = [line for line in app_js.splitlines() if "Storage." in line]
    assert storage_lines
    assert all("nexus_workspace" in line for line in storage_lines)
    assert "csrf" not in "\n".join(storage_lines).lower() and "password" not in "\n".join(storage_lines).lower()


def test_design_tokens_responsive_accessibility_and_csp_compatibility():
    css = _read(WEB / "styles.css")
    for token in (
        "#0b0e13", "#121722", "#18202e", "#263043", "#3a4861",
        "#f4f1ea", "#b9c2d0", "#7f8a9b", "#f2a65a", "#ffbf7d", "#1b1206",
        "#5fd4c4", "#54d18a", "#f2c14e", "#ec6a6a",
    ):
        assert token in css.lower(), f"Missing design token {token}"
    assert "--bg-canvas:" in css and "--bg-surface:" in css and "--bg-elevated:" in css
    assert "--accent-primary:" in css and "--telemetry:" in css
    assert ":focus-visible" in css
    assert "@media" in css
    # Mobile (375), tablet (768) and desktop layout breakpoints present.
    widths = [int(m) for m in re.findall(r"max-width:\s*(\d+)px", css)]
    assert any(540 <= w <= 900 for w in widths), "no tablet/mobile breakpoint"
    assert any(w >= 1200 for w in widths) or "min-width" in css
    assert ".skip-link" in css and ".sr-only" in css
    assert "prefers-reduced-motion" in css
    assert "overflow-x: hidden" in css or "overflow-x:hidden" in css
    # Skeleton, empty and error state styles exist.
    for selector in (".skeleton", ".empty-state", ".error-state", ".modal", ".toast-region"):
        assert selector in css
    # No unsafe CSS URL imports or expression hacks.
    assert "@import" not in css
    assert "javascript:" not in css
    # CSP in server matches strict self-only policy without unsafe-inline.
    server_py = (ROOT / "harness2" / "nexus" / "server.py").read_text(encoding="utf-8")
    assert "unsafe-inline" not in server_py.split("CSP_POLICY = (", 1)[1].split(")", 1)[0]
    assert "script-src 'self'" in server_py
    assert "frame-ancestors 'none'" in server_py
    # favicon is valid local SVG.
    svg = _read(WEB / "favicon.svg")
    assert svg.lstrip().startswith("<svg") and "http://" not in svg.replace("http://www.w3.org/2000/svg", "")
