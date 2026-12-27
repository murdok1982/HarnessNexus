// HARNESS NEXUS Control Center shell: authentication, routing, workspace
// switching and resilient view mounting. No inline styles or scripts; strict
// CSP compatible.

import { api, setActiveWorkspace, setCsrfToken, setUnauthorizedHandler, errorMessage } from "./api.js";
import {
  btn,
  clear,
  errorState,
  field,
  formError,
  h,
  icon,
  input,
  showFormError,
  skeleton,
  toast,
  viewHeader,
} from "./ui.js";

import * as dashboard from "./views/dashboard.js";
import * as agents from "./views/agents.js";
import * as explorer from "./views/explorer.js";
import * as harness from "./views/harness.js";
import * as evolution from "./views/evolution.js";
import * as mesh from "./views/mesh.js";
import * as memory from "./views/memory.js";
import * as benchmarks from "./views/benchmarks.js";
import * as security from "./views/security.js";
import * as models from "./views/models.js";
import * as tools from "./views/tools.js";
import * as timeline from "./views/timeline.js";
import * as costs from "./views/costs.js";
import * as config from "./views/config.js";
import * as audit from "./views/audit.js";
import * as admin from "./views/admin.js";

const ROUTES = [
  { id: "dashboard", label: "Dashboard", group: "Operations", icon: "dashboard", module: dashboard, skeleton: "dashboard", description: "Workspace pulse, health and recent activity" },
  { id: "timeline", label: "Execution Timeline", group: "Operations", icon: "timeline", module: timeline, skeleton: "table", description: "Executions, traces and events" },
  { id: "costs", label: "Cost Monitor", group: "Operations", icon: "costs", module: costs, skeleton: "dashboard", description: "Spend, tokens and model budgets" },
  { id: "agents", label: "Agent Factory", group: "Build", icon: "factory", module: agents, skeleton: "dashboard", description: "Create agents from validated templates" },
  { id: "explorer", label: "Agent Explorer", group: "Build", icon: "explorer", module: explorer, skeleton: "table", description: "Inspect, clone, export and version agents" },
  { id: "harness", label: "Harness Editor", group: "Build", icon: "harness", module: harness, skeleton: "detail", description: "Edit and validate the c1–c8 harness surface" },
  { id: "evolution", label: "Evolution Lab", group: "Build", icon: "evolution", module: evolution, skeleton: "dashboard", description: "Recursive Forge experiments and promotion" },
  { id: "mesh", label: "Multi-Agent Monitor", group: "Build", icon: "mesh", module: mesh, skeleton: "dashboard", description: "Coordinated mesh runs, messages and delegations" },
  { id: "memory", label: "Memory Explorer", group: "Build", icon: "memory", module: memory, skeleton: "table", description: "Five memory kinds, graph and contradictions" },
  { id: "benchmarks", label: "Benchmark Center", group: "Build", icon: "benchmark", module: benchmarks, skeleton: "table", description: "Reproducible local benchmark suites" },
  { id: "security", label: "Security Center", group: "Govern", icon: "security", module: security, skeleton: "dashboard", description: "Policy matrix, approvals and scan findings" },
  { id: "models", label: "Model Router", group: "Govern", icon: "models", module: models, skeleton: "table", description: "Local and OpenAI-compatible providers" },
  { id: "tools", label: "Tool Registry", group: "Govern", icon: "tools", module: tools, skeleton: "table", description: "Capabilities, plugins, skills and permissions" },
  { id: "audit", label: "Audit Center", group: "Govern", icon: "audit", module: audit, skeleton: "table", description: "Hash-chained append-only audit ledger" },
  { id: "config", label: "Configuration", group: "System", icon: "config", module: config, skeleton: "detail", description: "Workspace settings and runtime policy" },
  { id: "admin", label: "Admin", group: "System", icon: "admin", module: admin, skeleton: "table", description: "Users, workspaces, members and API tokens" },
];

const GROUPS = ["Operations", "Build", "Govern", "System"];
const appRoot = document.getElementById("app");
const state = {
  user: null,
  workspaces: [],
  workspace: null,
  role: "",
  authKind: "session",
  scopes: [],
  routeId: "dashboard",
  renderToken: 0,
};

let elements = { view: null, navLinks: new Map(), title: null, eyebrow: null, shell: null };

function findRoute(id) {
  return ROUTES.find((route) => route.id === id) || ROUTES[0];
}

function routeFromHash() {
  const raw = (window.location.hash || "#/dashboard").replace(/^#\/?/, "").split("?")[0];
  return ROUTES.some((route) => route.id === raw) ? raw : "dashboard";
}

function setShellState(fromMe) {
  state.user = fromMe.user;
  state.workspaces = fromMe.workspaces || [];
  state.workspace = fromMe.workspace;
  state.role = fromMe.role || (fromMe.workspace && fromMe.workspace.role) || "";
  state.authKind = fromMe.authKind || "session";
  state.scopes = fromMe.scopes || [];
  if (state.workspace) setActiveWorkspace(state.workspace.id);
}

// ------------------------------------------------------------------ login
function renderLogin(notice = "") {
  state.user = null;
  state.workspace = null;
  setActiveWorkspace("");
  clear(appRoot);
  const errorBox = formError();
  const username = input({ name: "username", autocomplete: "username", placeholder: "admin", required: true, value: "admin" });
  const password = input({ name: "password", type: "password", autocomplete: "current-password", placeholder: "Owner password", required: true });
  const submit = h("button", { class: "btn btn-primary", type: "submit", text: "Enter Mission Control" });
  const form = h(
    "form",
    { class: "stack", novalidate: true },
    field("Username", username),
    field("Password", password),
    errorBox,
    h("div", { class: "row-between" }, h("span", { class: "muted", text: "Local-first · Zero cloud dependencies" }), submit),
  );
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    showFormError(errorBox, "");
    submit.disabled = true;
    submit.textContent = "Authenticating…";
    try {
      const result = await api("/auth/login", {
        method: "POST",
        body: { username: username.value.trim(), password: password.value },
        skipAuthRedirect: true,
      });
      setCsrfToken(result.csrf_token);
      setActiveWorkspace(result.workspace.id);
      state.user = result.user;
      state.workspaces = result.workspaces || [];
      state.workspace = result.workspace;
      state.role = result.workspace.role || "";
      renderShell();
      if (!window.location.hash || window.location.hash === "#/login") {
        window.location.hash = "#/dashboard";
      }
      route();
    } catch (error) {
      showFormError(errorBox, errorMessage(error));
      submit.disabled = false;
      submit.textContent = "Enter Mission Control";
    }
  });

  const mark = h("span", { class: "brand-mark" }, icon("spark", 40));
  const hero = h(
    "section",
    { class: "login-hero" },
    h("div", { class: "brand-lockup" }, mark, h("div", null, h("p", { class: "brand-name", text: "HARNESS NEXUS" }), h("p", { class: "brand-sub", text: "Mission Control · Local-First" }))),
    h(
      "div",
      null,
      h("p", { class: "eyebrow", text: "Autonomous Agent Engineering & Evolution" }),
      h("h1", null, "Build agents that ", h("em", null, "evolve"), " under measurable governance."),
      h("p", { class: "lead", text: "Recursive Forge, independent evaluation, multi-agent mesh, memory intelligence and a tamper-evident security spine — running entirely on your machine." }),
    ),
    h(
      "div",
      { class: "hero-metrics" },
      h("div", { class: "hero-metric" }, h("strong", { text: "LOW→CRITICAL" }), h("span", { text: "Risk matrix" })),
      h("div", { class: "hero-metric" }, h("strong", { text: "SQLite WAL" }), h("span", { text: "Local state" })),
      h("div", { class: "hero-metric" }, h("strong", { text: "HMAC Chain" }), h("span", { text: "Audit ledger" })),
    ),
  );

  const panel = h(
    "section",
    { class: "login-panel" },
    h(
      "div",
      { class: "login-card" },
      h("p", { class: "eyebrow", text: "Secure Session" }),
      h("h2", { text: "Sign in to your workspace" }),
      h("p", { text: "Use the username and one-time password printed by `harness-nexus init`." }),
      notice ? h("div", { class: "inline-note warning", text: notice }) : null,
      form,
      h("p", { class: "login-footnote", text: "Sessions use HttpOnly SameSite=Strict cookies and per-request CSRF tokens. Credentials are never stored in browser storage." }),
    ),
  );
  appRoot.appendChild(h("div", { class: "login-screen" }, hero, panel));
  username.focus();
}

// ------------------------------------------------------------------ shell
function sidebar() {
  const nav = h("nav", { class: "sidebar-nav", "aria-label": "Primary navigation" });
  GROUPS.forEach((group) => {
    const wrap = h("div", { class: "nav-group" }, h("p", { class: "nav-group-label", text: group }));
    ROUTES.filter((route) => route.group === group).forEach((route) => {
      const link = h(
        "a",
        { class: "nav-link", href: `#/${route.id}`, dataset: { route: route.id } },
        icon(route.icon, 18),
        h("span", { text: route.label }),
      );
      link.addEventListener("click", () => closeMobileNav());
      elements.navLinks.set(route.id, link);
      wrap.appendChild(link);
    });
    nav.appendChild(wrap);
  });
  return h(
    "aside",
    { class: "sidebar", id: "sidebar" },
    h("div", { class: "sidebar-head" }, h("div", { class: "brand-lockup" }, h("span", { class: "brand-mark" }, icon("spark", 30)), h("div", null, h("p", { class: "brand-name", text: "HARNESS NEXUS" }), h("p", { class: "brand-sub", text: "Mission Control" })))),
    nav,
    h("div", { class: "sidebar-foot" }, h("span", { text: "v0.2.0" }), h("span", { text: "LOCAL-FIRST" })),
  );
}

function topbar() {
  const menuButton = h(
    "button",
    { class: "menu-toggle", type: "button", "aria-label": "Open navigation", "aria-controls": "sidebar", "aria-expanded": "false" },
    icon("menu", 19),
  );
  menuButton.addEventListener("click", () => toggleMobileNav());
  const title = h("span", { class: "topbar-title", text: "Dashboard" });
  const eyebrow = h("span", { class: "eyebrow", text: "Operations" });
  elements.title = title;
  elements.eyebrow = eyebrow;

  const workspaceSelect = h("select", { id: "workspace-switcher", "aria-label": "Active workspace" });
  state.workspaces.forEach((ws) => {
    workspaceSelect.appendChild(h("option", { value: ws.id, text: `${ws.name} · ${ws.classification || "internal"}`, selected: ws.id === state.workspace.id }));
  });
  workspaceSelect.addEventListener("change", () => {
    const next = state.workspaces.find((ws) => ws.id === workspaceSelect.value);
    if (!next) return;
    state.workspace = { ...(state.workspace || {}), ...next };
    state.role = next.role || state.role;
    setActiveWorkspace(next.id);
    try {
      window.sessionStorage.setItem("nexus_workspace", next.id);
    } catch (_err) {
      // sessionStorage can be unavailable in hardened browsers.
    }
    toast(`Switched to ${next.name}`, "success");
    route();
  });

  const initial = (state.user.display_name || state.user.username || "U").slice(0, 1).toUpperCase();
  const roleLabel = state.role || (state.user.is_system_admin ? "system admin" : "member");
  const logout = btn("", { tone: "ghost", icon: "logout", iconOnly: true, title: "Sign out", ariaLabel: "Sign out", onClick: async () => {
    try {
      await api("/auth/logout", { method: "POST", body: {}, skipAuthRedirect: true });
    } catch (_err) {
      // Local session state is still cleared below.
    }
    setCsrfToken("");
    setActiveWorkspace("");
    window.location.hash = "";
    renderLogin("You have been signed out.");
  } });

  return h(
    "header",
    { class: "topbar" },
    menuButton,
    h("div", { class: "topbar-context" }, eyebrow, title),
    h("div", { class: "topbar-spacer" }),
    h("div", { class: "workspace-picker" }, h("label", { for: "workspace-switcher", text: "Workspace" }), workspaceSelect),
    h(
      "div",
      { class: "user-chip", title: `${state.user.display_name || state.user.username} · ${roleLabel}` },
      h("span", { class: "avatar", text: initial }),
      h("span", { class: "user-chip-text" }, h("span", { class: "user-chip-name", text: state.user.display_name || state.user.username }), h("span", { class: "user-chip-role", text: roleLabel })),
    ),
    logout,
  );
}

function toggleMobileNav() {
  if (!elements.shell) return;
  const open = elements.shell.classList.toggle("nav-open");
  const toggle = elements.shell.querySelector(".menu-toggle");
  if (toggle) toggle.setAttribute("aria-expanded", String(open));
  const scrim = elements.shell.querySelector(".sidebar-scrim");
  if (scrim) scrim.setAttribute("aria-hidden", String(!open));
}

function closeMobileNav() {
  if (!elements.shell) return;
  elements.shell.classList.remove("nav-open");
  const toggle = elements.shell.querySelector(".menu-toggle");
  if (toggle) toggle.setAttribute("aria-expanded", "false");
}

function renderShell() {
  clear(appRoot);
  elements.navLinks = new Map();
  const view = h("div", { id: "view", class: "view-wrap" });
  elements.view = view;
  const scrim = h("button", { class: "sidebar-scrim", type: "button", "aria-label": "Close navigation", onClick: closeMobileNav });
  const shell = h("div", { class: "app-shell" }, sidebar(), h("div", { class: "main-column" }, topbar(), h("main", { id: "main", tabindex: "-1" }, view)), scrim);
  elements.shell = shell;
  appRoot.appendChild(shell);
}

function setActiveNav(routeId) {
  elements.navLinks.forEach((link, id) => {
    if (id === routeId) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  });
}

async function route() {
  if (!state.user) return;
  const routeId = routeFromHash();
  state.routeId = routeId;
  const routeDef = findRoute(routeId);
  setActiveNav(routeDef.id);
  if (elements.title) elements.title.textContent = routeDef.label;
  if (elements.eyebrow) elements.eyebrow.textContent = routeDef.group;
  document.title = `${routeDef.label} · HARNESS NEXUS`;
  const token = ++state.renderToken;
  const container = elements.view;
  clear(container);
  container.appendChild(skeleton(routeDef.skeleton));
  const context = {
    state,
    navigate: (id) => {
      window.location.hash = `#/${id}`;
    },
    reload: () => route(),
    refreshShell: async () => {
      const me = await api("/auth/me");
      setShellState(me);
      if (me.csrf_token) setCsrfToken(me.csrf_token);
    },
  };
  try {
    await routeDef.module.render(container, context);
  } catch (error) {
    if (token !== state.renderToken) return;
    clear(container);
    if (error && error.status === 401) return;
    container.appendChild(viewHeader({ eyebrow: routeDef.group, title: routeDef.label, subtitle: routeDef.description }));
    container.appendChild(errorState(error, () => route()));
  }
}

async function boot() {
  setUnauthorizedHandler((error) => {
    if (state.user) renderLogin(error && error.status === 401 ? "Your session expired. Sign in again." : "Authentication required.");
  });
  try {
    const me = await api("/auth/me", { skipAuthRedirect: true });
    setCsrfToken(me.csrf_token || "");
    setShellState(me);
    // Restore the last workspace if the user still has access to it.
    try {
      const stored = window.sessionStorage.getItem("nexus_workspace");
      const match = state.workspaces.find((ws) => ws.id === stored);
      if (match && match.id !== state.workspace.id) {
        setActiveWorkspace(match.id);
        const switched = await api("/auth/me", { skipAuthRedirect: true });
        setShellState(switched);
        if (switched.csrf_token) setCsrfToken(switched.csrf_token);
      }
    } catch (_restoreError) {
      // Workspace restore is best effort; fall back to the session workspace.
      if (state.workspace) setActiveWorkspace(state.workspace.id);
    }
    renderShell();
    if (!window.location.hash) window.location.hash = "#/dashboard";
    await route();
  } catch (_error) {
    renderLogin();
  }
}

window.addEventListener("hashchange", route);
boot();
