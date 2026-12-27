// Shared UI primitives. All dynamic content is created with DOM nodes and
// textContent so user-controlled data is never interpreted as HTML.

const ICONS = {
  dashboard: ["M4 13h6V4H4v9Z", "M14 20h6V11h-6v9Z", "M4 20h6v-3H4v3Z", "M14 7h6V4h-6v3Z"],
  factory: ["M3 20V10l5 3V9l5 3V7l5 4v9H3Z", "M7 17h2M12 17h2M17 17h1"],
  explorer: ["M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14Z", "m20 20-4-4"],
  harness: ["M8 4H5a1 1 0 0 0-1 1v3M16 4h3a1 1 0 0 1 1 1v3M8 20H5a1 1 0 0 1-1-1v-3M16 20h3a1 1 0 0 0 1-1v-3", "m9 15 6-6"],
  evolution: ["M4 18c4-10 12-10 16 0", "M12 4v5M9.5 6.5 12 4l2.5 2.5"],
  mesh: ["M12 3a3 3 0 1 0 0 6 3 3 0 0 0 0-6Z", "M5 15a3 3 0 1 0 0 6 3 3 0 0 0 0-6Z", "M19 15a3 3 0 1 0 0 6 3 3 0 0 0 0-6Z", "M12 9v3M6.5 15.5 10 12M17.5 15.5 14 12"],
  memory: ["M9 4a3 3 0 0 0-3 3v1a3 3 0 0 0 0 6v2a3 3 0 0 0 3 3v1", "M15 4a3 3 0 0 1 3 3v1a3 3 0 0 1 0 6v2a3 3 0 0 1-3 3v1", "M9 4h6M9 20h6"],
  benchmark: ["M4 19h16", "M7 16V9M12 16V5M17 16v-4"],
  security: ["M12 3 5 6v5c0 4.5 3 8 7 10 4-2 7-5.5 7-10V6l-7-3Z", "m9 12 2 2 4-4"],
  models: ["M12 3 4 7l8 4 8-4-8-4Z", "m4 12 8 4 8-4", "m4 17 8 4 8-4"],
  tools: ["m14 6 4-4 4 4-4 4", "m10 14 6-6", "m16 16 4 4-4 4-4-4", "m4 4 6 6-4 4-6-6Z", "m14 12 4 4"],
  timeline: ["M12 8v4l3 2", "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18Z"],
  costs: ["M3 6h18v12H3z", "M3 10h18", "M7 15h3"],
  config: ["M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8Z", "m19 12 1.5 1.2-1 2-.8-.3-1-.5-1.4.8-.2 2h-2.2l-.2-2-1.4-.8-1 .5-.8.3-1-2L10.5 12 9 10.8l1-2 .8.3 1 .5 1.4-.8.2-2h2.2l.2 2 1.4.8 1-.5.8-.3 1 2L19 12Z"],
  audit: ["M7 3h10a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2Z", "M9 8h6M9 12h6M9 16h4"],
  admin: ["M12 3a4 4 0 1 0 0 8 4 4 0 0 0 0-8Z", "M4 21c0-4 3.6-6 8-6s8 2 8 6"],
  plus: ["M12 5v14M5 12h14"],
  refresh: ["M20 11a8 8 0 1 0-2.3 5.7", "M20 4v7h-7"],
  play: ["m8 5 11 7-11 7V5Z"],
  check: ["m5 12 4 4L19 6"],
  close: ["M6 6l12 12M18 6 6 18"],
  alert: ["M12 4 3 20h18L12 4Z", "M12 10v4M12 17h.01"],
  arrow: ["M5 12h14M13 6l6 6-6 6"],
  download: ["M12 4v11M8 11l4 4 4-4", "M4 20h16"],
  shield: ["M12 3 5 6v5c0 4.5 3 8 7 10 4-2 7-5.5 7-10V6l-7-3Z"],
  menu: ["M4 7h16M4 12h16M4 17h16"],
  logout: ["M10 4H5v16h5", "M14 8l4 4-4 4M18 12H9"],
  search: ["M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14Z", "m20 20-4-4"],
  spark: ["M12 3v4M12 17v4M3 12h4M17 12h4", "m6 6 2.5 2.5M15.5 15.5 18 18M18 6l-2.5 2.5M8.5 15.5 6 18"],
  empty: ["M4 7h16v13H4z", "M4 7l2-3h12l2 3", "M9 12h6"],
};

const SVG_NS = "http://www.w3.org/2000/svg";

export function icon(name, size = 18) {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("width", String(size));
  svg.setAttribute("height", String(size));
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "1.8");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("class", "nav-glyph");
  (ICONS[name] || ICONS.spark).forEach((d) => {
    const path = document.createElementNS(SVG_NS, "path");
    path.setAttribute("d", d);
    svg.appendChild(path);
  });
  return svg;
}

export function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  if (attrs) {
    Object.entries(attrs).forEach(([key, value]) => {
      if (value === undefined || value === null || value === false) return;
      if (key === "class") {
        el.className = Array.isArray(value) ? value.filter(Boolean).join(" ") : String(value);
      } else if (key === "text") {
        el.textContent = String(value);
      } else if (key === "dataset") {
        Object.entries(value).forEach(([dk, dv]) => {
          if (dv !== undefined && dv !== null) el.dataset[dk] = String(dv);
        });
      } else if (key === "style") {
        Object.entries(value).forEach(([sk, sv]) => {
          if (sk.startsWith("--")) el.style.setProperty(sk, String(sv));
          else el.style[sk] = sv;
        });
      } else if (key.startsWith("on") && typeof value === "function") {
        el.addEventListener(key.slice(2).toLowerCase(), value);
      } else if (key in el && !key.startsWith("aria-") && key !== "role" && key !== "for" && key !== "list") {
        try {
          el[key] = value;
        } catch (_err) {
          el.setAttribute(key, String(value));
        }
      } else {
        el.setAttribute(key, value === true ? "" : String(value));
      }
    });
  }
  appendChildren(el, children);
  return el;
}

export function appendChildren(el, children) {
  children.flat(Infinity).forEach((child) => {
    if (child === undefined || child === null || child === false) return;
    if (child instanceof Node) el.appendChild(child);
    else el.appendChild(document.createTextNode(String(child)));
  });
  return el;
}

export function clear(el) {
  while (el.firstChild) el.removeChild(el.firstChild);
  return el;
}

export function btn(label, options = {}) {
  const classes = ["btn"];
  if (options.tone === "primary") classes.push("btn-primary");
  if (options.tone === "ghost") classes.push("btn-ghost");
  if (options.tone === "danger") classes.push("btn-danger");
  if (options.size === "sm") classes.push("btn-sm");
  if (options.iconOnly) classes.push("btn-icon");
  const attrs = {
    class: classes.join(" "),
    type: options.type || "button",
    disabled: Boolean(options.disabled),
    title: options.title || undefined,
    "aria-label": options.ariaLabel || options.title || undefined,
    onClick: options.onClick,
  };
  const children = [];
  if (options.icon) children.push(icon(options.icon, options.size === "sm" ? 13 : 15));
  if (label) children.push(h("span", { text: label }));
  return h("button", attrs, ...children);
}

const TONES = new Set(["success", "warning", "danger", "accent", "telemetry"]);
export function toneClass(tone) {
  return TONES.has(tone) ? `badge-${tone}` : "";
}

export function badge(text, tone = "", options = {}) {
  const classes = ["badge"];
  if (toneClass(tone)) classes.push(toneClass(tone));
  if (options.plain) classes.push("plain");
  return h("span", { class: classes.join(" "), text: String(text) });
}

export function statusBadge(status) {
  const value = String(status || "unknown").toLowerCase();
  let tone = "";
  if (["completed", "active", "ok", "done", "approved", "success", "enabled", "closed", "resolved", "allowed"].includes(value)) tone = "success";
  else if (["pending", "running", "warning", "open", "medium", "awaiting_approval", "queued", "draft"].includes(value)) tone = "warning";
  else if (["failed", "error", "denied", "revoked", "blocked", "critical", "high", "cancelled", "invalidated", "expired"].includes(value)) tone = "danger";
  else if (["low", "info"].includes(value)) tone = "telemetry";
  return badge(value.replace(/_/g, " "), tone);
}

export function severityBadge(severity) {
  const value = String(severity || "LOW").toUpperCase();
  const tone = value === "CRITICAL" || value === "HIGH" ? "danger" : value === "MEDIUM" ? "warning" : "telemetry";
  return badge(value, tone);
}

export function viewHeader({ eyebrow, title, subtitle, actions }) {
  return h(
    "header",
    { class: "view-header" },
    h(
      "div",
      null,
      eyebrow ? h("p", { class: "eyebrow", text: eyebrow }) : null,
      h("h1", { text: title }),
      subtitle ? h("p", { class: "view-subtitle", text: subtitle }) : null,
    ),
    actions && actions.length ? h("div", { class: "view-actions" }, ...actions) : null,
  );
}

export function card({ title, desc, actions, flush, class: extraClass } = {}, ...children) {
  const classes = ["card"];
  if (flush) classes.push("card-flush");
  if (extraClass) classes.push(extraClass);
  const head = title || desc || actions
    ? h(
        "div",
        { class: "card-head" },
        h("div", null, title ? h("h2", { class: "card-title", text: title }) : null, desc ? h("p", { class: "card-desc", text: desc }) : null),
        actions && actions.length ? h("div", { class: "row" }, ...actions) : null,
      )
    : null;
  return h("section", { class: classes.join(" ") }, head, ...children);
}

export function statCard(label, value, sub, tone = "") {
  return h(
    "article",
    { class: `stat-card ${tone}`.trim() },
    h("span", { class: "stat-label", text: label }),
    h("span", { class: "stat-value", text: String(value) }),
    sub ? h("span", { class: "stat-sub", text: sub }) : null,
  );
}

export function skeleton(kind = "dashboard") {
  const wrap = h("div", { class: "stack", "aria-busy": "true", "aria-label": "Loading data" });
  if (kind === "dashboard") {
    const stats = h("div", { class: "grid grid-4" });
    for (let i = 0; i < 4; i += 1) {
      stats.appendChild(h("div", { class: "skeleton-card" }, h("div", { class: "sk-line w-50" }), h("div", { class: "sk-line tall" }), h("div", { class: "sk-line w-70" })));
    }
    wrap.appendChild(stats);
    const columns = h("div", { class: "grid grid-2" });
    for (let i = 0; i < 2; i += 1) {
      columns.appendChild(h("div", { class: "skeleton-card" }, h("div", { class: "sk-line w-30" }), h("div", { class: "sk-line w-90" }), h("div", { class: "sk-line w-70" }), h("div", { class: "sk-line w-50" })));
    }
    wrap.appendChild(columns);
    return wrap;
  }
  if (kind === "table") {
    wrap.appendChild(h("div", { class: "skeleton-card" }, h("div", { class: "sk-line w-30" }), h("div", { class: "sk-line w-90" }), h("div", { class: "sk-line w-90" }), h("div", { class: "sk-line w-70" }), h("div", { class: "sk-line w-50" })));
    wrap.appendChild(h("div", { class: "skeleton-card" }, h("div", { class: "sk-line w-30" }), h("div", { class: "sk-line w-90" }), h("div", { class: "sk-line w-70" })));
    return wrap;
  }
  wrap.appendChild(h("div", { class: "skeleton-card" }, h("div", { class: "sk-line w-30" }), h("div", { class: "sk-line w-90" }), h("div", { class: "sk-line w-70" }), h("div", { class: "sk-line w-50" })));
  return wrap;
}

export function emptyState({ title, message, ctaLabel, onCta, iconName = "empty" }) {
  const children = [
    h("div", { class: "state-icon" }, icon(iconName, 22)),
    h("h3", { text: title }),
    h("p", { text: message }),
  ];
  if (ctaLabel && onCta) children.push(btn(ctaLabel, { tone: "primary", icon: "plus", onClick: onCta }));
  return h("div", { class: "empty-state" }, ...children);
}

export function errorState(error, onRetry) {
  const code = error && error.code ? String(error.code) : "error";
  const message = error && error.message ? error.message : "The request failed.";
  const children = [
    h("div", { class: "state-icon" }, icon("alert", 22)),
    h("span", { class: "error-code", text: `ERROR · ${code.toUpperCase()}` }),
    h("h3", { text: "Unable to load this view" }),
    h("p", { text: message }),
  ];
  if (onRetry) children.push(btn("Retry", { tone: "primary", icon: "refresh", onClick: onRetry }));
  return h("div", { class: "error-state", role: "alert" }, ...children);
}

export function inlineNote(text, tone = "") {
  return h("div", { class: `inline-note ${tone}`.trim() }, text);
}

export function toast(message, tone = "info") {
  const region = document.getElementById("toasts");
  if (!region) return;
  const item = h("div", { class: `toast ${tone}`.trim(), role: "status", text: String(message) });
  region.appendChild(item);
  window.setTimeout(() => {
    if (item.parentNode) item.parentNode.removeChild(item);
  }, 4200);
}

export function modal({ title, content, actions = [], onClose }) {
  const dialog = h("dialog", { class: "modal" });
  const close = () => {
    if (dialog.open) dialog.close();
    if (dialog.parentNode) dialog.parentNode.removeChild(dialog);
    if (typeof onClose === "function") onClose();
  };
  const foot = h("div", { class: "modal-foot" });
  actions.forEach((action) => {
    foot.appendChild(
      btn(action.label, {
        tone: action.tone,
        type: action.type || "button",
        disabled: Boolean(action.disabled),
        icon: action.icon,
        onClick: async () => {
          if (typeof action.onClick === "function") {
            const shouldClose = await action.onClick(close);
            if (shouldClose !== false) close();
          } else {
            close();
          }
        },
      }),
    );
  });
  const body = h("div", { class: "modal-body" }, content);
  dialog.appendChild(
    h(
      "div",
      null,
      h("div", { class: "modal-head" }, h("h2", { text: title }), btn("", { tone: "ghost", icon: "close", iconOnly: true, ariaLabel: "Close dialog", onClick: close })),
      body,
      foot,
    ),
  );
  dialog.addEventListener("close", () => {
    if (dialog.parentNode) dialog.parentNode.removeChild(dialog);
    if (typeof onClose === "function") onClose();
  });
  document.body.appendChild(dialog);
  if (typeof dialog.showModal === "function") dialog.showModal();
  else dialog.setAttribute("open", "");
  return { dialog, close };
}

export function confirmDialog({ title, message, confirmLabel = "Confirm", tone = "danger" }) {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (value) => {
      if (settled) return;
      settled = true;
      resolve(value);
    };
    modal({
      title,
      content: h("p", { class: "card-desc", text: message }),
      actions: [
        { label: "Cancel", onClick: () => finish(false) },
        { label: confirmLabel, tone, onClick: () => finish(true) },
      ],
      onClose: () => finish(false),
    });
  });
}

export function field(labelText, control, hint, extraClass = "") {
  const id = control.id || `f-${Math.random().toString(36).slice(2, 9)}`;
  control.id = id;
  return h(
    "div",
    { class: `field ${extraClass}`.trim() },
    h("label", { for: id, text: labelText }),
    control,
    hint ? h("span", { class: "hint", text: hint }) : null,
  );
}

export function input(attrs = {}) {
  return h("input", { class: "input", ...attrs });
}

export function select(options, attrs = {}) {
  const el = h("select", { class: "select", ...attrs });
  options.forEach((option) => {
    const value = Array.isArray(option) ? option[0] : option;
    const label = Array.isArray(option) ? option[1] : option;
    el.appendChild(h("option", { value, text: label }));
  });
  return el;
}

export function textarea(value = "", attrs = {}) {
  const el = h("textarea", { class: "textarea", ...attrs });
  el.value = value;
  return el;
}

export function formError() {
  return h("div", { class: "form-error", role: "alert", hidden: true });
}

export function showFormError(el, message) {
  el.textContent = message;
  el.hidden = !message;
}

export function table(columns, rows, options = {}) {
  const head = h("tr");
  columns.forEach((column) => head.appendChild(h("th", { scope: "col", text: column.label })));
  const body = h("tbody");
  rows.forEach((row) => {
    const tr = h("tr");
    columns.forEach((column) => {
      const td = h("td", column.class ? { class: column.class } : null);
      const value = column.render ? column.render(row) : row[column.key];
      if (value instanceof Node) td.appendChild(value);
      else td.textContent = value === undefined || value === null || value === "" ? "—" : String(value);
      tr.appendChild(td);
    });
    body.appendChild(tr);
  });
  return h(
    "div",
    { class: "table-wrap" },
    h("table", { class: "data" }, h("thead", null, head), body),
  );
}

export function jsonBlock(value) {
  const pre = h("pre", { class: "code-block" });
  pre.textContent = typeof value === "string" ? value : JSON.stringify(value, null, 2);
  return pre;
}

export function meter(value, max = 1, tone = "") {
  const ratio = max > 0 ? Math.max(0, Math.min(1, Number(value) / max)) : 0;
  return h("div", { class: `meter ${tone}`.trim(), role: "presentation" }, h("span", { style: { "--meter-value": ratio.toFixed(4) } }));
}

export function meterRow(label, value, max = 1, tone = "") {
  const ratio = max > 0 ? Math.max(0, Math.min(1, Number(value) / max)) : 0;
  return h(
    "div",
    { class: "meter-row" },
    h("span", { class: "meter-label", text: label, title: label }),
    meter(ratio, 1, tone),
    h("span", { class: "meter-value", text: `${Math.round(ratio * 100)}%` }),
  );
}

export function chartBars(values, maxValue) {
  const max = maxValue || Math.max(1, ...values.map((v) => Number(v) || 0));
  const wrap = h("div", { class: "chart-bars", role: "img", "aria-label": "Value distribution chart" });
  values.forEach((value) => {
    wrap.appendChild(h("span", { style: { "--bar-value": Math.max(0, Math.min(1, (Number(value) || 0) / max)).toFixed(4) } }));
  });
  return wrap;
}

export function fmtTime(value) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return date.toLocaleString(undefined, { month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

export function fmtNumber(value, digits = 2) {
  if (value === undefined || value === null || Number.isNaN(Number(value))) return "—";
  const number = Number(value);
  if (Math.abs(number) >= 1000) return number.toLocaleString(undefined, { maximumFractionDigits: 1 });
  return number.toFixed(digits);
}

export function fmtUsd(value) {
  if (value === undefined || value === null || Number.isNaN(Number(value))) return "—";
  return `$${Number(value).toFixed(4)}`;
}

export function fmtPct(value) {
  if (value === undefined || value === null || Number.isNaN(Number(value))) return "—";
  return `${(Number(value) * 100).toFixed(1)}%`;
}

export function truncate(text, max = 80) {
  const value = String(text ?? "");
  return value.length > max ? `${value.slice(0, max - 1)}…` : value;
}

export function codeId(text) {
  return h("span", { class: "code-id", text: String(text || "—") });
}

export function tagList(tags) {
  const wrap = h("div", { class: "row" });
  (tags || []).forEach((tag) => wrap.appendChild(h("span", { class: "tag", text: String(tag) })));
  return wrap;
}

export function tabs(items, activeId, onChange) {
  const wrap = h("div", { class: "pill-tabs", role: "tablist" });
  items.forEach((item) => {
    wrap.appendChild(
      h("button", {
        type: "button",
        role: "tab",
        "aria-selected": String(item.id === activeId),
        text: item.label,
        onClick: () => onChange(item.id),
      }),
    );
  });
  return wrap;
}

export function dl(rows) {
  const wrap = h("dl", { class: "stack-sm" });
  rows.forEach(([key, value]) => {
    const dd = h("dd");
    if (value instanceof Node) dd.appendChild(value);
    else dd.textContent = value === undefined || value === null || value === "" ? "—" : String(value);
    wrap.appendChild(h("div", { class: "glossary-row" }, h("dt", { text: key }), dd));
  });
  return wrap;
}
