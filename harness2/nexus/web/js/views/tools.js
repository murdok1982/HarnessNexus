import { api, errorMessage } from "../api.js";
import {
  badge,
  btn,
  card,
  clear,
  codeId,
  emptyState,
  field,
  fmtTime,
  formError,
  h,
  input,
  inlineNote,
  jsonBlock,
  modal,
  select,
  showFormError,
  statCard,
  statusBadge,
  table,
  tabs,
  textarea,
  toast,
  viewHeader,
} from "../ui.js";

function riskTone(risk) {
  const r = String(risk || "LOW").toUpperCase();
  return r === "CRITICAL" || r === "HIGH" ? "danger" : r === "MEDIUM" ? "warning" : "telemetry";
}

export async function render(container, ctx) {
  const isAdmin = ctx.state.role === "admin" || ctx.state.role === "owner" || ctx.state.user?.is_system_admin === true;
  let tab = "tools";
  const [tools, plugins, skills] = await Promise.all([
    api("/tools?include_disabled=true"),
    api("/plugins"),
    api("/skills"),
  ]);
  clear(container);

  container.appendChild(
    viewHeader({
      eyebrow: "Govern",
      title: "Tool Registry",
      subtitle: "Built-in capabilities, declarative plugins, agent skills and permission-gated invocation with tool-poisoning defenses and risk classification.",
      actions: [
        btn("Register plugin", {
          tone: "primary",
          icon: "plus",
          disabled: !isAdmin,
          title: isAdmin ? "Register a declarative plugin" : "Admin or owner role required",
          onClick: () => openPluginModal({ onDone: () => ctx.reload() }),
        }),
        btn("Refresh", { icon: "refresh", onClick: () => ctx.reload() }),
      ],
    }),
  );

  container.appendChild(
    h(
      "div",
      { class: "grid grid-4", style: { marginBottom: "16px" } },
      statCard("Tools", tools.length, `${tools.filter((t) => t.enabled).length} enabled`, "accent"),
      statCard("Plugins", plugins.length, "Declarative manifests", "telemetry"),
      statCard("Skills", skills.length, "Loaded from agent harnesses"),
      statCard("Disabled tools", tools.filter((t) => !t.enabled).length, "Blocked from invocation", tools.some((t) => !t.enabled) ? "warning" : ""),
    ),
  );

  if (!isAdmin) {
    container.appendChild(inlineNote("Registering plugins and changing tool enablement require workspace admin or owner. Members may invoke enabled tools when permitted.", "warning"));
    container.appendChild(h("div", { style: { height: "12px" } }));
  }

  const tabHost = h("div", { class: "row", style: { marginBottom: "12px" } });
  const contentHost = h("div", { class: "stack" });

  const renderTabs = () => {
    clear(tabHost);
    tabHost.appendChild(
      tabs(
        [
          { id: "tools", label: `Tools (${tools.length})` },
          { id: "plugins", label: `Plugins (${plugins.length})` },
          { id: "skills", label: `Skills (${skills.length})` },
        ],
        tab,
        (id) => {
          tab = id;
          renderTabs();
          renderContent();
        },
      ),
    );
  };

  const openInvoke = (tool) => {
    const args = textarea(JSON.stringify(tool.default_arguments || {}, null, 2), { placeholder: "Tool arguments JSON" });
    const permissions = input({ placeholder: "Comma-separated permissions (default *)", value: "*" });
    const allowed = input({ placeholder: "Optional allowed_tools (comma-separated)", value: tool.name });
    const approvalId = input({ placeholder: "Optional approval id for HIGH-risk tools" });
    const approvalToken = input({ placeholder: "Optional approval token" });
    const errorBox = formError();
    const resultHost = h("div", { class: "stack-sm" });
    modal({
      title: `Invoke · ${tool.name}`,
      content: h(
        "div",
        { class: "stack" },
        h("div", { class: "row" }, badge(tool.risk || "LOW", riskTone(tool.risk)), badge(tool.source || "builtin", "telemetry"), badge(tool.plugin_name || tool.plugin || "core")),
        h("p", { class: "card-desc", text: tool.description || "No description." }),
        tool.risk === "HIGH" || tool.require_approval
          ? inlineNote("HIGH-risk tools require an approved approval id + token for this workspace. Arguments are validated against the tool schema and secrets are redacted from output.", "warning")
          : null,
        field("Arguments (JSON)", args),
        h("div", { class: "form-grid" }, field("Permissions", permissions), field("Allowed tools", allowed), field("Approval id", approvalId), field("Approval token", approvalToken)),
        errorBox,
        resultHost,
      ),
      actions: [
        { label: "Close" },
        {
          label: "Invoke tool",
          tone: "primary",
          icon: "play",
          onClick: async () => {
            showFormError(errorBox, "");
            let parsedArgs;
            try {
              parsedArgs = JSON.parse(args.value || "{}");
            } catch (_err) {
              showFormError(errorBox, "Arguments must be valid JSON.");
              return false;
            }
            clear(resultHost);
            try {
              const body = {
                arguments: parsedArgs,
                permissions: permissions.value.split(",").map((s) => s.trim()).filter(Boolean),
                allowed_tools: allowed.value.split(",").map((s) => s.trim()).filter(Boolean),
              };
              if (approvalId.value.trim()) body.approval_id = approvalId.value.trim();
              if (approvalToken.value.trim()) body.approval_token = approvalToken.value.trim();
              const result = await api(`/tools/${tool.name}/invoke`, { method: "POST", body });
              toast(`${tool.name} invoked`, "success");
              resultHost.appendChild(h("div", { class: "panel-inset stack-sm" }, h("div", { class: "row" }, badge(result.ok === false ? "failed" : "ok", result.ok === false ? "danger" : "success"), result.policy ? badge(`policy: ${result.policy}`, "telemetry") : null), jsonBlock(result)));
              return false;
            } catch (error) {
              showFormError(errorBox, errorMessage(error) + (error.fields ? ` (${Object.entries(error.fields).map(([k, v]) => `${k}: ${v}`).join(", ")})` : ""));
              if (error.code === "approval_required") {
                resultHost.appendChild(jsonBlock({ code: error.code, message: error.message, request_id: error.requestId }));
              }
              return false;
            }
          },
        },
      ],
    });
  };

  const renderContent = () => {
    clear(contentHost);
    if (tab === "tools") {
      const c = card({ title: "Capabilities", desc: "Built-in tools and plugin-provided tools registered in this workspace.", flush: true });
      if (!tools.length) {
        c.appendChild(h("div", { style: { padding: "16px" } }, emptyState({ title: "No tools registered", message: "Built-in tools are seeded automatically; register a plugin to add custom tools.", iconName: "tools" })));
      } else {
        c.appendChild(
          table(
            [
              { label: "Tool", render: (row) => h("div", null, h("span", { class: "primary-cell mono", text: row.name }), h("div", { class: "list-item-meta", text: row.description || "No description" })) },
              { label: "Risk", render: (row) => badge(row.risk || "LOW", riskTone(row.risk)) },
              { label: "Permissions", render: (row) => h("div", { class: "row" }, ...(row.permissions || []).slice(0, 4).map((p) => h("span", { class: "tag", text: p }))) },
              { label: "Source", render: (row) => h("div", { class: "row" }, badge(row.source || "builtin", "telemetry"), row.plugin_version ? h("span", { class: "mono muted", text: `v${row.plugin_version}` }) : null) },
              { label: "State", render: (row) => badge(row.enabled ? "enabled" : "disabled", row.enabled ? "success" : "warning") },
              { label: "Version", render: (row) => h("span", { class: "mono", text: row.version || "1.0.0" }) },
              {
                label: "Actions",
                render: (row) =>
                  h(
                    "div",
                    { class: "row" },
                    btn("Invoke", { size: "sm", tone: "primary", disabled: !row.enabled, onClick: () => openInvoke(row) }),
                    isAdmin
                      ? btn(row.enabled ? "Disable" : "Enable", {
                          size: "sm",
                          tone: "ghost",
                          onClick: async () => {
                            try {
                              await api(`/tools/${row.name}`, { method: "PATCH", body: { enabled: !row.enabled } });
                              toast(`${row.name} ${row.enabled ? "disabled" : "enabled"}`, "success");
                              ctx.reload();
                            } catch (error) {
                              toast(errorMessage(error), "danger");
                            }
                          },
                        })
                      : null,
                  ),
              },
            ],
            tools,
          ),
        );
      }
      contentHost.appendChild(c);
    } else if (tab === "plugins") {
      const c = card({ title: "Declarative plugins", desc: "Plugins are data-only manifests validated at registration: no executable entries, no CRITICAL risk tools.", flush: true });
      if (!plugins.length) {
        c.appendChild(
          h(
            "div",
            { style: { padding: "16px" } },
            emptyState({
              title: "No plugins registered",
              message: "Register a declarative manifest to expose custom tools. Manifests are schema-validated and limited to safe operations (pure/text/http? see server policy).",
              ctaLabel: isAdmin ? "Register plugin" : undefined,
              iconName: "tools",
              onCta: isAdmin ? () => openPluginModal({ onDone: () => ctx.reload() }) : undefined,
            }),
          ),
        );
      } else {
        c.appendChild(
          table(
            [
              { label: "Plugin", render: (row) => h("div", null, h("span", { class: "primary-cell", text: row.name }), h("div", { class: "list-item-meta", text: row.description || "—" })) },
              { label: "Version", render: (row) => h("span", { class: "mono", text: row.version }) },
              { label: "License", render: (row) => badge(row.license || "unknown", "telemetry") },
              { label: "Source", render: (row) => h("span", { class: "mono muted cell-wrap", text: row.source || "—" }) },
              { label: "Tools", render: (row) => h("span", { class: "mono", text: String((row.tools || []).length) }) },
              { label: "Manifest hash", render: (row) => codeId(String(row.manifest_hash || "").slice(0, 16) + "…") },
              { label: "Registered", render: (row) => h("span", { class: "mono muted", text: fmtTime(row.created_at) }) },
            ],
            plugins,
          ),
        );
      }
      contentHost.appendChild(c);
    } else {
      const c = card({ title: "Agent skills", desc: "Skills declared in agent harness skill files; validated for format and scanned for injection patterns.", flush: true });
      if (!skills.length) {
        c.appendChild(h("div", { style: { padding: "16px" } }, emptyState({ title: "No skills declared", message: "Add a skills.json entry in an agent harness to declare reusable skills here.", ctaLabel: "Open Agent Factory", iconName: "factory", onCta: () => ctx.navigate("agents") })));
      } else {
        c.appendChild(
          table(
            [
              { label: "Skill", render: (row) => h("div", null, h("span", { class: "primary-cell", text: row.name || row.id || "skill" }), h("div", { class: "list-item-meta", text: row.description || "—" })) },
              { label: "Agent", render: (row) => h("span", { class: "mono", text: `${row.agent_name || row.agent_id} · v${row.agent_version ?? "?"}` }) },
              { label: "Kind", render: (row) => badge(row.kind || "skill", "telemetry") },
              { label: "Status", render: (row) => statusBadge(row.status || "active") },
            ],
            skills,
          ),
        );
      }
      contentHost.appendChild(c);
    }
  };

  renderTabs();
  renderContent();
  container.appendChild(tabHost);
  container.appendChild(contentHost);
  void select;
}

function openPluginModal({ onDone }) {
  const example = {
    name: "team-utils",
    version: "1.0.0",
    description: "Example declarative plugin",
    license: "Apache-2.0",
    source: "https://example.invalid/team-utils",
    risk: "MEDIUM",
    permissions: ["read"],
    tools: [
      { name: "word_count", description: "Count words in text", risk: "LOW", operation: "text_stats" },
    ],
  };
  const manifest = textarea(JSON.stringify(example, null, 2), { class: "textarea code", spellcheck: "false" });
  const errorBox = formError();
  modal({
    title: "Register declarative plugin",
    content: h(
      "div",
      { class: "stack" },
      inlineNote("Manifests declare tools mapped to whitelisted built-in operations. Executable entries, CRITICAL risk and WorkBuddy sources are rejected.", "warning"),
      field("Manifest JSON", manifest, "Must satisfy strict schema validation (name, semver, license, source, permissions, tools).", "span-full"),
      errorBox,
    ),
    actions: [
      { label: "Cancel" },
      {
        label: "Register plugin",
        tone: "primary",
        icon: "plus",
        onClick: async () => {
          showFormError(errorBox, "");
          let parsed;
          try {
            parsed = JSON.parse(manifest.value || "{}");
          } catch (_err) {
            showFormError(errorBox, "Manifest must be valid JSON.");
            return false;
          }
          try {
            const result = await api("/tools", { method: "POST", body: { manifest: parsed } });
            const count = (result.tools || result.registered || []).length;
            toast(`Plugin registered (${count} tool${count === 1 ? "" : "s"})`, "success");
            onDone();
            return true;
          } catch (error) {
            showFormError(errorBox, errorMessage(error) + (error.fields ? ` (${Object.entries(error.fields).map(([k, v]) => `${k}: ${v}`).join(", ")})` : ""));
            return false;
          }
        },
      },
    ],
  });
}
