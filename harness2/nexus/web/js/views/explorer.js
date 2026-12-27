import { api, errorMessage } from "../api.js";
import {
  badge,
  btn,
  card,
  clear,
  codeId,
  confirmDialog,
  dl,
  emptyState,
  field,
  fmtTime,
  formError,
  h,
  input,
  jsonBlock,
  modal,
  showFormError,
  statusBadge,
  table,
  toast,
  viewHeader,
} from "../ui.js";

function rememberAgent(id) {
  try {
    window.sessionStorage.setItem("nexus_agent", id);
  } catch (_err) {
    // sessionStorage optional.
  }
}

function memoryAgent() {
  try {
    return window.sessionStorage.getItem("nexus_agent") || "";
  } catch (_err) {
    return "";
  }
}

export async function render(container, ctx) {
  let query = "";
  let agents = await api(`/agents?limit=200${query ? `&q=${encodeURIComponent(query)}` : ""}`);
  let selectedId = memoryAgent();
  if (!agents.some((a) => a.id === selectedId)) selectedId = agents[0] ? agents[0].id : "";
  clear(container);

  const detailHost = h("div", { class: "stack" });
  const listHost = h("div", { class: "stack" });

  const searchInput = input({ placeholder: "Search agents…", value: query, "aria-label": "Search agents" });
  const openClone = (agent) => {
    const name = input({ placeholder: "Cloned agent name", maxlength: 80 });
    const errorBox = formError();
    modal({
      title: `Clone ${agent.name}`,
      content: h("form", { class: "stack" }, field("New name", name), errorBox),
      actions: [
        { label: "Cancel" },
        {
          label: "Clone agent",
          tone: "primary",
          onClick: async () => {
            if (!name.value.trim()) {
              showFormError(errorBox, "Name is required.");
              return false;
            }
            try {
              const cloned = await api(`/agents/${agent.id}/clone`, { method: "POST", body: { name: name.value.trim() } });
              toast(`Cloned as “${cloned.name}”`, "success");
              rememberAgent(cloned.id);
              ctx.reload();
              return true;
            } catch (error) {
              showFormError(errorBox, errorMessage(error));
              return false;
            }
          },
        },
      ],
    });
  };

  const openExport = async (agent) => {
    try {
      const payload = await api(`/agents/${agent.id}/export`, { method: "POST", body: {} });
      const download = btn("Download JSON", {
        tone: "primary",
        icon: "download",
        onClick: () => {
          const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
          const url = URL.createObjectURL(blob);
          const link = h("a", { href: url, download: `${agent.slug || agent.id}.nexus-agent.json` });
          document.body.appendChild(link);
          link.click();
          link.remove();
          URL.revokeObjectURL(url);
        },
      });
      modal({
        title: `Export · ${agent.name}`,
        content: h(
          "div",
          { class: "stack" },
          h("p", { class: "card-desc", text: "Validated, hash-signed export payload. Imports re-validate schema, paths and hashes." }),
          h("div", { class: "row" }, badge(`version ${payload.version}`, "telemetry"), badge(`hash ${String(payload.content_hash || "").slice(0, 12)}…`, "accent")),
          jsonBlock(payload),
        ),
        actions: [{ label: "Close" }],
      });
      window.setTimeout(() => download.focus(), 40);
    } catch (error) {
      toast(errorMessage(error), "danger");
    }
  };

  const loadDetail = async () => {
    clear(detailHost);
    if (!selectedId) {
      detailHost.appendChild(
        emptyState({
          title: "Select an agent",
          message: "Choose an agent from the list to inspect versions, harness files and export data.",
          ctaLabel: "Create an agent",
          iconName: "explorer",
          onCta: () => ctx.navigate("agents"),
        }),
      );
      return;
    }
    try {
      const [agent, versions] = await Promise.all([api(`/agents/${selectedId}`), api(`/agents/${selectedId}/versions`)]);
      detailHost.appendChild(
        card(
          {
            title: agent.name,
            desc: `${agent.template} template · created ${fmtTime(agent.created_at)}`,
            actions: [badge(`v${agent.current_version}`, "accent"), statusBadge(agent.status || "active")],
          },
          h(
            "div",
            { class: "stack" },
            dl([
              ["id", codeId(agent.id)],
              ["description", agent.description || "No description"],
              ["content hash", codeId(String(agent.content_hash || "").slice(0, 24) + "…")],
              ["config", h("span", { class: "mono", text: `model ${agent.config?.model || "unspecified"} · budget $${agent.config?.budget_usd ?? "—"} · tools ${(agent.config?.allowed_tools || []).join(", ") || "none"}` })],
              ["harness files", `${Object.keys(agent.harness || {}).length} files · ${Object.values(agent.harness || {}).reduce((sum, text) => sum + new Blob([String(text)]).size, 0)} bytes`],
            ]),
            h(
              "div",
              { class: "row" },
              btn("Edit in Harness Editor", {
                tone: "primary",
                icon: "harness",
                onClick: () => {
                  rememberAgent(agent.id);
                  ctx.navigate("harness");
                },
              }),
              btn("Evolve with Forge", {
                icon: "evolution",
                onClick: () => {
                  rememberAgent(agent.id);
                  ctx.navigate("evolution");
                },
              }),
              btn("Export", { icon: "download", onClick: () => openExport(agent) }),
              btn("Clone", { icon: "plus", onClick: () => openClone(agent) }),
            ),
            h("hr", { class: "divider" }),
            h("p", { class: "card-title", text: "Harness files" }),
            h(
              "div",
              { class: "row" },
              Object.entries(agent.harness || {}).map(([path, content]) =>
                badge(`${path} · ${String(content).length}ch`, path === "AGENTS.md" ? "accent" : "telemetry"),
              ),
            ),
            h("hr", { class: "divider" }),
            h("p", { class: "card-title", text: `Immutable versions (${versions.length})` }),
            table(
              [
                { label: "Version", render: (row) => badge(`v${row.version}`, row.version === agent.current_version ? "accent" : "telemetry") },
                { label: "Hash", render: (row) => codeId(String(row.content_hash || "").slice(0, 18) + "…") },
                { label: "Message", key: "message" },
                { label: "Created", render: (row) => h("span", { class: "mono muted", text: fmtTime(row.created_at) }) },
                {
                  label: "Action",
                  render: (row) =>
                    row.version === agent.current_version
                      ? h("span", { class: "muted", text: "current" })
                      : btn("Rollback", {
                          size: "sm",
                          onClick: async () => {
                            const ok = await confirmDialog({
                              title: "Rollback agent version",
                              message: `Create a new version from v${row.version}? The current state remains in history.`,
                              confirmLabel: "Rollback",
                              tone: "primary",
                            });
                            if (!ok) return;
                            try {
                              const result = await api(`/agents/${agent.id}/rollback`, { method: "POST", body: { version: row.version, reason: "Explorer rollback" } });
                              toast(`Rolled back to v${row.version} as v${result.current_version}`, "success");
                              ctx.reload();
                            } catch (error) {
                              toast(errorMessage(error), "danger");
                            }
                          },
                        }),
                },
              ],
              versions,
            ),
            h(
              "div",
              { class: "row-end" },
              btn("Archive agent", {
                tone: "danger",
                size: "sm",
                onClick: async () => {
                  const ok = await confirmDialog({
                    title: "Archive agent",
                    message: `Archive “${agent.name}”? It will no longer appear in active lists.`,
                    confirmLabel: "Archive",
                  });
                  if (!ok) return;
                  try {
                    await api(`/agents/${agent.id}`, { method: "DELETE" });
                    toast("Agent archived", "success");
                    rememberAgent("");
                    ctx.reload();
                  } catch (error) {
                    toast(errorMessage(error), "danger");
                  }
                },
              }),
            ),
          ),
        ),
      );
    } catch (error) {
      detailHost.appendChild(card({ title: "Agent detail" }, jsonBlock({ error: errorMessage(error) })));
    }
  };

  const loadList = () => {
    clear(listHost);
    if (!agents.length) {
      listHost.appendChild(
        emptyState({
          title: "No agents found",
          message: query ? `No agent matches “${query}”. Try a different search or create a new one.` : "Create an agent in the Agent Factory to explore it here.",
          ctaLabel: "Open Agent Factory",
          iconName: "factory",
          onCta: () => ctx.navigate("agents"),
        }),
      );
      return;
    }
    listHost.appendChild(
      table(
        [
          {
            label: "Agent",
            render: (row) =>
              h(
                "button",
                { type: "button", class: "btn btn-ghost btn-sm", onClick: () => { selectedId = row.id; rememberAgent(row.id); loadList(); loadDetail(); } },
                h("span", { class: "primary-cell", text: row.name }),
              ),
          },
          { label: "Template", render: (row) => badge(row.template, "telemetry") },
          { label: "Version", render: (row) => h("span", { class: "mono", text: `v${row.current_version}` }) },
          { label: "Status", render: (row) => statusBadge(row.status || "active") },
        ],
        agents,
      ),
    );
  };

  const searchForm = h(
    "form",
    { class: "toolbar", role: "search" },
    searchInput,
    btn("Search", { icon: "search", type: "submit" }),
    btn("Clear", {
      tone: "ghost",
      onClick: async () => {
        query = "";
        searchInput.value = "";
        agents = await api("/agents?limit=200");
        loadList();
      },
    }),
  );
  searchForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    query = searchInput.value.trim();
    try {
      agents = await api(`/agents?limit=200${query ? `&q=${encodeURIComponent(query)}` : ""}`);
      loadList();
    } catch (error) {
      toast(errorMessage(error), "danger");
    }
  });

  container.appendChild(
    viewHeader({
      eyebrow: "Build",
      title: "Agent Explorer",
      subtitle: "Inspect versioned agents, download validated exports, clone or roll back safely.",
      actions: [btn("Agent Factory", { tone: "primary", icon: "plus", onClick: () => ctx.navigate("agents") }), btn("Refresh", { icon: "refresh", onClick: () => ctx.reload() })],
    }),
  );
  container.appendChild(searchForm);
  container.appendChild(
    h(
      "div",
      { class: "split-2" },
      card({ title: "Registry", desc: `${agents.length} matching agent${agents.length === 1 ? "" : "s"}`, flush: false }, listHost),
      detailHost,
    ),
  );

  loadList();
  await loadDetail();
}
