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
  inlineNote,
  jsonBlock,
  select,
  showFormError,
  statusBadge,
  textarea,
  toast,
  viewHeader,
} from "../ui.js";

function rememberAgent(id) {
  try {
    window.sessionStorage.setItem("nexus_agent", id);
  } catch (_err) {
    // Optional storage.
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
  const agents = await api("/agents?limit=200&include_archived=false");
  clear(container);
  container.appendChild(
    viewHeader({
      eyebrow: "Build",
      title: "Harness Editor",
      subtitle: "Edit the c1–c8 harness tree and runtime config. Save creates an immutable, content-hashed version.",
      actions: [btn("Refresh", { icon: "refresh", onClick: () => ctx.reload() })],
    }),
  );

  if (!agents.length) {
    container.appendChild(
      emptyState({
        title: "No agents to edit",
        message: "Create an agent first; every agent ships with a validated harness template you can refine here.",
        ctaLabel: "Open Agent Factory",
        iconName: "factory",
        onCta: () => ctx.navigate("agents"),
      }),
    );
    return;
  }

  let agentId = memoryAgent();
  if (!agents.some((a) => a.id === agentId)) agentId = agents[0].id;
  let agent = await api(`/agents/${agentId}`);
  let tree = { ...agent.harness };
  let configText = JSON.stringify(agent.config, null, 2);
  let selectedFile = Object.keys(tree)[0] || "AGENTS.md";

  const fileList = h("div", { class: "stack-sm" });
  const editorHost = h("div", { class: "stack" });
  const sideHost = h("div", { class: "stack" });
  const statusHost = h("div", { class: "stack-sm" });

  const agentSelect = select(agents.map((a) => [a.id, `${a.name} · v${a.current_version}`]), { value: agentId, "aria-label": "Agent to edit" });
  agentSelect.addEventListener("change", () => {
    rememberAgent(agentSelect.value);
    ctx.reload();
  });

  const editorArea = textarea("", { class: "textarea code", spellcheck: "false", "aria-label": "Harness file content" });
  const configArea = textarea(configText, { class: "textarea code", spellcheck: "false", "aria-label": "Agent config JSON" });
  const errorBox = formError();

  const refreshFiles = () => {
    clear(fileList);
    Object.keys(tree).sort().forEach((path) => {
      const content = String(tree[path] ?? "");
      const active = path === selectedFile;
      fileList.appendChild(
        h(
          "button",
          {
            type: "button",
            class: `nav-link${active ? " active-file" : ""}`,
            "aria-current": active ? "true" : undefined,
            onClick: () => {
              selectedFile = path;
              editorArea.value = tree[path] ?? "";
              refreshFiles();
            },
          },
          h("span", { text: path }),
          h("span", { class: "tag", text: `${content.length}` }),
        ),
      );
    });
  };

  const renderEditor = () => {
    clear(editorHost);
    if (!selectedFile || tree[selectedFile] === undefined) {
      editorHost.appendChild(h("p", { class: "muted", text: "Select a harness file to edit." }));
      return;
    }
    editorArea.value = tree[selectedFile] ?? "";
    editorHost.appendChild(
      card(
        {
          title: selectedFile,
          desc: `${String(tree[selectedFile] || "").length} characters · saved in version v${agent.current_version}`,
          actions: [badge("harness c1–c8", "telemetry")],
          flush: false,
        },
        editorArea,
      ),
    );
    editorHost.appendChild(
      card(
        { title: "Runtime config", desc: "Model, budget, tools and permissions for this agent." },
        configArea,
      ),
    );
  };

  editorArea.addEventListener("input", () => {
    if (selectedFile) tree[selectedFile] = editorArea.value;
    refreshFiles();
  });
  configArea.addEventListener("input", () => {
    configText = configArea.value;
  });

  const setBusy = (busy) => {
    validateBtn.disabled = busy;
    saveBtn.disabled = busy;
  };
  let validateBtn;
  let saveBtn;

  validateBtn = btn("Validate harness", {
    icon: "check",
    onClick: async () => {
      showFormError(errorBox, "");
      statusHost.childNodes.forEach((node) => {
        if (node.dataset && node.dataset.validation === "true") node.remove();
      });
      try {
        const result = await api(`/agents/${agent.id}/harness/validate`, { method: "POST", body: { harness: tree } });
        const validation = result.validation || result;
        const ok = Boolean(validation.ok);
        const node = h(
          "div",
          { class: `inline-note ${ok ? "" : "danger"}`, dataset: { validation: "true" } },
          ok ? `Harness valid · ${validation.census?.total_bytes ?? Object.values(tree).reduce((s, v) => s + String(v).length, 0)} bytes across ${Object.keys(tree).length} files.` : `Validation failed: ${(validation.errors && Object.entries(validation.errors).map(([k, v]) => `${k}: ${v}`).join("; ")) || validation.reason || "invalid harness"}`,
        );
        statusHost.appendChild(node);
        toast(ok ? "Harness is valid" : "Harness validation failed", ok ? "success" : "danger");
      } catch (error) {
        statusHost.appendChild(jsonBlock({ validation_error: errorMessage(error), fields: error.fields || {} }));
        toast(errorMessage(error), "danger");
      }
    },
  });

  saveBtn = btn("Save new version", {
    tone: "primary",
    icon: "check",
    onClick: async () => {
      showFormError(errorBox, "");
      let parsedConfig;
      try {
        parsedConfig = JSON.parse(configText || "{}");
      } catch (_err) {
        showFormError(errorBox, "Runtime config must be valid JSON.");
        return;
      }
      setBusy(true);
      try {
        const updated = await api(`/agents/${agent.id}`, {
          method: "PATCH",
          body: { harness: tree, config: parsedConfig, message: "Harness Editor update" },
        });
        agent = updated;
        tree = { ...agent.harness };
        configText = JSON.stringify(agent.config, null, 2);
        configArea.value = configText;
        toast(`Saved as v${updated.current_version}`, "success");
        ctx.reload();
      } catch (error) {
        showFormError(errorBox, errorMessage(error) + (error.fields ? ` (${Object.entries(error.fields).map(([k, v]) => `${k}: ${v}`).join(", ")})` : ""));
      } finally {
        setBusy(false);
      }
    },
  });

  const resetBtn = btn("Discard edits", {
    tone: "ghost",
    icon: "refresh",
    onClick: async () => {
      agent = await api(`/agents/${agent.id}`);
      tree = { ...agent.harness };
      configText = JSON.stringify(agent.config, null, 2);
      configArea.value = configText;
      refreshFiles();
      renderEditor();
      showFormError(errorBox, "");
      toast("Edits discarded", "info");
    },
  });

  const renderSide = async () => {
    clear(sideHost);
    const versions = await api(`/agents/${agent.id}/versions`);
    sideHost.appendChild(
      card(
        { title: agent.name, desc: `${agent.template} · current v${agent.current_version}`, actions: [statusBadge(agent.status || "active")] },
        dl([
          ["id", codeId(agent.id)],
          ["hash", codeId(String(agent.content_hash || "").slice(0, 16) + "…")],
          ["files", String(Object.keys(tree).length)],
          ["updated", fmtTime(agent.updated_at)],
        ]),
        h("hr", { class: "divider" }),
        h("p", { class: "card-title", text: "Version history" }),
        h(
          "div",
          { class: "stack-sm" },
          ...versions.slice(0, 8).map((version) =>
            h(
              "div",
              { class: "row-between" },
              h("div", null, h("span", { class: "mono", text: `v${version.version}` }), h("span", { class: "muted", text: ` · ${version.message || "version"}` })),
              version.version === agent.current_version
                ? badge("current", "accent")
                : btn("Rollback", {
                    size: "sm",
                    tone: "ghost",
                    onClick: async () => {
                      const ok = await confirmDialog({ title: "Rollback version", message: `Restore harness v${version.version} as a new version?`, confirmLabel: "Rollback", tone: "primary" });
                      if (!ok) return;
                      try {
                        await api(`/agents/${agent.id}/rollback`, { method: "POST", body: { version: version.version, reason: "Harness Editor rollback" } });
                        toast(`Rolled back to v${version.version}`, "success");
                        ctx.reload();
                      } catch (error) {
                        toast(errorMessage(error), "danger");
                      }
                    },
                  }),
            ),
          ),
        ),
      ),
    );
  };

  container.appendChild(
    card(
      { title: "Target agent", desc: "Switch agent without leaving the editor.", actions: [agentSelect] },
      h("div", { class: "row" }, validateBtn, saveBtn, resetBtn),
      errorBox,
      statusHost,
    ),
  );

  renderEditor();
  refreshFiles();
  const grid = h(
    "div",
    { class: "split-2", style: { marginTop: "16px" } },
    h("div", { class: "stack" }, card({ title: "Harness files", desc: "Select a component to edit." }, fileList), editorHost),
    sideHost,
  );
  container.appendChild(grid);
  await renderSide();
  void field;
  void inlineNote;
  void jsonBlock;
  void sideHost;
}
