import { api, errorMessage } from "../api.js";
import {
  badge,
  btn,
  card,
  clear,
  codeId,
  emptyState,
  field,
  fmtNumber,
  fmtTime,
  fmtUsd,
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
  textarea,
  toast,
  viewHeader,
} from "../ui.js";

const PROVIDER_KINDS = [
  ["ollama", "Ollama — local daemon (http://127.0.0.1:11434)"],
  ["llamacpp", "llama.cpp — local OpenAI-compatible server (http://127.0.0.1:8080/v1)"],
  ["openai-compatible", "OpenAI-compatible — HTTPS endpoint with optional secret ref"],
];

const KIND_DEFAULT_URL = {
  ollama: "http://127.0.0.1:11434",
  llamacpp: "http://127.0.0.1:8080/v1",
  "openai-compatible": "https://api.example.com/v1",
};

export async function render(container, ctx) {
  const isAdmin = ctx.state.role === "admin" || ctx.state.role === "owner" || ctx.state.user?.is_system_admin === true;
  const [providers, budget, costs] = await Promise.all([
    api("/models/providers"),
    api("/models/budget"),
    api("/costs"),
  ]);
  clear(container);

  container.appendChild(
    viewHeader({
      eyebrow: "Govern",
      title: "Model Router",
      subtitle: "Local-first routing across Ollama, llama.cpp and OpenAI-compatible providers with capability matching, cost/latency ordering, budgets, caching and circuit breaking.",
      actions: [
        btn("Add provider", {
          tone: "primary",
          icon: "plus",
          disabled: !isAdmin,
          title: isAdmin ? "Register a provider" : "Admin or owner role required",
          onClick: () => openProviderModal({ onDone: () => ctx.reload() }),
        }),
        btn("Refresh", { icon: "refresh", onClick: () => ctx.reload() }),
      ],
    }),
  );

  if (!isAdmin) {
    container.appendChild(inlineNote("Provider registration, updates and budget changes require workspace admin or owner. Members can run route tests.", "warning"));
    container.appendChild(h("div", { style: { height: "12px" } }));
  }

  const budgetUsd = budget.budget_usd;
  const spent = budget.spent_usd ?? 0;
  const remaining = budget.remaining_usd;
  const usedRatio = budgetUsd ? Math.min(1, spent / Math.max(0.000001, Number(budgetUsd))) : 0;

  container.appendChild(
    h(
      "div",
      { class: "grid grid-4", style: { marginBottom: "16px" } },
      statCard("Providers", providers.length, `${providers.filter((p) => p.enabled).length} enabled`, "accent"),
      statCard("Budget", budgetUsd === null || budgetUsd === undefined ? "Unbounded" : fmtUsd(budgetUsd), "Workspace model cap", "telemetry"),
      statCard("Spent", fmtUsd(spent), `${costs.totals?.runs ?? 0} executions`),
      statCard("Remaining", remaining === null || remaining === undefined ? "∞" : fmtUsd(remaining), budgetUsd ? `${Math.round(usedRatio * 100)}% used` : "No cap set", usedRatio >= 1 ? "danger" : ""),
    ),
  );

  // Budget panel
  if (budgetUsd !== null && budgetUsd !== undefined) {
    container.appendChild(
      h(
        "div",
        { class: "panel-inset", style: { marginBottom: "16px" } },
        h("div", { class: "row-between", style: { marginBottom: "8px" } }, h("span", { class: "stat-label", text: "Budget consumption" }), h("span", { class: "mono", text: `${fmtUsd(spent)} / ${fmtUsd(budgetUsd)}` })),
        h("div", { class: `meter ${usedRatio >= 1 ? "danger" : usedRatio >= 0.8 ? "warning" : "success"}` }, h("span", { style: { "--meter-value": usedRatio.toFixed(4) } })),
      ),
    );
  }

  const openBudgetModal = () => {
    const amount = input({ type: "number", min: "0", step: "0.5", value: budgetUsd ?? "10", placeholder: "Leave empty for unbounded" });
    const errorBox = formError();
    modal({
      title: "Set workspace model budget",
      content: h(
        "form",
        { class: "stack" },
        field("Budget (USD)", amount, "Routed calls fail with PolicyError once spend reaches the cap. Empty clears the cap."),
        inlineNote("Budget enforcement is deterministic and audited. Route calls check budget before dispatch and before each retry.", "warning"),
        errorBox,
      ),
      actions: [
        { label: "Cancel" },
        {
          label: "Save budget",
          tone: "primary",
          onClick: async () => {
            showFormError(errorBox, "");
            let value = null;
            if (String(amount.value).trim() !== "") {
              value = Number(amount.value);
              if (!Number.isFinite(value) || value < 0) {
                showFormError(errorBox, "Budget must be a non-negative number.");
                return false;
              }
            }
            try {
              await api("/models/budget", { method: "PATCH", body: { budget_usd: value } });
              toast(value === null ? "Budget cap cleared" : `Budget set to ${fmtUsd(value)}`, "success");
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

  if (isAdmin) {
    container.appendChild(h("div", { class: "row", style: { marginBottom: "16px" } }, btn("Set budget", { icon: "costs", onClick: openBudgetModal }), btn("Clear budget cap", {
      tone: "ghost",
      disabled: budgetUsd === null || budgetUsd === undefined,
      onClick: async () => {
        try {
          await api("/models/budget", { method: "PATCH", body: { budget_usd: null } });
          toast("Budget cap cleared", "success");
          ctx.reload();
        } catch (error) {
          toast(errorMessage(error), "danger");
        }
      },
    })));
  }

  // Providers table
  const providersCard = card({ title: "Configured providers", desc: "Remote providers require HTTPS. Loopback HTTP is allowed only for local endpoints without embedded credentials.", flush: true });
  if (!providers.length) {
    providersCard.appendChild(
      h(
        "div",
        { style: { padding: "16px" } },
        emptyState({
          title: "No model providers configured",
          message: "Add a local Ollama or llama.cpp provider to route requests offline, or an HTTPS OpenAI-compatible endpoint with a secret reference.",
          ctaLabel: isAdmin ? "Add provider" : undefined,
          iconName: "models",
          onCta: isAdmin ? () => openProviderModal({ onDone: () => ctx.reload() }) : undefined,
        }),
      ),
    );
  } else {
    providersCard.appendChild(
      table(
        [
          { label: "Provider", render: (row) => h("div", null, h("span", { class: "primary-cell", text: row.name }), h("div", { class: "list-item-meta", text: `${row.kind} · ${row.base_url}` })) },
          { label: "Model", render: (row) => h("span", { class: "mono", text: row.model }) },
          { label: "Capabilities", render: (row) => h("div", { class: "row" }, ...(row.capabilities || ["chat"]).map((c) => badge(c, "telemetry"))) },
          { label: "Cost / 1k", render: (row) => h("span", { class: "mono", text: `${fmtUsd(row.cost_in_per_1k ?? 0)} in · ${fmtUsd(row.cost_out_per_1k ?? 0)} out` }) },
          { label: "Latency", render: (row) => h("span", { class: "mono", text: `${fmtNumber(row.latency_ms ?? 0, 0)} ms` }) },
          { label: "Secret", render: (row) => (row.secret_ref ? badge(row.secret_ref, "accent") : h("span", { class: "muted", text: "none" })) },
          { label: "Status", render: (row) => badge(row.enabled ? "enabled" : "disabled", row.enabled ? "success" : "warning") },
          {
            label: "Actions",
            render: (row) =>
              h(
                "div",
                { class: "row" },
                btn("Test", {
                  size: "sm",
                  onClick: async () => {
                    try {
                      const result = await api(`/models/providers/${row.id}/test`, { method: "POST", body: {} });
                      modal({
                        title: `Provider test · ${row.name}`,
                        content: h("div", { class: "stack" }, h("div", { class: "row" }, badge(result.validated ? "validated" : "incomplete", result.validated ? "success" : "warning"), badge(result.secret_available ? "secret available" : "secret missing", result.secret_available ? "success" : "danger")), h("p", { class: "muted", text: result.note || "" }), jsonBlock(result)),
                        actions: [{ label: "Close" }],
                      });
                    } catch (error) {
                      toast(errorMessage(error), "danger");
                    }
                  },
                }),
                isAdmin
                  ? btn(row.enabled ? "Disable" : "Enable", {
                      size: "sm",
                      tone: "ghost",
                      onClick: async () => {
                        try {
                          await api(`/models/providers/${row.id}`, { method: "PATCH", body: { enabled: !row.enabled } });
                          toast(`${row.name} ${row.enabled ? "disabled" : "enabled"}`, "success");
                          ctx.reload();
                        } catch (error) {
                          toast(errorMessage(error), "danger");
                        }
                      },
                    })
                  : null,
                isAdmin
                  ? btn("Edit", { size: "sm", tone: "ghost", onClick: () => openProviderModal({ provider: row, onDone: () => ctx.reload() }) })
                  : null,
              ),
          },
        ],
        providers,
      ),
    );
  }
  container.appendChild(providersCard);

  // Route test
  const promptArea = textarea("", { placeholder: "Ask the router something…", maxlength: 8000 });
  const capabilitySelect = select(["chat", "reasoning", "code", "summarize", "embed"]);
  const tempInput = input({ type: "number", min: "0", max: "2", step: "0.1", value: "0.2" });
  const maxTokensInput = input({ type: "number", min: "1", max: "8192", value: "512" });
  const maxCostInput = input({ type: "number", min: "0", step: "0.001", placeholder: "optional" });
  const cacheBox = h("input", { type: "checkbox", checked: true });
  const routeError = formError();
  const routeOut = h("div", { class: "stack-sm" });
  const routeBtn = btn("Route request", { tone: "primary", icon: "play" });
  const routeForm = h(
    "form",
    { class: "stack" },
    h("div", { class: "form-grid" }, field("Capability", capabilitySelect), field("Temperature", tempInput), field("Max tokens", maxTokensInput), field("Max cost USD", maxCostInput), h("label", { class: "checkbox-row", style: { gridColumn: "1 / -1" } }, cacheBox, h("span", { text: "Use response cache when available" }))),
    field("Prompt", promptArea, "Sent as a single user message with strict schema validation.", "span-full"),
    routeError,
    routeOut,
    h("div", { class: "row-end" }, routeBtn),
  );
  routeForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    showFormError(routeError, "");
    clear(routeOut);
    if (!promptArea.value.trim()) {
      showFormError(routeError, "Prompt is required.");
      return;
    }
    routeBtn.disabled = true;
    routeBtn.querySelector("span").textContent = "Routing…";
    const body = {
      messages: [{ role: "user", content: promptArea.value.trim() }],
      capability: capabilitySelect.value,
      temperature: Number(tempInput.value),
      max_tokens: Number(maxTokensInput.value),
      use_cache: cacheBox.checked,
    };
    if (String(maxCostInput.value).trim() !== "") body.max_cost_usd = Number(maxCostInput.value);
    try {
      const result = await api("/models/route-test", { method: "POST", body });
      routeOut.appendChild(
        h(
          "div",
          { class: "panel-inset stack-sm" },
          h("div", { class: "row" }, badge(result.provider || "routed", "success"), badge(result.model || "model", "telemetry"), badge(result.cached ? "cached" : "live", result.cached ? "warning" : "accent"), badge(`$${Number(result.cost_usd ?? 0).toFixed(6)}`, "accent")),
          h("pre", { class: "code-block", text: result.content || JSON.stringify(result, null, 2) }),
          h("span", { class: "muted mono", text: `${result.tokens_in ?? 0} in / ${result.tokens_out ?? 0} out tokens · ${fmtNumber(result.latency_ms ?? 0, 1)} ms` }),
        ),
      );
      toast("Route test completed", "success");
    } catch (error) {
      showFormError(routeError, errorMessage(error));
      if (error.fields && Object.keys(error.fields).length) routeOut.appendChild(jsonBlock(error.fields));
    } finally {
      routeBtn.disabled = false;
      routeBtn.querySelector("span").textContent = "Route request";
    }
  });
  container.appendChild(
    h("div", { style: { marginTop: "16px" } },
      card({ title: "Route test", desc: "Send a prompt through the router to validate provider reachability, cost accounting, budget enforcement and caching." }, routeForm),
    ),
  );

  void codeId;
  void statusBadge;
  void fmtTime;
}

function openProviderModal({ provider, onDone }) {
  const editing = Boolean(provider);
  const name = input({ placeholder: "local-ollama", value: editing ? provider.name : "", maxlength: 64 });
  const kind = select(PROVIDER_KINDS, { value: editing ? provider.kind : "ollama" });
  const baseUrl = input({ placeholder: "http://127.0.0.1:11434", value: editing ? provider.base_url : KIND_DEFAULT_URL.ollama });
  const model = input({ placeholder: "llama3.1:8b", value: editing ? provider.model : "" });
  const capabilities = input({ placeholder: "chat, code", value: editing ? (provider.capabilities || []).join(", ") : "chat" });
  const costIn = input({ type: "number", min: "0", step: "0.0001", value: editing ? String(provider.cost_in_per_1k ?? 0) : "0" });
  const costOut = input({ type: "number", min: "0", step: "0.0001", value: editing ? String(provider.cost_out_per_1k ?? 0) : "0" });
  const latency = input({ type: "number", min: "0", step: "1", value: editing ? String(provider.latency_ms ?? 50) : "50" });
  const secretRef = input({ placeholder: "optional secret name", value: editing ? provider.secret_ref || "" : "" });
  const enabled = h("input", { type: "checkbox", checked: editing ? Boolean(provider.enabled) : true });
  const errorBox = formError();

  kind.addEventListener("change", () => {
    if (!editing) baseUrl.value = KIND_DEFAULT_URL[kind.value] || "";
  });

  modal({
    title: editing ? `Edit provider · ${provider.name}` : "Add model provider",
    content: h(
      "form",
      { class: "stack" },
      h(
        "div",
        { class: "form-grid" },
        field("Name", name, "Lowercase slug, unique per workspace."),
        field("Kind", kind, "Determines URL and protocol rules."),
        field("Base URL", baseUrl, "HTTPS required for remote endpoints; credentials in URLs are rejected.", "span-full"),
        field("Model", model, "Model identifier as understood by the provider."),
        field("Capabilities", capabilities, "Comma-separated: chat, reasoning, code, summarize, embed."),
        field("Input cost / 1k tokens (USD)", costIn),
        field("Output cost / 1k tokens (USD)", costOut),
        field("Declared latency (ms)", latency, "Used as a tie-breaker when ordering eligible providers."),
        field("Secret reference", secretRef, "Name of an encrypted workspace secret; never the raw value."),
        h("label", { class: "checkbox-row" }, enabled, h("span", { text: "Enabled for routing" })),
      ),
      inlineNote("Provider responses must match the strict envelope schema; malformed responses are rejected and fail over to the next eligible provider. Circuit breakers open after repeated failures.", "warning"),
      errorBox,
    ),
    actions: [
      { label: "Cancel" },
      {
        label: editing ? "Save changes" : "Create provider",
        tone: "primary",
        icon: editing ? "check" : "plus",
        onClick: async () => {
          showFormError(errorBox, "");
          const caps = capabilities.value.split(",").map((s) => s.trim()).filter(Boolean);
          const payload = {
            base_url: baseUrl.value.trim(),
            model: model.value.trim(),
            capabilities: caps,
            cost_in_per_1k: Number(costIn.value) || 0,
            cost_out_per_1k: Number(costOut.value) || 0,
            latency_ms: Number(latency.value) ?? 50,
            secret_ref: secretRef.value.trim(),
          };
          try {
            if (editing) {
              await api(`/models/providers/${provider.id}`, { method: "PATCH", body: { ...payload, enabled: enabled.checked } });
              toast(`Provider ${provider.name} updated`, "success");
            } else {
              const created = await api("/models/providers", {
                method: "POST",
                body: { ...payload, name: name.value.trim(), kind: kind.value, enabled: enabled.checked },
              });
              toast(`Provider ${created.name} created`, "success");
            }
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
