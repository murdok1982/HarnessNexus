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
  jsonBlock,
  select,
  showFormError,
  statCard,
  statusBadge,
  table,
  textarea,
  toast,
  viewHeader,
} from "../ui.js";

const ROLES = [
  ["planner", "Planner — decomposes the objective into an ordered plan"],
  ["researcher", "Researcher — gathers context and evidence"],
  ["executor", "Executor — performs the work steps"],
  ["reviewer", "Reviewer — checks outputs against the objective"],
  ["security-auditor", "Security Auditor — reviews risks and policy"],
  ["evaluator", "Evaluator — scores results independently"],
  ["supervisor", "Supervisor — coordinates and aggregates"],
];

const ROLE_DEPTH = {
  planner: 1,
  researcher: 1,
  executor: 1,
  reviewer: 1,
  "security-auditor": 1,
  evaluator: 1,
  supervisor: 2,
};

export async function render(container, ctx) {
  const runs = await api("/mesh/run?limit=50");
  clear(container);

  const roleInputs = ROLES.map(([id, label]) => {
    const box = h("input", { type: "checkbox", value: id, checked: ["planner", "researcher", "executor", "reviewer", "security-auditor", "evaluator"].includes(id) });
    return { id, label, box, node: h("label", { class: "checkbox-row" }, box, h("span", { text: label })) };
  });
  const objective = textarea("", { placeholder: "Describe the outcome the mesh should produce…", maxlength: 2000 });
  const budget = input({ type: "number", min: "0", step: "0.1", value: "1.0" });
  const maxDepth = input({ type: "number", min: "1", max: "10", value: "3" });
  const errorBox = formError();
  const submit = btn("Launch mesh run", { tone: "primary", icon: "play" });

  const form = h(
    "form",
    { class: "stack" },
    field("Objective", objective, "The supervisor decomposes this into delegations across the selected roles.", "span-full"),
    h(
      "div",
      { class: "form-grid" },
      field("Budget (USD)", budget, "Hard cap tracked across delegations."),
      field("Max delegation depth", maxDepth, "Supervisor requires depth 2; maximum 10."),
      h("div", { class: "field span-full" }, h("span", { class: "label", text: "Roles" }), h("div", { class: "grid grid-2" }, ...roleInputs.map((r) => r.node))),
    ),
    errorBox,
    h("div", { class: "row-end" }, submit),
  );
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    showFormError(errorBox, "");
    const roles = roleInputs.filter((r) => r.box.checked).map((r) => r.id);
    if (!objective.value.trim()) {
      showFormError(errorBox, "Objective is required.");
      return;
    }
    if (!roles.length) {
      showFormError(errorBox, "Select at least one role.");
      return;
    }
    const depth = Number(maxDepth.value) || 3;
    const needed = Math.max(...roles.map((r) => ROLE_DEPTH[r] || 1));
    if (needed > depth) {
      showFormError(errorBox, `Role depth ${needed} exceeds max depth ${depth}.`);
      return;
    }
    submit.disabled = true;
    submit.querySelector("span").textContent = "Coordinating…";
    try {
      const result = await api("/mesh/run", {
        method: "POST",
        body: { objective: objective.value.trim(), roles, budget_usd: Number(budget.value) || 0, max_depth: depth },
      });
      toast(`Mesh run ${result.status || "completed"} · ${result.message_count ?? 0} messages`, "success");
      objective.value = "";
      ctx.reload();
    } catch (error) {
      showFormError(errorBox, errorMessage(error) + (error.fields ? ` (${Object.entries(error.fields).map(([k, v]) => `${k}: ${v}`).join(", ")})` : ""));
      submit.disabled = false;
      submit.querySelector("span").textContent = "Launch mesh run";
    }
  });

  container.appendChild(
    viewHeader({
      eyebrow: "Build",
      title: "Multi-Agent Monitor",
      subtitle: "Seven mesh roles coordinate through a persisted workflow, explicit messages, delegation budgets and depth guards.",
      actions: [btn("Refresh", { icon: "refresh", onClick: () => ctx.reload() })],
    }),
  );

  const meshRuns = runs.filter((r) => String(r.name || "").startsWith("Mesh:"));
  container.appendChild(
    h(
      "div",
      { class: "grid grid-3", style: { marginBottom: "16px" } },
      statCard("Mesh runs", meshRuns.length, "Persisted workflows", "accent"),
      statCard("Roles available", 7, "Supervisor + 6 specialists", "telemetry"),
      statCard("Default depth", 2, "Supervisor requires max_depth ≥ 2"),
    ),
  );

  container.appendChild(card({ title: "Launch coordinated run", desc: "Runs inline through the workflow engine with per-role handlers and memory capture." }, form));

  const detailHost = h("div", { class: "stack" });
  const historyHost = h("div", { class: "stack-sm" });
  let selectedId = meshRuns[0] ? meshRuns[0].id : "";

  const renderDetail = async () => {
    clear(detailHost);
    if (!selectedId) {
      detailHost.appendChild(
        emptyState({
          title: "No mesh runs yet",
          message: "Launch a coordinated run above to inspect the workflow, inter-agent messages and delegation budgets.",
          iconName: "mesh",
        }),
      );
      return;
    }
    try {
      const detail = await api(`/mesh/runs/${selectedId}`);
      const run = detail.run;
      const messages = detail.messages || [];
      const delegations = detail.delegations || [];
      detailHost.appendChild(
        card(
          {
            title: run.name,
            desc: `Workflow ${run.id} · ${fmtTime(run.created_at)}`,
            actions: [statusBadge(run.status), badge(run.id, "telemetry")],
          },
          h(
            "div",
            { class: "stack" },
            h(
              "div",
              { class: "grid grid-3" },
              statCard("Messages", messages.length, "Inter-agent records"),
              statCard("Delegations", delegations.length, "Budgeted assignments", "accent"),
              statCard("Tasks", (run.tasks || []).length, `${(run.tasks || []).filter((t) => t.status === "completed").length} completed`, "telemetry"),
            ),
            h("hr", { class: "divider" }),
            h("p", { class: "card-title", text: "Delegations" }),
            delegations.length
              ? table(
                  [
                    { label: "Role", render: (row) => badge(row.to_role || row.role || "—", "telemetry") },
                    { label: "From", render: (row) => h("span", { class: "mono", text: row.from_role || "—" }) },
                    { label: "Budget", render: (row) => h("span", { class: "mono", text: `$${Number(row.budget_usd ?? 0).toFixed(4)}` }) },
                    { label: "Spent", render: (row) => h("span", { class: "mono", text: `$${Number(row.spent_usd ?? 0).toFixed(4)}` }) },
                    { label: "Depth", render: (row) => h("span", { class: "mono", text: String(row.depth ?? "—") }) },
                    { label: "Status", render: (row) => statusBadge(row.status || "running") },
                  ],
                  delegations,
                )
              : h("p", { class: "muted", text: "No delegations recorded." }),
            h("hr", { class: "divider" }),
            h("p", { class: "card-title", text: `Message timeline (${messages.length})` }),
            messages.length
              ? h(
                  "div",
                  { class: "timeline" },
                  ...messages.map((msg) =>
                    h(
                      "div",
                      { class: `timeline-item ${msg.kind === "alert" ? "tone-danger" : msg.kind === "result" ? "tone-accent" : ""}` },
                      h(
                        "div",
                        { class: "row-between" },
                        h("span", { class: "row" }, badge(msg.from_role || "?", "telemetry"), h("span", { class: "muted", text: "→" }), badge(msg.to_role || "?", "accent"), badge(msg.kind || "message")),
                        h("span", { class: "mono muted", text: fmtTime(msg.created_at) }),
                      ),
                      h("pre", { class: "code-block", style: { marginTop: "8px", maxHeight: "180px" }, text: typeof msg.content === "string" ? msg.content : JSON.stringify(msg.content, null, 2) }),
                    ),
                  ),
                )
              : h("p", { class: "muted", text: "No messages exchanged." }),
            h("hr", { class: "divider" }),
            h("p", { class: "card-title", text: "Task graph" }),
            (run.tasks || []).length
              ? table(
                  [
                    { label: "Task", render: (row) => h("div", null, h("span", { class: "primary-cell", text: row.title || row.id }), h("div", { class: "list-item-meta", text: row.id })) },
                    { label: "Kind", render: (row) => badge(row.kind || "mesh") },
                    { label: "Deps", render: (row) => h("span", { class: "mono", text: (row.deps || []).join(", ") || "—" }) },
                    { label: "Status", render: (row) => statusBadge(row.status) },
                  ],
                  run.tasks || [],
                )
              : h("p", { class: "muted", text: "No tasks." }),
          ),
        ),
      );
    } catch (error) {
      detailHost.appendChild(card({ title: "Run unavailable" }, jsonBlock({ error: errorMessage(error) })));
    }
  };

  const renderHistory = () => {
    clear(historyHost);
    if (!meshRuns.length) {
      historyHost.appendChild(h("p", { class: "muted", text: "No mesh runs recorded yet." }));
      return;
    }
    meshRuns.forEach((run) => {
      historyHost.appendChild(
        h(
          "button",
          {
            type: "button",
            class: `list-item${run.id === selectedId ? " active-item" : ""}`,
            onClick: () => {
              selectedId = run.id;
              renderHistory();
              renderDetail();
            },
          },
          h("span", { class: "list-item-main", style: { textAlign: "left" } }, h("span", { class: "list-item-title", text: run.name.replace(/^Mesh:\s*/, "") }), h("span", { class: "list-item-meta", text: `${run.status} · ${fmtTime(run.created_at)}` })),
          statusBadge(run.status),
        ),
      );
    });
  };

  renderHistory();
  container.appendChild(
    h(
      "div",
      { class: "split-2", style: { marginTop: "16px" } },
      detailHost,
      card({ title: "Mesh history", desc: `${meshRuns.length} run${meshRuns.length === 1 ? "" : "s"}` }, historyHost),
    ),
  );
  await renderDetail();
  void codeId;
  void select;
}
