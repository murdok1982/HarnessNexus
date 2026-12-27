import { api } from "../api.js";
import {
  badge,
  btn,
  card,
  chartBars,
  clear,
  codeId,
  emptyState,
  fmtNumber,
  fmtPct,
  fmtTime,
  fmtUsd,
  h,
  inlineNote,
  statCard,
  statusBadge,
  table,
  tagList,
  toast,
  viewHeader,
} from "../ui.js";

export async function render(container, ctx) {
  const data = await api("/dashboard");
  clear(container);
  const ws = data.workspace;
  const counts = data.counts || {};
  const security = data.security || {};
  const exec = data.executions || { total: 0, by_status: {} };

  const actions = [
    btn("Run Forge", { tone: "primary", icon: "play", onClick: () => ctx.navigate("evolution") }),
    btn("Refresh", { icon: "refresh", onClick: () => ctx.reload() }),
  ];

  container.appendChild(
    viewHeader({
      eyebrow: "Mission Control",
      title: `${ws.name}`,
      subtitle: "Live pulse of agents, evolution experiments, benchmarks, security posture and runtime cost.",
      actions,
    }),
  );

  const auditOk = Boolean(security.audit_ok);
  container.appendChild(
    h(
      "section",
      { class: "mission-banner stack-sm" },
      h("div", { class: "row-between" }, h("p", { class: "eyebrow", text: `${ws.classification || "internal"} workspace · role ${ctx.state.role || ws.role || "member"}` }), badge(auditOk ? "Audit chain verified" : "Audit chain attention", auditOk ? "success" : "danger")),
      h("h2", { text: "Engineering loop is online." }),
      h("p", { text: `Audit ledger head ${security.audit_head ? security.audit_head.slice(0, 16) + "…" : "not initialized"} with ${security.audit_entries ?? 0} chained entries. Pending HIGH-risk approvals: ${security.pending_approvals ?? 0}.` }),
    ),
  );

  const stats = h(
    "div",
    { class: "grid grid-4", style: { marginTop: "16px" } },
    statCard("Agents", counts.agents ?? 0, "Versioned harnesses"),
    statCard("Experiments", counts.experiments ?? 0, "Forge runs recorded", "accent"),
    statCard("Benchmark runs", counts.benchmark_runs ?? 0, "Independent evaluator"),
    statCard("Memory entries", counts.memories ?? 0, "5 memory kinds", "telemetry"),
    statCard("Tools", counts.tools ?? 0, "Capabilities & plugins"),
    statCard("Workflows", counts.workflows ?? 0, "Mesh & custom DAGs"),
    statCard("Open blocking findings", counts.open_blocking_findings ?? security.open_blocking ?? 0, "HIGH + CRITICAL", (counts.open_blocking_findings ?? 0) > 0 ? "danger" : "success"),
    statCard("Pending approvals", counts.pending_approvals ?? 0, "External human decisions", (counts.pending_approvals ?? 0) > 0 ? "warning" : ""),
  );
  container.appendChild(stats);

  const left = h("div", { class: "stack" });
  const right = h("div", { class: "stack" });

  // Cost + execution telemetry
  const cost = data.cost || {};
  const budget = data.model_budget || {};
  const statusRows = Object.entries(exec.by_status || {});
  left.appendChild(
    card(
      { title: "Spend & execution pulse", desc: "Runtime cost captured from routed model calls and executions." },
      h(
        "div",
        { class: "grid grid-2" },
        h(
          "div",
          { class: "panel-inset stack-sm" },
          h("span", { class: "stat-label", text: "Total recorded cost" }),
          h("span", { class: "stat-value mono", text: fmtUsd(cost.total_cost_usd ?? 0) }),
          h("span", { class: "stat-sub", text: `${cost.executions ?? 0} executions · ${fmtNumber(cost.tokens_in ?? 0, 0)} in / ${fmtNumber(cost.tokens_out ?? 0, 0)} out tokens` }),
          h("div", { class: "row" }, btn("Open Cost Monitor", { size: "sm", onClick: () => ctx.navigate("costs") })),
        ),
        h(
          "div",
          { class: "panel-inset stack-sm" },
          h("span", { class: "stat-label", text: "Model budget" }),
          h("span", { class: "stat-value mono", text: budget.budget_usd === null || budget.budget_usd === undefined ? "Unbounded" : fmtUsd(budget.budget_usd) }),
          h("span", { class: "stat-sub", text: `Spent ${fmtUsd(budget.spent_usd ?? 0)}${budget.remaining_usd === null ? "" : ` · remaining ${fmtUsd(budget.remaining_usd)}`}` }),
          h("div", { class: "row" }, btn("Configure router", { size: "sm", onClick: () => ctx.navigate("models") })),
        ),
      ),
      h("hr", { class: "divider" }),
      h("p", { class: "card-desc", text: "Executions by status" }),
      statusRows.length
        ? h(
            "div",
            { class: "stack-sm" },
            ...statusRows.map(([status, count]) => h("div", { class: "row-between" }, h("span", { class: "row" }, statusBadge(status), h("span", { class: "muted", text: `${count} run${count === 1 ? "" : "s"}` })), h("span", { class: "mono", text: fmtPct(exec.total ? count / exec.total : 0) }))),
          )
        : h("p", { class: "muted", text: "No executions recorded yet." }),
    ),
  );

  // Recent agents
  const agents = data.recent_agents || [];
  left.appendChild(
    card(
      { title: "Recent agents", desc: "Latest harness versions in this workspace.", actions: [btn("Agent Factory", { size: "sm", onClick: () => ctx.navigate("agents") })] },
      agents.length
        ? h(
            "div",
            { class: "list" },
            ...agents.map((agent) =>
              h(
                "div",
                { class: "list-item" },
                h(
                  "div",
                  { class: "list-item-main" },
                  h("div", { class: "list-item-title", text: agent.name }),
                  h("div", { class: "list-item-meta", text: `${agent.template} · v${agent.current_version} · updated ${fmtTime(agent.updated_at)}` }),
                ),
                h("div", { class: "row" }, badge(`v${agent.current_version}`, "telemetry"), btn("Open", { size: "sm", onClick: () => ctx.navigate("explorer") })),
              ),
            ),
          )
        : emptyState({
            title: "No agents yet",
            message: "Create your first agent from a validated template, then evolve it with Recursive Forge.",
            ctaLabel: "Create agent",
            iconName: "factory",
            onCta: () => ctx.navigate("agents"),
          }),
    ),
  );

  // Recent experiments
  const experiments = data.recent_experiments || [];
  left.appendChild(
    card(
      { title: "Recent evolution experiments", desc: "Independent evaluator, security constraint and Pareto selection.", actions: [btn("Evolution Lab", { size: "sm", onClick: () => ctx.navigate("evolution") })] },
      experiments.length
        ? h(
            "div",
            { class: "list" },
            ...experiments.map((exp) =>
              h(
                "div",
                { class: "list-item" },
                h(
                  "div",
                  { class: "list-item-main" },
                  h("div", { class: "list-item-title", text: exp.name || exp.id }),
                  h("div", { class: "list-item-meta", text: `${exp.mode} · k=${exp.k} · seed ${exp.seed} · ${fmtTime(exp.created_at)}` }),
                ),
                h("div", { class: "row" }, exp.security_passed === false ? badge("security rejected", "danger") : badge("evaluated", "success"), statusBadge(exp.status)),
              ),
            ),
          )
        : emptyState({
            title: "No experiments yet",
            message: "Launch a controlled mutation run; candidates are evaluated by a separate component.",
            ctaLabel: "Open Evolution Lab",
            iconName: "evolution",
            onCta: () => ctx.navigate("evolution"),
          }),
    ),
  );

  // Security & governance
  right.appendChild(
    card(
      { title: "Security posture", actions: [btn("Security Center", { size: "sm", onClick: () => ctx.navigate("security") })] },
      h(
        "div",
        { class: "stack-sm" },
        h("div", { class: "row-between" }, h("span", { class: "muted", text: "Audit chain" }), auditOk ? badge("verified", "success") : badge("attention", "danger")),
        h("div", { class: "row-between" }, h("span", { class: "muted", text: "Open blocking findings" }), badge(String(security.open_blocking ?? 0), (security.open_blocking ?? 0) > 0 ? "danger" : "success")),
        h("div", { class: "row-between" }, h("span", { class: "muted", text: "Pending approvals" }), badge(String(security.pending_approvals ?? 0), (security.pending_approvals ?? 0) > 0 ? "warning" : "" )),
        h("div", { class: "row-between" }, h("span", { class: "muted", text: "Secrets stored (encrypted)" }), badge(String(counts.secrets ?? 0), "telemetry")),
        h("div", { class: "row-between" }, h("span", { class: "muted", text: "Agents self-authorize" }), badge("never", "danger")),
        h("div", { class: "row-between" }, h("span", { class: "muted", text: "WorkBuddy-Bench" }), badge(security.workbuddy_allowed ? "opt-in enabled" : "disabled by default", security.workbuddy_allowed ? "warning" : "success")),
      ),
    ),
  );

  // Metrics
  const metrics = data.metrics || {};
  const metricKeys = Object.keys(metrics).slice(0, 6);
  right.appendChild(
    card(
      { title: "Telemetry counters", desc: "Aggregated metrics emitted by services." },
      metricKeys.length
        ? h(
            "div",
            { class: "stack-sm" },
            ...metricKeys.map((key) => {
              const value = metrics[key];
              const numeric = typeof value === "number" ? value : value && typeof value === "object" ? Number(value.sum ?? value.value ?? value.count ?? 0) : Number(value) || 0;
              return h("div", { class: "row-between" }, h("span", { class: "mono muted", text: key }), h("span", { class: "mono", text: fmtNumber(numeric, 0) }));
            }),
          )
        : h("p", { class: "muted", text: "No metrics recorded yet. Run a workflow or benchmark to populate telemetry." }),
    ),
  );

  // Recent workflows
  const workflows = data.recent_workflows || [];
  right.appendChild(
    card(
      { title: "Recent workflows", actions: [btn("Mesh", { size: "sm", onClick: () => ctx.navigate("mesh") })] },
      workflows.length
        ? h(
            "div",
            { class: "list" },
            ...workflows.map((wf) =>
              h(
                "div",
                { class: "list-item" },
                h("div", { class: "list-item-main" }, h("div", { class: "list-item-title", text: wf.name }), h("div", { class: "list-item-meta", text: `${codeId(wf.id)} · ${fmtTime(wf.created_at)}` })),
                statusBadge(wf.status),
              ),
            ),
          )
        : h("p", { class: "muted", text: "No workflows yet." }),
    ),
  );

  // Recent events
  const events = data.recent_events || [];
  right.appendChild(
    card(
      { title: "Event bus stream", desc: "Latest persisted events.", actions: [btn("Audit", { size: "sm", onClick: () => ctx.navigate("audit") })] },
      events.length
        ? h(
            "div",
            { class: "timeline" },
            ...events.slice(0, 8).map((event) =>
              h(
                "div",
                { class: "timeline-item" },
                h("div", { class: "row-between" }, h("span", { class: "primary-cell", text: event.type }), h("span", { class: "mono muted", text: fmtTime(event.ts) })),
                h("div", { class: "list-item-meta", text: `actor ${event.actor}` }),
              ),
            ),
          )
        : h("p", { class: "muted", text: "No events recorded yet." }),
    ),
  );

  container.appendChild(h("div", { class: "split-2", style: { marginTop: "16px" } }, left, right));

  if (exec.total > 0) {
    const byStatus = Object.values(exec.by_status || {}).map(Number);
    container.appendChild(
      card(
        { title: "Execution volume distribution", desc: "Each bar represents one status bucket.", class: "stack-sm" },
        chartBars(byStatus),
      ),
    );
  }

  void tagList;
  void table;
  void toast;
  void inlineNote;
}
