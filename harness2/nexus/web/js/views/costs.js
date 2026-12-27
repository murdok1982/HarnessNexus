import { api } from "../api.js";
import {
  badge,
  btn,
  card,
  clear,
  emptyState,
  fmtNumber,
  fmtUsd,
  h,
  inlineNote,
  meter,
  statCard,
  table,
  viewHeader,
} from "../ui.js";

export async function render(container, ctx) {
  const [costs, metrics] = await Promise.all([api("/costs"), api("/metrics")]);
  clear(container);

  const totals = costs.totals || {};
  const budgetUsd = costs.budget_usd;
  const spent = totals.cost_usd ?? 0;
  const modelSpent = costs.model_spent_usd ?? 0;
  const ratio = budgetUsd ? Math.min(1, modelSpent / Number(budgetUsd)) : 0;

  container.appendChild(
    viewHeader({
      eyebrow: "Operations",
      title: "Cost Monitor",
      subtitle: "Local spend accounting from routed model calls, tool invocations, benchmarks and workflow executions against the workspace model budget.",
      actions: [btn("Refresh", { icon: "refresh", onClick: () => ctx.reload() })],
    }),
  );

  container.appendChild(
    h(
      "div",
      { class: "grid grid-4", style: { marginBottom: "16px" } },
      statCard("Total recorded cost", fmtUsd(spent), `${totals.runs ?? 0} executions`, "accent"),
      statCard("Model spend", fmtUsd(modelSpent), "Charged against budget", "telemetry"),
      statCard("Budget", budgetUsd === null || budgetUsd === undefined ? "Unbounded" : fmtUsd(budgetUsd), budgetUsd ? `${Math.round(ratio * 100)}% used` : "No cap configured", ratio >= 1 ? "danger" : ""),
      statCard("Remaining", costs.remaining_usd === null || costs.remaining_usd === undefined ? "∞" : fmtUsd(costs.remaining_usd), "Before calls are rejected", ratio >= 1 ? "danger" : "success"),
    ),
  );

  container.appendChild(
    h(
      "div",
      { class: "grid grid-3", style: { marginBottom: "16px" } },
      statCard("Tokens in", fmtNumber(totals.tokens_in ?? 0, 0), "Input tokens"),
      statCard("Tokens out", fmtNumber(totals.tokens_out ?? 0, 0), "Output tokens"),
      statCard("Avg latency", `${fmtNumber(totals.avg_latency_ms ?? 0, 1)} ms`, "Across all executions"),
    ),
  );

  if (budgetUsd !== null && budgetUsd !== undefined) {
    container.appendChild(
      h(
        "div",
        { class: "panel-inset stack-sm", style: { marginBottom: "16px" } },
        h("div", { class: "row-between" }, h("span", { class: "stat-label", text: "Model budget consumption" }), h("span", { class: "mono", text: `${fmtUsd(modelSpent)} / ${fmtUsd(budgetUsd)}` })),
        meter(ratio, 1, ratio >= 1 ? "danger" : ratio >= 0.8 ? "warning" : "success"),
        ratio >= 0.8 ? inlineNote(ratio >= 1 ? "Budget exhausted — routed model calls will be rejected with a policy error until the budget is raised." : "Budget is above 80% — consider raising the cap or lowering max_cost_usd.", "warning") : null,
      ),
    );
  }

  const byKind = costs.by_kind || [];
  const byAgent = costs.by_agent || [];
  const byDay = costs.by_day || [];

  container.appendChild(
    h(
      "div",
      { class: "grid grid-2", style: { marginBottom: "16px" } },
      card(
        { title: "Spend by execution kind", flush: true },
        byKind.length
          ? table(
              [
                { label: "Kind", render: (row) => badge(row.kind || "unknown", "telemetry") },
                { label: "Runs", render: (row) => h("span", { class: "mono", text: String(row.runs ?? 0) }) },
                { label: "Cost", render: (row) => h("span", { class: "mono", text: fmtUsd(row.cost ?? 0) }) },
                { label: "Tokens in", render: (row) => h("span", { class: "mono", text: fmtNumber(row.tin ?? 0, 0) }) },
                { label: "Tokens out", render: (row) => h("span", { class: "mono", text: fmtNumber(row.tout ?? 0, 0) }) },
              ],
              byKind,
            )
          : h("div", { style: { padding: "16px" } }, emptyState({ title: "No cost data", message: "Run a workflow, routed model call or benchmark to start accounting.", iconName: "costs" })),
      ),
      card(
        { title: "Spend by agent", flush: true },
        byAgent.length
          ? table(
              [
                { label: "Agent", render: (row) => h("span", { class: "mono", text: row.agent_id || "unassigned" }) },
                { label: "Runs", render: (row) => h("span", { class: "mono", text: String(row.runs ?? 0) }) },
                { label: "Cost", render: (row) => h("span", { class: "mono", text: fmtUsd(row.cost ?? 0) }) },
                { label: "Tokens", render: (row) => h("span", { class: "mono", text: `${fmtNumber(row.tin ?? 0, 0)} / ${fmtNumber(row.tout ?? 0, 0)}` }) },
              ],
              byAgent,
            )
          : h("div", { style: { padding: "16px" } }, h("p", { class: "muted", text: "No agent-attributed executions yet." })),
      ),
    ),
  );

  container.appendChild(
    card(
      { title: "Daily spend", desc: "Last 30 days with recorded executions.", flush: true },
      byDay.length
        ? table(
            [
              { label: "Day", render: (row) => h("span", { class: "mono", text: row.day }) },
              { label: "Runs", render: (row) => h("span", { class: "mono", text: String(row.runs ?? 0) }) },
              { label: "Cost", render: (row) => h("span", { class: "mono", text: fmtUsd(row.cost ?? 0) }) },
              {
                label: "Share",
                render: (row) => {
                  const max = Math.max(0.000001, ...byDay.map((d) => Number(d.cost) || 0));
                  return h("div", { style: { minWidth: "120px" } }, meter(Number(row.cost) || 0, max));
                },
              },
            ],
            byDay,
          )
        : h("div", { style: { padding: "16px" } }, h("p", { class: "muted", text: "No daily spend recorded." })),
    ),
  );

  // Metrics panel
  const metricRows = Object.entries(metrics || {});
  container.appendChild(
    h("div", { style: { marginTop: "16px" } },
      card(
        { title: "Service telemetry", desc: "Counters and gauges aggregated from the observability layer.", flush: true },
        metricRows.length
          ? table(
              [
                { label: "Metric", render: (row) => h("span", { class: "mono primary-cell", text: row[0] }) },
                { label: "Value", render: (row) => h("span", { class: "mono", text: typeof row[1] === "object" && row[1] !== null ? JSON.stringify(row[1]) : String(row[1]) }) },
              ],
              metricRows,
            )
          : h("div", { style: { padding: "16px" } }, h("p", { class: "muted", text: "No metrics recorded yet." })),
      ),
    ),
  );
}
