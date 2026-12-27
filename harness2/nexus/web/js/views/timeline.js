import { api, errorMessage } from "../api.js";
import {
  badge,
  btn,
  card,
  chartBars,
  clear,
  codeId,
  emptyState,
  fmtNumber,
  fmtTime,
  fmtUsd,
  h,
  jsonBlock,
  modal,
  select,
  statCard,
  statusBadge,
  table,
  tabs,
  toast,
  viewHeader,
} from "../ui.js";

export async function render(container, ctx) {
  const [timeline, executions, traces] = await Promise.all([
    api("/timeline?limit=200"),
    api("/executions?limit=100"),
    api("/traces?limit=200"),
  ]);
  clear(container);

  container.appendChild(
    viewHeader({
      eyebrow: "Operations",
      title: "Execution Timeline",
      subtitle: "Unified chronological stream of events, executions, trace spans and audit entries, plus per-execution trace inspection.",
      actions: [btn("Refresh", { icon: "refresh", onClick: () => ctx.reload() })],
    }),
  );

  let kindFilter = "all";
  const kinds = ["all", "event", "execution", "span", "audit"];
  const filterHost = h("div", { class: "row", style: { marginBottom: "12px" } });
  const timelineHost = h("div", { class: "timeline" });
  const renderTimeline = () => {
    clear(timelineHost);
    const items = kindFilter === "all" ? timeline : timeline.filter((item) => item.kind === kindFilter);
    if (!items.length) {
      timelineHost.appendChild(h("p", { class: "muted", text: "No timeline entries for this filter yet." }));
      return;
    }
    items.forEach((item) => {
      const tone = item.kind === "audit" ? (String(item.status || "").includes("denied") ? "tone-danger" : "tone-warning") : item.kind === "execution" ? "tone-accent" : "";
      const node = h(
        "div",
        { class: `timeline-item ${tone}`.trim() },
        h(
          "div",
          { class: "row-between" },
          h("div", { class: "row" }, badge(item.kind, item.kind === "execution" ? "accent" : item.kind === "audit" ? "warning" : "telemetry"), h("span", { class: "primary-cell", text: item.title || "—" })),
          h("span", { class: "mono muted", text: fmtTime(item.ts) }),
        ),
        h("div", { class: "row-between", style: { marginTop: "6px" } }, h("span", { class: "list-item-meta mono", text: `${item.id} · actor ${item.actor || "—"}` }), statusBadge(item.status || "ok")),
      );
      if (item.detail && Object.keys(item.detail).length) {
        const detailBtn = btn("Detail", {
          size: "sm",
          tone: "ghost",
          onClick: () => modal({ title: `${item.kind} · ${item.id}`, content: jsonBlock({ ...item, detail: item.detail }), actions: [{ label: "Close" }] }),
        });
        node.appendChild(h("div", { class: "row", style: { marginTop: "6px" } }, detailBtn));
      }
      timelineHost.appendChild(node);
    });
  };
  const renderFilters = () => {
    clear(filterHost);
    filterHost.appendChild(
      tabs(
        kinds.map((k) => ({ id: k, label: k === "all" ? `All (${timeline.length})` : `${k} (${timeline.filter((i) => i.kind === k).length})` })),
        kindFilter,
        (id) => {
          kindFilter = id;
          renderFilters();
          renderTimeline();
        },
      ),
    );
  };

  container.appendChild(
    h(
      "div",
      { class: "grid grid-4", style: { marginBottom: "16px" } },
      statCard("Timeline entries", timeline.length, "Events + executions + spans + audits", "accent"),
      statCard("Executions", executions.length, "Workflows, models, tools"),
      statCard("Spans", traces.length, "Distributed trace records", "telemetry"),
      statCard("Failed executions", executions.filter((e) => e.status === "failed").length, "Needs attention", executions.some((e) => e.status === "failed") ? "danger" : ""),
    ),
  );

  container.appendChild(h("div", { class: "split-2" },
    card({ title: "Unified timeline", desc: "Newest first. Click Detail on any entry for the full payload (secrets already redacted at write time)." }, filterHost, timelineHost),
    card({ title: "Execution inspector", desc: "Select an execution to open its trace and span tree." }, (() => {
      const host = h("div", { class: "stack-sm" });
      if (!executions.length) {
        host.appendChild(emptyState({ title: "No executions yet", message: "Run a workflow, model route or benchmark to generate traced executions.", iconName: "timeline" }));
        return host;
      }
      const top = executions.slice(0, 40);
      top.forEach((exe) => {
        host.appendChild(
          h(
            "button",
            {
              type: "button",
              class: "list-item",
              onClick: async () => {
                try {
                  const detail = await api(`/executions/${exe.id}`);
                  const execution = detail.execution || exe;
                  modal({
                    title: `Execution ${exe.id}`,
                    content: h(
                      "div",
                      { class: "stack" },
                      h("div", { class: "row" }, statusBadge(execution.status || "unknown"), badge(execution.kind || "execution", "telemetry"), badge(fmtUsd(execution.cost_usd ?? 0), "accent"), badge(`${fmtNumber(execution.latency_ms ?? 0, 1)} ms`, "telemetry")),
                      h("p", { class: "card-desc", text: execution.objective || "No objective recorded." }),
                      h("div", { class: "grid grid-3" }, statCard("Tokens in", execution.tokens_in ?? 0), statCard("Tokens out", execution.tokens_out ?? 0), statCard("Spans", (detail.spans || []).length)),
                      (detail.spans || []).length
                        ? table(
                            [
                              { label: "Span", render: (row) => h("span", { class: "primary-cell", text: row.name }) },
                              { label: "Kind", render: (row) => badge(row.kind || "span", "telemetry") },
                              { label: "Status", render: (row) => statusBadge(row.status || "ok") },
                              { label: "Started", render: (row) => h("span", { class: "mono muted", text: fmtTime(row.start_ts) }) },
                              { label: "Duration", render: (row) => h("span", { class: "mono", text: row.end_ts ? `${fmtNumber(row.duration_ms ?? 0, 1)} ms` : "open" }) },
                            ],
                            detail.spans || [],
                          )
                        : h("p", { class: "muted", text: "No spans recorded for this execution." }),
                      h("p", { class: "card-title", text: "Input / output" }),
                      jsonBlock({ input: execution.input || {}, output: execution.output || {}, error: execution.error || "" }),
                    ),
                    actions: [{ label: "Close" }],
                  });
                } catch (error) {
                  toast(errorMessage(error), "danger");
                }
              },
            },
            h("span", { class: "list-item-main", style: { textAlign: "left" } }, h("span", { class: "list-item-title", text: exe.objective || exe.kind || exe.id }), h("span", { class: "list-item-meta", text: `${exe.id} · ${fmtTime(exe.created_at)}` })),
            statusBadge(exe.status || "unknown"),
          ),
        );
      });
      return host;
    })()),
  ));

  // Trace list and duration chart
  const durations = executions.slice(0, 30).map((e) => Number(e.latency_ms) || 0).reverse();
  if (durations.length) {
    container.appendChild(
      h("div", { style: { marginTop: "16px" } },
        card({ title: "Recent execution latency", desc: "Latency in milliseconds for up to 30 most recent executions (oldest → newest).", class: "stack-sm" }, chartBars(durations, Math.max(1, ...durations))),
      ),
    );
  }
  const traceList = traces.slice(0, 30);
  container.appendChild(
    h("div", { style: { marginTop: "16px" } },
      card(
        { title: "Recent trace spans", desc: "OpenTelemetry-style spans persisted locally and queryable by trace_id.", flush: true },
        traceList.length
          ? table(
              [
                { label: "Span", render: (row) => h("span", { class: "primary-cell", text: row.name }) },
                { label: "Trace", render: (row) => codeId(row.trace_id) },
                { label: "Kind", render: (row) => badge(row.kind || "span", "telemetry") },
                { label: "Status", render: (row) => statusBadge(row.status || "ok") },
                { label: "Start", render: (row) => h("span", { class: "mono muted", text: fmtTime(row.start_ts) }) },
              ],
              traceList,
            )
          : h("div", { style: { padding: "16px" } }, h("p", { class: "muted", text: "No trace spans yet." })),
      ),
    ),
  );

  renderFilters();
  renderTimeline();
  void select;
}
