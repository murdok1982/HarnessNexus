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
  fmtPct,
  fmtTime,
  formError,
  h,
  input,
  jsonBlock,
  modal,
  select,
  showFormError,
  statCard,
  statusBadge,
  table,
  toast,
  viewHeader,
} from "../ui.js";

function MetricBar({ label, value, max = 1, tone = "" }) {
  const ratio = max > 0 ? Math.max(0, Math.min(1, Number(value) / max)) : 0;
  return h(
    "div",
    { class: "meter-row" },
    h("span", { class: "meter-label", text: label }),
    h("div", { class: `meter ${tone}`.trim() }, h("span", { style: { "--meter-value": ratio.toFixed(4) } })),
    h("span", { class: "meter-value", text: `${Math.round(ratio * 100)}%` }),
  );
}

export async function render(container, ctx) {
  const agents = await api("/agents?limit=200&include_archived=false");
  const [benchmarks, runs, workbuddy] = await Promise.all([
    api("/benchmarks"),
    api("/benchmarks/runs?limit=50"),
    api("/workbuddy/status"),
  ]);
  clear(container);

  container.appendChild(
    viewHeader({
      eyebrow: "Build",
      title: "Benchmark Center",
      subtitle: "Deterministic, seeded local benchmark suites scored by the independent evaluator. Compare runs with tolerance and download JSON + Markdown reports.",
      actions: [btn("Refresh", { icon: "refresh", onClick: () => ctx.reload() })],
    }),
  );

  container.appendChild(
    h(
      "div",
      { class: "grid grid-4", style: { marginBottom: "16px" } },
      statCard("Suites", benchmarks.length, "Built-in + custom", "accent"),
      statCard("Runs", runs.length, "Seeded & reproducible"),
      statCard("Agents available", agents.length, "Baseline targets", "telemetry"),
      statCard("WorkBuddy-Bench", workbuddy.allowed ? "opt-in" : "disabled", "Restricted dataset · never bundled", workbuddy.allowed ? "warning" : "success"),
    ),
  );

  if (!agents.length) {
    container.appendChild(
      emptyState({
        title: "No agents to benchmark",
        message: "Create an agent first, then run a deterministic benchmark and compare it against future mutants.",
        ctaLabel: "Open Agent Factory",
        iconName: "factory",
        onCta: () => ctx.navigate("agents"),
      }),
    );
    return;
  }

  // Run form
  const agentSelect = select(agents.map((a) => [a.id, `${a.name} · v${a.current_version}`]));
  const benchmarkSelect = select(benchmarks.map((b) => [b.id, `${b.name} · ${b.id}`]));
  const seedInput = input({ type: "number", min: "0", value: "42" });
  const runError = formError();
  const runBtn = btn("Run benchmark", { tone: "primary", icon: "play" });
  const runForm = h(
    "form",
    { class: "stack" },
    h("div", { class: "form-grid" }, field("Agent", agentSelect), field("Benchmark suite", benchmarkSelect), field("Seed", seedInput, "Same seed + same agent version = identical metrics.")),
    runError,
    h("div", { class: "row-between" }, h("span", { class: "muted", text: "Scored by harness-nexus.independent.v1 — separate from the mutation engine." }), runBtn),
  );
  runForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    showFormError(runError, "");
    runBtn.disabled = true;
    try {
      const run = await api("/benchmarks/runs", {
        method: "POST",
        body: { agent_id: agentSelect.value, benchmark_id: benchmarkSelect.value, seed: Number(seedInput.value) || 0 },
      });
      toast(`Run ${run.id} scored · quality ${fmtNumber(run.metrics?.quality ?? 0, 3)}`, "success");
      ctx.reload();
    } catch (error) {
      showFormError(runError, errorMessage(error) + (error.fields ? ` (${Object.entries(error.fields).map(([k, v]) => `${k}: ${v}`).join(", ")})` : ""));
      runBtn.disabled = false;
    }
  });

  const workbuddyBtn = btn("Request WorkBuddy-Bench", {
    tone: "warning",
    size: "sm",
    onClick: async () => {
      try {
        await api("/benchmarks/workbuddy", { method: "POST", body: {} });
      } catch (error) {
        toast(errorMessage(error), "warning");
      }
    },
  });

  container.appendChild(
    h(
      "div",
      { class: "grid grid-2", style: { marginBottom: "16px" } },
      card({ title: "Run a benchmark", desc: "Covers quality, security, robustness and coverage under fixed seeds." }, runForm),
      card(
        { title: "WorkBuddy-Bench", desc: "EU territorial dataset restriction. Assets are not bundled or enabled unless explicitly opted in.", actions: [badge(workbuddy.allowed ? "opt-in" : "blocked by default", workbuddy.allowed ? "warning" : "success")] },
        h(
          "div",
          { class: "stack-sm" },
          h("div", { class: "panel-inset stack-sm" }, h("strong", { text: workbuddy.component?.name || "WorkBuddy-Bench" }), h("span", { class: "muted", text: workbuddy.component?.license || "Restricted license — see THIRD_PARTY_NOTICES.md" })),
          h("div", { class: "row" }, h(workbuddyBtn)),
          h("p", { class: "muted", text: workbuddy.allowed ? "Opt-in env var is set; benchmark assets still must be installed separately upstream." : "Enable only by setting HARNESS_NEXUS_ALLOW_WORKBUDDY=1 and installing the dataset upstream. Local benchmarks continue unaffected." }),
        ),
      ),
    ),
  );

  // Compare form
  if (runs.length >= 2) {
    const baseSelect = select(runs.map((r) => [r.id, `${r.id} · ${r.benchmark_id} · q ${fmtNumber(r.metrics?.quality ?? 0, 3)}`]));
    const candSelect = select(runs.map((r) => [r.id, `${r.id} · ${r.benchmark_id} · q ${fmtNumber(r.metrics?.quality ?? 0, 3)}`]));
    baseSelect.value = runs[1].id;
    candSelect.value = runs[0].id;
    const toleranceInput = input({ type: "number", min: "0", max: "1", step: "0.001", value: "0.01" });
    const compareHost = h("div", { class: "stack-sm" });
    const compareForm = h(
      "form",
      { class: "stack" },
      h("div", { class: "form-grid" }, field("Baseline run", baseSelect), field("Candidate run", candSelect), field("Regression tolerance", toleranceInput)),
      h("div", { class: "row-end" }, btn("Compare runs", { tone: "primary", icon: "search", type: "submit" })),
      compareHost,
    );
    compareForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      clear(compareHost);
      if (baseSelect.value === candSelect.value) {
        compareHost.appendChild(h("div", { class: "form-error", text: "Select two different runs." }));
        return;
      }
      try {
        const result = await api("/benchmarks/compare", {
          method: "POST",
          body: { baseline_run_id: baseSelect.value, candidate_run_id: candSelect.value, tolerance: Number(toleranceInput.value) || 0.01 },
        });
        const regression = Boolean(result.regression_detected || (result.regressions && result.regressions.length));
        compareHost.appendChild(
          h(
            "div",
            { class: `inline-note ${regression ? "danger" : ""}`.trim() },
            regression ? `Regression detected: ${(result.regressions || []).join(", ") || JSON.stringify(result.deltas || result.delta || {})}` : `No regression beyond tolerance. Delta: ${JSON.stringify(result.deltas || result.delta || {}, null, 0).slice(0, 220)}`,
          ),
        );
        const reportText = result.report_md || "";
        if (reportText) {
          modal({
            title: "Benchmark comparison report",
            content: h("div", { class: "stack" }, jsonBlock(result), h("pre", { class: "code-block", text: reportText })),
            actions: [{ label: "Close" }],
          });
        }
      } catch (error) {
        compareHost.appendChild(h("div", { class: "form-error", text: errorMessage(error) }));
      }
    });
    container.appendChild(card({ title: "Compare two runs", desc: "Detect metric regressions beyond an explicit tolerance." }, compareForm));
  }

  // Runs table
  const runsCard = card(
    { title: "Benchmark runs", desc: `${runs.length} recorded run${runs.length === 1 ? "" : "s"}`, flush: true },
  );
  if (!runs.length) {
    runsCard.appendChild(
      h(
        "div",
        { style: { padding: "16px" } },
        emptyState({
          title: "No benchmark runs yet",
          message: "Run your first deterministic benchmark above to create a reproducible baseline.",
          iconName: "benchmark",
        }),
      ),
    );
  } else {
    runsCard.appendChild(
      table(
        [
          { label: "Run", render: (row) => h("div", null, codeId(row.id), h("div", { class: "list-item-meta", text: `${row.benchmark_id} · seed ${row.seed} · agent v${row.agent_version ?? "?"}` })) },
          { label: "Quality", render: (row) => h("span", { class: "mono", text: fmtNumber(row.metrics?.quality ?? 0, 3) }) },
          { label: "Security", render: (row) => h("span", { class: "mono", text: fmtNumber(row.metrics?.security ?? 0, 3) }) },
          { label: "Robustness", render: (row) => h("span", { class: "mono", text: fmtNumber(row.metrics?.robustness ?? 0, 3) }) },
          { label: "Coverage", render: (row) => h("span", { class: "mono", text: fmtPct(row.metrics?.coverage ?? 0) }) },
          { label: "Status", render: (row) => statusBadge(row.status || "completed") },
          { label: "When", render: (row) => h("span", { class: "mono muted", text: fmtTime(row.created_at) }) },
          {
            label: "Report",
            render: (row) =>
              btn("Open report", {
                size: "sm",
                onClick: async () => {
                  try {
                    const detail = await api(`/benchmarks/runs/${row.id}`);
                    const report = detail.report || {};
                    modal({
                      title: `Benchmark report · ${row.id}`,
                      content: h(
                        "div",
                        { class: "stack" },
                        h("div", { class: "panel-inset stack-sm" },
                          MetricBar({ label: "Quality", value: row.metrics?.quality ?? 0 }),
                          MetricBar({ label: "Security", value: row.metrics?.security ?? 0 }),
                          MetricBar({ label: "Robustness", value: row.metrics?.robustness ?? 0 }),
                          MetricBar({ label: "Coverage", value: row.metrics?.coverage ?? 0 }),
                        ),
                        jsonBlock({ metrics: detail.run.metrics, constraints: report.json?.constraints, evidence: report.json?.evidence }),
                        report.markdown ? h("pre", { class: "code-block", text: report.markdown }) : null,
                      ),
                      actions: [
                        {
                          label: "Download Markdown",
                          icon: "download",
                          onClick: () => {
                            const blob = new Blob([report.markdown || ""], { type: "text/markdown" });
                            const url = URL.createObjectURL(blob);
                            const a = h("a", { href: url, download: `${row.id}.md` });
                            document.body.appendChild(a);
                            a.click();
                            a.remove();
                            URL.revokeObjectURL(url);
                          },
                        },
                        { label: "Close" },
                      ],
                    });
                  } catch (error) {
                    toast(errorMessage(error), "danger");
                  }
                },
              }),
          },
        ],
        runs,
      ),
    );
  }
  container.appendChild(h("div", { style: { marginTop: "16px" } }, runsCard));

  // Suites overview
  container.appendChild(
    card(
      { title: "Available suites", desc: "Built-in benchmarks are seeded and scored locally without network access." },
      h(
        "div",
        { class: "grid grid-3" },
        benchmarks.map((b) => h("div", { class: "panel-inset stack-sm" }, h("div", { class: "row-between" }, h("strong", { text: b.name }), badge(b.id.startsWith("bench_") ? "seeded" : "local", "accent")), h("span", { class: "mono muted", text: b.id }), h("span", { class: "muted", text: b.description || "Local deterministic benchmark suite." }), h("span", { class: "muted", text: `${Object.keys(b.suite || {}).length} suite key(s): ${Object.keys(b.suite || {}).slice(0, 6).join(", ")}` }))),
      ),
    ),
  );

  void statusBadge;
}
