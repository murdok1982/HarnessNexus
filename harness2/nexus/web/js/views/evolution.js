import { api, errorMessage } from "../api.js";
import {
  badge,
  btn,
  card,
  clear,
  codeId,
  confirmDialog,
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
  textarea,
  toast,
  viewHeader,
} from "../ui.js";

function rememberAgent(id) {
  try {
    window.sessionStorage.setItem("nexus_agent", id);
  } catch (_err) {
    // Optional.
  }
}

function memoryAgent() {
  try {
    return window.sessionStorage.getItem("nexus_agent") || "";
  } catch (_err) {
    return "";
  }
}

function parseMetrics(candidate) {
  const m = candidate.metrics || {};
  return {
    quality: Number(m.quality ?? 0),
    security: Number(m.security ?? 0),
    robustness: Number(m.robustness ?? 0),
    coverage: Number(m.coverage ?? 0),
    cost: Number(m.cost_usd ?? 0),
    latency: Number(m.latency_ms ?? 0),
    securityOk: Boolean(m.security_ok),
  };
}

function metricCell(label, value, formatter = fmtNumber) {
  return h("div", { class: "row-between" }, h("span", { class: "muted", text: label }), h("span", { class: "mono", text: formatter(value) }));
}

export async function render(container, ctx) {
  const agents = await api("/agents?limit=200&include_archived=false");
  clear(container);
  container.appendChild(
    viewHeader({
      eyebrow: "Build",
      title: "Evolution Lab",
      subtitle: "Recursive Forge mutates candidates and hands them to an independent evaluator with a mandatory security constraint, Pareto selection and holdout checks.",
      actions: [btn("Refresh", { icon: "refresh", onClick: () => ctx.reload() })],
    }),
  );
  if (!agents.length) {
    container.appendChild(
      emptyState({
        title: "No agents to evolve",
        message: "Create an agent first; Recursive Forge needs a versioned baseline to mutate.",
        ctaLabel: "Create agent",
        iconName: "evolution",
        onCta: () => ctx.navigate("agents"),
      }),
    );
    return;
  }

  let experiments = await api("/experiments?limit=50");
  let selectedExperimentId = experiments[0] ? experiments[0].id : "";
  const host = h("div", { class: "stack" });

  const agentSelect = select(agents.map((a) => [a.id, `${a.name} · v${a.current_version}`]), { "aria-label": "Baseline agent" });
  const remembered = memoryAgent();
  if (remembered && agents.some((a) => a.id === remembered)) agentSelect.value = remembered;
  const nameInput = input({ value: `forge-${new Date().toISOString().slice(0, 10)}`, maxlength: 100, "aria-label": "Experiment name" });
  const modeSelect = select([["parallel", "Parallel"], ["sequential", "Sequential"]], { "aria-label": "Search mode" });
  const kInput = input({ type: "number", min: "1", max: "8", value: "2", "aria-label": "Candidates per generation" });
  const genInput = input({ type: "number", min: "1", max: "6", value: "1", "aria-label": "Generations" });
  const seedInput = input({ type: "number", min: "0", value: "7", "aria-label": "Seed" });
  const constraintsInput = textarea("", { placeholder: 'Optional constraints JSON, e.g. {"min_quality": 0.5, "max_cost_usd": 2}', spellcheck: "false" });
  const runError = formError();
  const submit = btn("Run experiment", { tone: "primary", icon: "play" });

  const runForm = h(
    "form",
    { class: "stack" },
    h(
      "div",
      { class: "form-grid" },
      field("Baseline agent", agentSelect),
      field("Experiment name", nameInput),
      field("Search mode", modeSelect, "Parallel evaluates a generation together; sequential updates the pool per candidate."),
      field("Candidates (k)", kInput, "Bounded by server FORGE_MAX_K."),
      field("Generations", genInput),
      field("Seed", seedInput, "Same seed yields a reproducible experiment."),
      field("Constraints JSON", constraintsInput, "Optional overrides; security constraint is always mandatory.", "span-full"),
    ),
    runError,
    h("div", { class: "row-end" }, submit),
  );
  runForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    showFormError(runError, "");
    let constraints;
    if (constraintsInput.value.trim()) {
      try {
        constraints = JSON.parse(constraintsInput.value);
      } catch (_err) {
        showFormError(runError, "Constraints must be valid JSON.");
        return;
      }
    }
    submit.disabled = true;
    submit.querySelector("span").textContent = "Evolving candidates…";
    try {
      const experiment = await api("/experiments", {
        method: "POST",
        body: {
          agent_id: agentSelect.value,
          name: nameInput.value.trim() || "forge-experiment",
          mode: modeSelect.value,
          k: Number(kInput.value),
          generations: Number(genInput.value),
          seed: Number(seedInput.value),
          constraints,
        },
      });
      rememberAgent(agentSelect.value);
      selectedExperimentId = experiment.id;
      toast(`Experiment complete · ${experiment.result?.improved ? "improved" : "no improvement"} (Pareto ${experiment.result?.pareto_front?.join(", ") || "baseline"})`, "success");
      ctx.reload();
    } catch (error) {
      showFormError(runError, errorMessage(error) + (error.fields ? ` (${Object.entries(error.fields).map(([k, v]) => `${k}: ${v}`).join(", ")})` : ""));
      submit.disabled = false;
      submit.querySelector("span").textContent = "Run experiment";
    }
  });
  container.appendChild(card({ title: "Launch Recursive Forge", desc: "The proposer mutates harness/config; a separate evaluator scores results and enforces security." }, runForm));

  const renderDetail = async () => {
    clear(host);
    if (!selectedExperimentId) {
      host.appendChild(
        emptyState({
          title: "No experiments yet",
          message: "Run your first Recursive Forge experiment to populate candidates, Pareto fronts and evidence.",
          ctaLabel: "Focus run form",
          iconName: "evolution",
          onCta: () => agentSelect.focus(),
        }),
      );
      return;
    }
    let experiment;
    try {
      experiment = await api(`/experiments/${selectedExperimentId}`);
    } catch (error) {
      host.appendChild(card({ title: "Experiment unavailable" }, jsonBlock({ error: errorMessage(error) })));
      return;
    }
    const result = experiment.result || {};
    const candidates = experiment.candidates || [];
    const baseline = candidates.find((c) => c.label === "baseline");
    const baseM = parseMetrics(baseline || {});

    host.appendChild(
      card(
        {
          title: experiment.name,
          desc: `${experiment.mode} search · k=${experiment.k} · ${experiment.generations} generation(s) · seed ${experiment.seed} · ${fmtTime(experiment.created_at)}`,
          actions: [statusBadge(experiment.improved === true || result.improved ? "improved" : experiment.status), badge(result.improved ? "improved" : "no gain", result.improved ? "success" : "warning")],
        },
        h(
          "div",
          { class: "grid grid-4" },
          statCard("Baseline score", fmtNumber(result.baseline_score ?? 0, 4), "Weighted objective"),
          statCard("Best score", fmtNumber(result.best_score ?? 0, 4), `Best: ${result.best_label || "baseline"}`, "accent"),
          statCard("Pareto front", (result.pareto_front || []).length, (result.pareto_front || []).join(", ") || "none", "telemetry"),
          statCard("Candidates", candidates.length, `${result.eligible_count ?? 0} eligible · ${result.spurious_count ?? 0} spurious`),
        ),
        h(
          "div",
          { class: "row", style: { marginTop: "12px" } },
          h("span", { class: "muted", text: `Baseline quality ${fmtPct(baseM.quality)} · security ${fmtPct(baseM.security)} · robustness ${fmtPct(baseM.robustness)} · coverage ${fmtPct(baseM.coverage)} · cost $${baseM.cost.toFixed(4)} · latency ${fmtNumber(baseM.latency, 1)} ms` }),
        ),
        h(
          "div",
          { class: "row", style: { marginTop: "12px" } },
          btn("Rollback promoted version", {
            icon: "refresh",
            onClick: async () => {
              const ok = await confirmDialog({ title: "Rollback experiment promotion", message: "Restore the agent's pre-promotion version and record the rollback in the audit ledger?", confirmLabel: "Rollback" });
              if (!ok) return;
              try {
                await api(`/experiments/${experiment.id}/rollback`, { method: "POST", body: { reason: "Evolution Lab rollback" } });
                toast("Promotion rolled back", "success");
                ctx.reload();
              } catch (error) {
                toast(errorMessage(error), "danger");
              }
            },
          }),
        ),
      ),
    );

    const candidateRows = candidates.map((candidate) => {
      const m = parseMetrics(candidate);
      return { ...candidate, _m: m };
    });
    host.appendChild(
      card(
        { title: "Candidate evaluation", desc: "Independent evaluator scores; security and spurious checks constrain eligibility.", flush: true, actions: [] },
        table(
          [
            { label: "Candidate", render: (row) => h("div", null, h("span", { class: "primary-cell mono", text: row.label }), h("div", { class: "list-item-meta", text: `${row.parent_label ? `parent ${row.parent_label}` : "seed"} · gen ${row.generation}` })) },
            {
              label: "Flags",
              render: (row) =>
                h(
                  "div",
                  { class: "row" },
                  row.eligible ? badge("eligible", "success") : badge("ineligible", "danger"),
                  row.pareto_optimal ? badge("pareto", "accent") : null,
                  row.spurious ? badge("spurious", "warning") : null,
                  row._m.securityOk ? badge("security ok", "telemetry") : badge("security fail", "danger"),
                ),
            },
            { label: "Quality", render: (row) => h("span", { class: "mono", text: fmtNumber(row._m.quality, 3) }) },
            { label: "Security", render: (row) => h("span", { class: "mono", text: fmtNumber(row._m.security, 3) }) },
            { label: "Coverage", render: (row) => h("span", { class: "mono", text: fmtPct(row._m.coverage) }) },
            { label: "Cost", render: (row) => h("span", { class: "mono", text: `$${row._m.cost.toFixed(4)}` }) },
            {
              label: "Actions",
              render: (row) =>
                h(
                  "div",
                  { class: "row" },
                  btn("Evidence", {
                    size: "sm",
                    tone: "ghost",
                    onClick: () => {
                      modal({
                        title: `Candidate ${row.label} evidence`,
                        content: h(
                          "div",
                          { class: "stack" },
                          h("div", { class: "panel-inset stack-sm" }, metricCell("Quality", row._m.quality, (v) => fmtNumber(v, 4)), metricCell("Security", row._m.security, (v) => fmtNumber(v, 4)), metricCell("Robustness", row._m.robustness, (v) => fmtNumber(v, 4)), metricCell("Coverage", row._m.coverage, (v) => fmtPct(v)), metricCell("Cost", row._m.cost, (v) => `$${v.toFixed(4)}`), metricCell("Latency", row._m.latency, (v) => `${fmtNumber(v, 1)} ms`)),
                          h("p", { class: "card-title", text: "Constraint report" }),
                          jsonBlock(row.constraint_report || {}),
                          h("p", { class: "card-title", text: "Ablation" }),
                          jsonBlock(row.ablation || {}),
                          h("p", { class: "card-title", text: "Independent evidence" }),
                          jsonBlock(row.evidence || {}),
                        ),
                        actions: [{ label: "Close" }],
                      });
                    },
                  }),
                  btn("Promote", {
                    size: "sm",
                    tone: "primary",
                    disabled: !row.eligible,
                    onClick: async () => {
                      const ok = await confirmDialog({
                        title: `Promote ${row.label}`,
                        message: "Promote this eligible candidate to a new immutable agent version?",
                        confirmLabel: "Promote",
                        tone: "primary",
                      });
                      if (!ok) return;
                      try {
                        const promoted = await api(`/experiments/${experiment.id}/promote`, { method: "POST", body: { candidate_label: row.label } });
                        toast(`Promoted ${row.label} as agent v${promoted.version ?? promoted.agent?.current_version ?? ""}`, "success");
                        ctx.reload();
                      } catch (error) {
                        toast(errorMessage(error), "danger");
                      }
                    },
                  }),
                ),
            },
          ],
          candidateRows,
        ),
      ),
    );
  };

  const historyHost = h("div", { class: "stack-sm" });
  const renderHistory = () => {
    clear(historyHost);
    if (!experiments.length) {
      historyHost.appendChild(h("p", { class: "muted", text: "No experiments recorded yet." }));
      return;
    }
    experiments.forEach((exp) => {
      const active = exp.id === selectedExperimentId;
      historyHost.appendChild(
        h(
          "button",
          {
            type: "button",
            class: `list-item${active ? " active-item" : ""}`,
            "aria-current": active ? "true" : undefined,
            onClick: () => {
              selectedExperimentId = exp.id;
              renderHistory();
              renderDetail();
            },
          },
          h(
            "span",
            { class: "list-item-main", style: { textAlign: "left" } },
            h("span", { class: "list-item-title", text: exp.name }),
            h("span", { class: "list-item-meta", text: `${exp.mode} · k=${exp.k} · seed ${exp.seed} · ${fmtTime(exp.created_at)}` }),
          ),
          exp.result && exp.result.improved ? badge("improved", "success") : badge("baseline", "telemetry"),
        ),
      );
    });
  };

  renderHistory();
  await renderDetail();
  container.appendChild(
    h(
      "div",
      { class: "split-2", style: { marginTop: "16px" } },
      host,
      card({ title: "Experiment history", desc: `${experiments.length} recorded run${experiments.length === 1 ? "" : "s"}` }, historyHost, h("p", { class: "muted", text: "Select a run to inspect candidates and evidence." })),
    ),
  );
  void codeId;
  void field;
  void textarea;
}
