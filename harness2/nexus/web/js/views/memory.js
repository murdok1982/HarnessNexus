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
  fmtNumber,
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
  tagList,
  textarea,
  toast,
  viewHeader,
} from "../ui.js";

const KINDS = [
  ["episodic", "Episodic", "What happened — experiences and outcomes"],
  ["semantic", "Semantic", "Facts and relationships (subject · predicate · object)"],
  ["procedural", "Procedural", "How to do things — reusable steps"],
  ["strategic", "Strategic", "High-level plans and heuristics"],
  ["negative", "Negative", "What not to do — failed approaches"],
];

function parseList(value) {
  return String(value || "").split(",").map((s) => s.trim()).filter(Boolean);
}

export async function render(container, ctx) {
  let kinds = [];
  let query = "";
  let items = await api("/memory?limit=200");
  const [graph, contradictions] = await Promise.all([api("/memory/graph?include_inactive=true"), api("/memory/contradictions")]);
  clear(container);

  const detailHost = h("div", { class: "stack" });
  let selectedId = items[0] ? items[0].id : "";

  const openDetail = async () => {
    clear(detailHost);
    if (!selectedId) {
      detailHost.appendChild(h("p", { class: "muted", text: "Select a memory to inspect its graph links and version history." }));
      return;
    }
    try {
      const [entry, history, neighbors] = await Promise.all([
        api(`/memory/${selectedId}`),
        api(`/memory/${selectedId}/history`),
        api(`/memory/${selectedId}/neighbors?depth=2`),
      ]);
      const deleteBtn = btn("Forget memory", {
        tone: "danger",
        size: "sm",
        onClick: async () => {
          const ok = await confirmDialog({ title: "Forget memory", message: "Permanently delete this memory entry and its links?", confirmLabel: "Forget" });
          if (!ok) return;
          try {
            await api(`/memory/${selectedId}`, { method: "DELETE" });
            toast("Memory forgotten", "success");
            selectedId = "";
            ctx.reload();
          } catch (error) {
            toast(errorMessage(error), "danger");
          }
        },
      });
      detailHost.appendChild(
        card(
          { title: `Memory ${entry.id}`, desc: `${entry.kind} · ${entry.status} · updated ${fmtTime(entry.updated_at)}`, actions: [badge(entry.kind, "telemetry"), deleteBtn] },
          h(
            "div",
            { class: "stack" },
            h("pre", { class: "code-block", text: entry.content }),
            dl([
              ["confidence", fmtNumber(entry.confidence, 2)],
              ["importance", fmtNumber(entry.importance, 2)],
              ["subject", entry.subject || "—"],
              ["predicate", entry.predicate || "—"],
              ["object", entry.object || "—"],
              ["tags", entry.tags && entry.tags.length ? tagList(entry.tags) : "—"],
              ["contradicts", entry.contradicts_id || "—"],
              ["expires", entry.expires_at || "never"],
            ]),
            h("p", { class: "card-title", text: `Version history (${history.length})` }),
            history.length
              ? table(
                  [
                    { label: "Rev", render: (row) => h("span", { class: "mono", text: `#${row.version ?? "—"}` }) },
                    { label: "Content", render: (row) => h("span", { class: "cell-wrap", text: String(row.content || "").slice(0, 160) }) },
                    { label: "Status", render: (row) => statusBadge(row.status || "active") },
                    { label: "At", render: (row) => h("span", { class: "mono muted", text: fmtTime(row.created_at) }) },
                  ],
                  history,
                )
              : h("p", { class: "muted", text: "No prior revisions." }),
            h("p", { class: "card-title", text: `Neighbors (${(neighbors.nodes || []).length})` }),
            (neighbors.nodes || []).length
              ? h("div", { class: "list" }, ...neighbors.nodes.filter((n) => n.id !== entry.id).map((n) => h("div", { class: "list-item" }, h("span", { class: "list-item-main", text: `${n.id} · ${String(n.content || "").slice(0, 130)}` }), badge(n.kind || "memory", "telemetry"))))
              : h("p", { class: "muted", text: "No linked neighbors." }),
            h(
              "div",
              { class: "row" },
              btn("Vector search this text", {
                icon: "search",
                size: "sm",
                onClick: () => {
                  query = String(entry.content || "").split(/\s+/).slice(0, 6).join(" ");
                  searchInput.value = query;
                  runSearch();
                },
              }),
            ),
          ),
        ),
      );
    } catch (error) {
      detailHost.appendChild(card({ title: "Memory unavailable" }, jsonBlock({ error: errorMessage(error) })));
    }
  };

  const listHost = h("div", { class: "stack-sm" });
  const renderList = () => {
    clear(listHost);
    if (!items.length) {
      listHost.appendChild(
        emptyState({
          title: "No memories found",
          message: kinds.length || query ? "No entries match the current filter. Clear filters or add a new memory." : "Add episodic, semantic, procedural, strategic or negative memories to build the workspace knowledge graph.",
          iconName: "memory",
        }),
      );
      return;
    }
    items.forEach((entry) => {
      listHost.appendChild(
        h(
          "button",
          {
            type: "button",
            class: `list-item${entry.id === selectedId ? " active-item" : ""}`,
            onClick: () => {
              selectedId = entry.id;
              renderList();
              openDetail();
            },
          },
          h(
            "span",
            { class: "list-item-main", style: { textAlign: "left" } },
            h("span", { class: "list-item-title", text: String(entry.content || "").slice(0, 150) }),
            h("span", { class: "list-item-meta", text: `${entry.id} · ${entry.subject || "no subject"}${entry.predicate ? ` · ${entry.predicate}` : ""} · conf ${fmtNumber(entry.confidence, 2)} · ${fmtTime(entry.created_at)}` }),
          ),
          h("span", { class: "row" }, badge(entry.kind || "memory", "telemetry"), statusBadge(entry.status || "active")),
        ),
      );
    });
  };

  const kindToBoxMap = new Map();
  const kindChecks = KINDS.map(([id, label]) => {
    const box = h("input", { type: "checkbox", value: id });
    box.addEventListener("change", () => {
      kinds = KINDS.filter(([k]) => kindToBoxMap.get(k).checked).map(([k]) => k);
      reloadList();
    });
    kindToBoxMap.set(id, box);
    return h("label", { class: "checkbox-row" }, box, h("span", { text: label }));
  });

  const searchInput = input({ placeholder: "Search memories semantically across kinds…", "aria-label": "Search memories" });
  const reloadList = async () => {
    try {
      if (query) {
        items = await api(`/memory?q=${encodeURIComponent(query)}&limit=100${kinds.length ? `&kinds=${kinds.join(",")}` : ""}`);
      } else {
        items = await api(`/memory?limit=200${kinds.length === 1 ? `&kind=${kinds[0]}` : ""}`);
      }
      if (!items.some((i) => i.id === selectedId)) selectedId = items[0] ? items[0].id : "";
      renderList();
      await openDetail();
    } catch (error) {
      toast(errorMessage(error), "danger");
    }
  };
  const runSearch = () => {
    query = searchInput.value.trim();
    reloadList();
  };

  const openAdd = () => {
    const kindSelect = select(KINDS.map(([id, label]) => [id, `${label} — ${KINDS.find((k) => k[0] === id)[2]}`]));
    const content = textarea("", { placeholder: "Memory content (max 16k chars)" });
    const subject = input({ placeholder: "e.g. deployment-target" });
    const predicate = input({ placeholder: "e.g. uses-runtime" });
    const object = input({ placeholder: "e.g. python-3.12" });
    const confidence = input({ type: "number", min: "0", max: "1", step: "0.05", value: "0.7" });
    const importance = input({ type: "number", min: "0", max: "1", step: "0.05", value: "0.5" });
    const tags = input({ placeholder: "comma, separated, tags" });
    const errorBox = formError();
    modal({
      title: "Add memory entry",
      content: h(
        "form",
        { class: "stack" },
        h("div", { class: "form-grid" }, field("Kind", kindSelect), field("Confidence", confidence), field("Content", content, "Required.", "span-full"), field("Tags", tags, "Optional.", "span-full")),
        field("Semantic triple (optional)", h("div", { class: "grid grid-3" }, subject, predicate, object), "Subject + predicate + object enables contradiction detection.", "span-full"),
        field("Importance", importance),
        errorBox,
      ),
      actions: [
        { label: "Cancel" },
        {
          label: "Add memory",
          tone: "primary",
          icon: "plus",
          onClick: async () => {
            showFormError(errorBox, "");
            if (!content.value.trim()) {
              showFormError(errorBox, "Content is required.");
              return false;
            }
            try {
              const body = {
                kind: kindSelect.value,
                content: content.value.trim(),
                confidence: Number(confidence.value),
                importance: Number(importance.value),
                tags: parseList(tags.value),
              };
              if (subject.value.trim()) body.subject = subject.value.trim();
              if (predicate.value.trim()) body.predicate = predicate.value.trim();
              if (object.value.trim()) body.object = object.value.trim();
              const created = await api("/memory", { method: "POST", body });
              toast(`Memory ${created.id} added`, "success");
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

  container.appendChild(
    viewHeader({
      eyebrow: "Build",
      title: "Memory Explorer",
      subtitle: "Five memory kinds with hybrid lexical/vector search, graph links, version history and contradiction resolution.",
      actions: [btn("Add memory", { tone: "primary", icon: "plus", onClick: openAdd }), btn("Refresh", { icon: "refresh", onClick: () => ctx.reload() })],
    }),
  );

  container.appendChild(
    h(
      "div",
      { class: "grid grid-4", style: { marginBottom: "16px" } },
      statCard("Memories", items.length, "Visible entries", "accent"),
      statCard("Kinds", KINDS.length, "episodic · semantic · procedural · strategic · negative", "telemetry"),
      statCard("Graph nodes", (graph.nodes || []).length, `${(graph.edges || []).length} links`),
      statCard("Contradictions", Array.isArray(contradictions) ? contradictions.length : (contradictions.items || []).length || 0, "Pending resolution", Array.isArray(contradictions) && contradictions.length ? "warning" : "success"),
    ),
  );

  const form = h(
    "form",
    { class: "toolbar", role: "search" },
    searchInput,
    btn("Search", { type: "submit", icon: "search" }),
    btn("Clear", {
      tone: "ghost",
      onClick: () => {
        query = "";
        searchInput.value = "";
        kindToBoxMap.forEach((box) => { box.checked = false; });
        kinds = [];
        reloadList();
      },
    }),
    h("div", { class: "row", style: { marginLeft: "auto" } }, ...kindChecks),
  );
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    runSearch();
  });
  container.appendChild(form);

  container.appendChild(
    h(
      "div",
      { class: "split-2" },
      card({ title: "Memory entries", desc: query ? `Search results for “${query}”` : "All active and archived memory entries" }, listHost, h("hr", { class: "divider" }), h("p", { class: "card-title", text: "Add links" }), LinkForm({ items, onLinked: () => ctx.reload(), ctx })),
      detailHost,
    ),
  );

  renderList();
  await openDetail();

  // Graph & contradictions summary panel
  const edges = graph.edges || [];
  const nodesById = new Map((graph.nodes || []).map((n) => [n.id, n]));
  const contraItems = Array.isArray(contradictions) ? contradictions : (contradictions.items || []);
  if (edges.length || contraItems.length) {
    container.appendChild(
      h(
        "div",
        { class: "grid grid-2", style: { marginTop: "16px" } },
        card({ title: "Knowledge graph", desc: `${(graph.nodes || []).length} nodes · ${edges.length} edges` },
          edges.length
            ? h("div", { class: "list" }, ...edges.slice(0, 30).map((edge) => h("div", { class: "list-item" }, h("span", { class: "list-item-main mono", text: `${(nodesById.get(edge.from_id)?.content || edge.from_id || "?").slice(0, 60)} —[${edge.relation || "related"}]→ ${(nodesById.get(edge.to_id)?.content || edge.to_id || "?").slice(0, 60)}` }), badge(edge.relation || "related", "telemetry"))))
            : h("p", { class: "muted", text: "No links yet." }),
        ),
        card({ title: "Contradiction queue", desc: "Semantic triples with conflicting objects." },
          contraItems.length
            ? h("div", { class: "list" }, ...contraItems.slice(0, 20).map((c) => h(
                "div",
                { class: "list-item" },
                h("span", { class: "list-item-main" }, h("span", { class: "list-item-title", text: `${c.subject || "(no subject)"} ${c.predicate || ""}: ${c.object || "?"}` }), h("span", { class: "list-item-meta", text: `${c.id} · contradicts ${c.contradicts_id || "another entry"} · ${fmtTime(c.created_at)}` })),
                btn("Resolve", {
                  size: "sm",
                  tone: "primary",
                  onClick: async () => {
                    const target = c.id || c.a_id || c.memory_id;
                    if (!target) {
                      toast("Contradiction has no target memory id", "danger");
                      return;
                    }
                    try {
                      await api(`/memory/${target}/resolve`, { method: "POST", body: { reason: "Resolved from Memory Explorer" } });
                      toast("Contradiction resolved", "success");
                      ctx.reload();
                    } catch (error) {
                      toast(errorMessage(error), "danger");
                    }
                  },
                }),
              )))
            : h("p", { class: "muted", text: "No open contradictions." }),
        ),
      ),
    );
  }
  void codeId;
}

function LinkForm({ items, onLinked, ctx }) {
  const fromSelect = select(items.map((i) => [i.id, `${i.kind}: ${String(i.content).slice(0, 48)}`]));
  const toSelect = select(items.map((i) => [i.id, `${i.kind}: ${String(i.content).slice(0, 48)}`]));
  const relation = select(["related", "supports", "contradicts", "derived_from", "procedural_for", "temporal_next"]);
  const weight = input({ type: "number", min: "0", max: "1", step: "0.1", value: "1" });
  const errorBox = formError();
  const submit = btn("Link memories", {
    tone: "primary",
    size: "sm",
    icon: "plus",
    onClick: async () => {
      showFormError(errorBox, "");
      if (fromSelect.value === toSelect.value) {
        showFormError(errorBox, "Choose two distinct memories.");
        return;
      }
      try {
        await api(`/memory/${fromSelect.value}/links`, { method: "POST", body: { to_id: toSelect.value, relation: relation.value, weight: Number(weight.value) || 1 } });
        toast("Memories linked", "success");
        if (typeof onLinked === "function") onLinked();
      } catch (error) {
        showFormError(errorBox, errorMessage(error));
      }
    },
  });
  return h(
    "div",
    { class: "stack-sm" },
    h("div", { class: "form-grid" }, field("From", fromSelect), field("To", toSelect), field("Relation", relation), field("Weight", weight)),
    errorBox,
    h("div", { class: "row-end" }, submit),
  );
  void ctx;
}
