import { api, errorMessage, queryString } from "../api.js";
import {
  badge,
  btn,
  card,
  clear,
  codeId,
  emptyState,
  fmtTime,
  formError,
  h,
  input,
  jsonBlock,
  modal,
  select,
  showFormError,
  severityBadge,
  statCard,
  statusBadge,
  table,
  toast,
  viewHeader,
} from "../ui.js";

export async function render(container, ctx) {
  const isAdmin = ctx.state.role === "admin" || ctx.state.role === "owner" || ctx.state.user?.is_system_admin === true;
  let limit = 50;
  let offset = 0;
  let action = "";
  let risk = "";
  let full = false;
  let data = await api(`/audit${queryString({ limit, offset })}`);
  clear(container);

  container.appendChild(
    viewHeader({
      eyebrow: "Govern",
      title: "Audit Center",
      subtitle: "Append-only, hash-chained ledger with HMAC-style tamper evidence and SQLite triggers blocking updates and deletes. Every privileged action is recorded.",
      actions: [
        btn("Verify chain", {
          tone: "primary",
          icon: "shield",
          onClick: async () => {
            try {
              const result = await api("/audit?op=verify");
              const verify = result.verify || {};
              modal({
                title: "Audit chain verification",
                content: h(
                  "div",
                  { class: "stack" },
                  h("div", { class: "row" }, badge(verify.ok ? "chain intact" : "chain broken", verify.ok ? "success" : "danger"), badge(`${verify.checked ?? 0} entries checked`, "telemetry"), badge(`head ${String(verify.head || "").slice(0, 16)}…`, "accent")),
                  verify.ok ? h("p", { class: "muted", text: "Every entry hash links to its predecessor from the genesis hash. No sequence, hash or metadata tampering detected." }) : h("p", { class: "form-error", text: `Broken at sequence ${verify.broken_at ?? "?"}: ${verify.reason || "hash mismatch"}` }),
                  jsonBlock(result),
                ),
                actions: [{ label: "Close", tone: "primary", onClick: () => ctx.reload() }],
              });
            } catch (error) {
              toast(errorMessage(error), "danger");
            }
          },
        }),
        btn("Refresh", { icon: "refresh", onClick: () => ctx.reload() }),
      ],
    }),
  );

  const head = data.head || {};
  container.appendChild(
    h(
      "div",
      { class: "grid grid-4", style: { marginBottom: "16px" } },
      statCard("Chain status", head.ok ? "Verified" : "Attention", `${head.entries ?? 0} entries checked`, head.ok ? "success" : "danger"),
      statCard("Entries on page", (data.entries || []).length, `offset ${data.offset ?? 0}`, "accent"),
      statCard("Head hash", String(head.head || "—").slice(0, 14) + (head.head ? "…" : ""), "Latest chain link", "telemetry"),
      statCard("Full metadata", data.full ? "enabled" : "redacted", isAdmin ? "Admin view toggle" : "Admin role required"),
    ),
  );

  const actionInput = input({ placeholder: "Filter by action e.g. agent.created", value: action, "aria-label": "Action filter" });
  const riskSelect = select([["", "All risks"], ["LOW", "LOW"], ["MEDIUM", "MEDIUM"], ["HIGH", "HIGH"], ["CRITICAL", "CRITICAL"]], { value: risk, "aria-label": "Risk filter" });
  const limitSelect = select([["25", "25 per page"], ["50", "50 per page"], ["100", "100 per page"], ["200", "200 per page"]], { value: String(limit), "aria-label": "Page size" });
  const fullBox = h("input", { type: "checkbox", checked: full, disabled: !isAdmin });
  const errorBox = formError();
  const applyBtn = btn("Apply filters", { tone: "primary", icon: "search", type: "submit" });
  const filterForm = h(
    "form",
    { class: "toolbar" },
    actionInput,
    riskSelect,
    limitSelect,
    h("label", { class: "checkbox-row", title: isAdmin ? "Show unredacted metadata in the ledger view" : "Admin or owner role required for full metadata" }, fullBox, h("span", { text: "Full metadata (admin)" })),
    applyBtn,
    btn("Reset", {
      tone: "ghost",
      onClick: () => {
        window.location.hash = "#/audit";
        ctx.reload();
      },
    }),
  );
  filterForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    showFormError(errorBox, "");
    action = actionInput.value.trim();
    risk = riskSelect.value;
    limit = Number(limitSelect.value) || 50;
    full = fullBox.checked && isAdmin;
    offset = 0;
    try {
      data = await api(`/audit${queryString({ limit, offset, action, risk, full: full ? 1 : undefined })}`);
      renderLedger();
      updatePager();
      toast("Filters applied", "success");
    } catch (error) {
      showFormError(errorBox, errorMessage(error));
    }
  });
  container.appendChild(filterForm);
  container.appendChild(errorBox);

  const ledgerHost = h("div", { class: "stack" });
  const pager = h("div", { class: "row-between", style: { marginTop: "12px" } });

  const updatePager = () => {
    clear(pager);
    const count = (data.entries || []).length;
    const canPrev = (data.offset ?? 0) > 0;
    const canNext = count === (data.limit ?? limit);
    pager.appendChild(h("span", { class: "muted mono", text: `Showing ${count} entr${count === 1 ? "y" : "ies"} from offset ${data.offset ?? 0}${data.full ? " · full metadata" : ""}` }));
    const goto = async (nextOffset) => {
      offset = Math.max(0, nextOffset);
      try {
        data = await api(`/audit${queryString({ limit, offset, action, risk, full: full ? 1 : undefined })}`);
        renderLedger();
        updatePager();
      } catch (error) {
        toast(errorMessage(error), "danger");
      }
    };
    pager.appendChild(
      h(
        "div",
        { class: "row" },
        btn("Previous", { size: "sm", disabled: !canPrev, onClick: () => goto((data.offset ?? 0) - (data.limit ?? limit)) }),
        btn("Next", { size: "sm", disabled: !canNext, onClick: () => goto((data.offset ?? 0) + (data.limit ?? limit)) }),
      ),
    );
  };

  const renderLedger = () => {
    clear(ledgerHost);
    const entries = data.entries || [];
    if (!entries.length) {
      ledgerHost.appendChild(
        card(
          { title: "Audit ledger" },
          emptyState({
            title: "No audit entries match",
            message: action || risk ? "No entries match the current action/risk filter. Reset the filters to view the full chain." : "Actions performed in this workspace will be appended here with hash-chain links.",
            iconName: "audit",
          }),
        ),
      );
      return;
    }
    ledgerHost.appendChild(
      card(
        { title: "Audit ledger", desc: "Newest first. Hash chain links every entry to the previous one; metadata is redacted for non-admin viewers.", flush: true },
        table(
          [
            { label: "Seq", render: (row) => h("span", { class: "mono", text: String(row.seq) }) },
            { label: "Time", render: (row) => h("span", { class: "mono muted", text: fmtTime(row.ts) }) },
            { label: "Actor", render: (row) => h("span", { class: "mono", text: row.actor || "—" }) },
            { label: "Action", render: (row) => h("span", { class: "primary-cell mono", text: row.action }) },
            { label: "Risk", render: (row) => severityBadge(row.risk) },
            { label: "Outcome", render: (row) => statusBadge(row.outcome || "success") },
            { label: "Resource", render: (row) => h("div", null, h("span", { class: "muted", text: row.resource_type || "—" }), h("div", { class: "list-item-meta mono", text: String(row.resource_id || "").slice(0, 40) || "—" })) },
            { label: "Entry hash", render: (row) => codeId(String(row.entry_hash || "").slice(0, 14) + "…") },
            {
              label: "Detail",
              render: (row) =>
                btn("View", {
                  size: "sm",
                  tone: "ghost",
                  onClick: () =>
                    modal({
                      title: `Audit #${row.seq} · ${row.action}`,
                      content: h(
                        "div",
                        { class: "stack" },
                        h("div", { class: "row" }, severityBadge(row.risk), statusBadge(row.outcome || "success"), badge(row.actor || "system", "telemetry")),
                        h("p", { class: "card-desc", text: `${fmtTime(row.ts)} · ${row.resource_type || "resource"} ${row.resource_id || ""}` }),
                        h("p", { class: "card-title", text: "Chain linkage" }),
                        jsonBlock({ prev_hash: row.prev_hash, entry_hash: row.entry_hash }),
                        h("p", { class: "card-title", text: "Metadata" }),
                        jsonBlock(row.metadata || {}),
                      ),
                      actions: [{ label: "Close" }],
                    }),
                }),
            },
          ],
          entries,
        ),
      ),
    );
  };

  container.appendChild(ledgerHost);
  container.appendChild(pager);
  renderLedger();
  updatePager();
}
