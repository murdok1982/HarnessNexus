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
  input,
  inlineNote,
  jsonBlock,
  modal,
  select,
  severityBadge,
  showFormError,
  statCard,
  statusBadge,
  table,
  tabs,
  textarea,
  toast,
  viewHeader,
} from "../ui.js";

const SEVERITIES = ["LOW", "MEDIUM", "HIGH", "CRITICAL"];
const RISK_ORDER = ["LOW", "MEDIUM", "HIGH", "CRITICAL"];

export async function render(container, ctx) {
  let overview = await api("/security/overview");
  let approvalFilter = "all";
  const [approvals, wb] = await Promise.all([
    api("/security/approvals?limit=200"),
    api("/workbuddy/status"),
  ]);
  clear(container);

  const isAdmin = ctx.state.role === "admin" || ctx.state.role === "owner" || ctx.state.user?.is_system_admin === true;

  container.appendChild(
    viewHeader({
      eyebrow: "Govern",
      title: "Security Center",
      subtitle: "Immutable LOW→CRITICAL risk matrix, human approval for HIGH actions, hard denial for CRITICAL, static scans, secrets metadata and workbuddy restrictions.",
      actions: [btn("Refresh", { icon: "refresh", onClick: () => ctx.reload() })],
    }),
  );

  const findings = overview.findings || {};
  const policy = overview.policy || {};
  const pending = approvals.filter((a) => a.status === "pending");

  container.appendChild(
    h(
      "div",
      { class: "grid grid-4", style: { marginBottom: "16px" } },
      statCard("Open findings", findings.open ?? 0, `${findings.total ?? 0} total recorded`, (findings.open ?? 0) > 0 ? "warning" : "success"),
      statCard("Blocking findings", findings.open_blocking ?? 0, "HIGH + CRITICAL", (findings.open_blocking ?? 0) > 0 ? "danger" : "success"),
      statCard("Pending approvals", pending.length, "External human decisions", pending.length ? "warning" : ""),
      statCard("Audit chain", overview.audit?.ok ? "Verified" : "Attention", `${overview.audit?.entries ?? 0} entries`, overview.audit?.ok ? "success" : "danger"),
    ),
  );

  container.appendChild(
    h(
      "div",
      { class: "grid grid-2", style: { marginBottom: "16px" } },
      card(
        { title: "Risk matrix & hard denial", desc: "Immutable policy constants; agents can never self-authorize or alter these controls." },
        h(
          "div",
          { class: "stack-sm" },
          inlineNote("Agents cannot self-authorize. LOW/MEDIUM run under workspace policy; HIGH requires an external human approval; CRITICAL is hard-denied."),
          h(
            "div",
            { class: "grid grid-4" },
            ...RISK_ORDER.map((risk) =>
              h(
                "div",
                { class: "panel-inset stack-sm" },
                h("div", { class: "row-between" }, severityBadge(risk), badge(String(Object.values(policy.risk_matrix || {}).filter((v) => v === risk).length), "telemetry")),
                h("span", { class: "muted", text: risk === "LOW" ? "Autonomous" : risk === "MEDIUM" ? "Policy review" : risk === "HIGH" ? "External approval" : "Always denied" }),
              ),
            ),
          ),
          h("p", { class: "card-title", text: "CRITICAL hard-deny actions" }),
          h("div", { class: "row" }, ...(policy.critical_hard_deny || []).map((action) => badge(action, "danger"))),
          h("p", { class: "card-title", text: "Sandbox defaults" }),
          dl([
            ["shell", String(overview.sandbox?.shell ?? false)],
            ["network", overview.sandbox?.network_default || "deny"],
            ["timeout", `${overview.sandbox?.timeout_s ?? "?"} s`],
          ]),
        ),
      ),
      card(
        { title: "WorkBuddy-Bench restriction", desc: "EU territorial dataset restriction — not bundled, not enabled by default." },
        h(
          "div",
          { class: "stack-sm" },
          h("div", { class: "row-between" }, h("span", { class: "muted", text: "Status" }), badge(wb.allowed ? "opt-in enabled" : "blocked by default", wb.allowed ? "warning" : "success")),
          h("div", { class: "row-between" }, h("span", { class: "muted", text: "Bundled assets" }), badge(wb.bundled ? "yes" : "no", wb.bundled ? "danger" : "success")),
          h("div", { class: "row-between" }, h("span", { class: "muted", text: "Enabled by default" }), badge(wb.enabled_by_default ? "yes" : "no", wb.enabled_by_default ? "danger" : "success")),
          h("p", { class: "muted", text: wb.component?.license_signal || wb.component?.license || "Restricted license. Review THIRD_PARTY_NOTICES.md before any opt-in." }),
          h("p", { class: "mono muted", text: "HARNESS_NEXUS_ALLOW_WORKBUDDY=1" }),
        ),
      ),
    ),
  );

  // Severity distribution
  const bySev = findings.by_severity || {};
  const openSev = findings.open_by_severity || {};
  const maxSev = Math.max(1, ...SEVERITIES.map((s) => Number(bySev[s] || 0)), ...SEVERITIES.map((s) => Number(openSev[s] || 0)));
  container.appendChild(
    card(
      { title: "Findings by severity", desc: "Total recorded vs currently open findings from repository and harness scans." },
      h(
        "div",
        { class: "stack-sm" },
        ...SEVERITIES.map((sev) =>
          h(
            "div",
            { class: "meter-row" },
            h("span", { class: "meter-label" }, severityBadge(sev)),
            h("div", { class: `meter ${sev === "CRITICAL" || sev === "HIGH" ? "danger" : sev === "MEDIUM" ? "warning" : "success"}` }, h("span", { style: { "--meter-value": (Number(bySev[sev] || 0) / maxSev).toFixed(4) } })),
            h("span", { class: "meter-value", text: `${openSev[sev] || 0} / ${bySev[sev] || 0}` }),
          ),
        ),
        h("span", { class: "muted", text: "Right value: open / total" }),
      ),
    ),
  );

  const btnScan = btn("Scan repository", {
    tone: isAdmin ? "primary" : undefined,
    icon: "shield",
    disabled: !isAdmin,
    title: isAdmin ? "Run the static security scan" : "Admin or owner role required",
    onClick: async () => {
      const persistBox = h("input", { type: "checkbox" });
      modal({
        title: "Run repository security scan",
        content: h(
          "div",
          { class: "stack" },
          h("p", { class: "card-desc", text: "Static analysis over repository sources. Findings include rule id, severity, path, line and remediation." }),
          h("label", { class: "checkbox-row" }, persistBox, h("span", { text: "Persist findings to the workspace security ledger" })),
        ),
        actions: [
          { label: "Cancel" },
          {
            label: "Run scan",
            tone: "primary",
            icon: "shield",
            onClick: async () => {
              try {
                const result = await api("/security/scan", { method: "POST", body: { persist: persistBox.checked } });
                const s = result.summary || {};
                modal({
                  title: `Scan ${result.scan_id}`,
                  content: h(
                    "div",
                    { class: "stack" },
                    h(
                      "div",
                      { class: "grid grid-4" },
                      statCard("Files scanned", s.files_scanned ?? s.files ?? 0),
                      statCard("Findings", s.total ?? (result.findings || []).length),
                      statCard("Blocking", s.blocking ?? 0, "HIGH + CRITICAL", (s.blocking ?? 0) > 0 ? "danger" : "success"),
                      statCard("Persisted", result.persisted ?? 0, "Workspace records", "telemetry"),
                    ),
                    (result.findings || []).length
                      ? table(
                          [
                            { label: "Severity", render: (row) => severityBadge(row.severity) },
                            { label: "Rule", render: (row) => codeId(row.rule_id || row.rule || row.id) },
                            { label: "Location", render: (row) => h("span", { class: "mono", text: `${row.path || row.file || "?"}:${row.line || 0}` }) },
                            { label: "Message", render: (row) => h("span", { class: "cell-wrap", text: row.message || row.title || "" }) },
                          ],
                          result.findings || [],
                        )
                      : inlineNote("No findings in the scanned scope."),
                  ),
                  actions: [{ label: "Close", tone: "primary", onClick: () => ctx.reload() }],
                });
              } catch (error) {
                toast(errorMessage(error), "danger");
              }
            },
          },
        ],
      });
    },
  });

  container.appendChild(
    h("div", { class: "row", style: { margin: "16px 0" } }, btnScan, h("span", { class: "muted", text: isAdmin ? "Repository scan persists optional findings; harness scans can be launched above." : "Repository scans require workspace admin or owner." })),
  );

  // Approvals
  const approvalFilters = ["all", "pending", "approved", "denied", "expired"];
  const filterHost = h("div", { class: "row" });
  const approvalHost = h("div", { class: "stack-sm" });
  const renderFilters = () => {
    clear(filterHost);
    filterHost.appendChild(
      tabs(
        approvalFilters.map((id) => ({ id, label: id === "all" ? "All" : id })),
        approvalFilter,
        (id) => {
          approvalFilter = id;
          renderFilters();
          renderApprovals();
        },
      ),
    );
  };
  const openRequestApproval = () => {
    const actionInput = input({ placeholder: "e.g. production_change or network_access" });
    const resourceType = input({ placeholder: "optional resource type" });
    const resourceId = input({ placeholder: "optional resource id" });
    const reason = textarea("", { placeholder: "Why is this HIGH-risk action needed?" });
    const payload = textarea("{}", { placeholder: "JSON payload" });
    const errorBox = formError();
    modal({
      title: "Request HIGH-risk approval",
      content: h(
        "form",
        { class: "stack" },
        h("div", { class: "form-grid" }, field("Action", actionInput, "Unknown actions fail-safe to HIGH."), field("Resource type", resourceType), field("Resource id", resourceId)),
        field("Reason", reason, "Shown to the approver.", "span-full"),
        field("Payload JSON", payload, "Redacted before storage.", "span-full"),
        inlineNote("HIGH actions require approval by a different human with admin/owner role. Requesters can never approve their own request. CRITICAL actions cannot be approved.", "warning"),
        errorBox,
      ),
      actions: [
        { label: "Cancel" },
        {
          label: "Request approval",
          tone: "primary",
          onClick: async () => {
            showFormError(errorBox, "");
            if (!actionInput.value.trim()) {
              showFormError(errorBox, "Action is required.");
              return false;
            }
            let parsedPayload = {};
            if (payload.value.trim()) {
              try {
                parsedPayload = JSON.parse(payload.value);
              } catch (_err) {
                showFormError(errorBox, "Payload must be valid JSON.");
                return false;
              }
            }
            try {
              const created = await api("/security/approvals", {
                method: "POST",
                body: {
                  action: actionInput.value.trim(),
                  risk: "HIGH",
                  resource_type: resourceType.value.trim(),
                  resource_id: resourceId.value.trim(),
                  payload: parsedPayload,
                },
              });
              toast(`Approval ${created.id} requested (${created.risk})`, "success");
              ctx.reload();
              return true;
            } catch (error) {
              showFormError(errorBox, errorMessage(error) + (error.fields ? ` (${Object.entries(error.fields).map(([k, v]) => `${k}: ${v}`).join(", ")})` : ""));
              return false;
            }
          },
        },
      ],
    });
  };

  const decide = async (approval, decision) => {
    const ok = await confirmDialog({
      title: `${decision === "approved" ? "Approve" : "Deny"} ${approval.action}`,
      message: `${decision === "approved" ? "Grant" : "Deny"} approval ${approval.id}? This decision is recorded in the audit ledger.${decision === "approved" ? " An approval token may be issued for the requester." : ""}`,
      confirmLabel: decision === "approved" ? "Approve" : "Deny",
      tone: decision === "approved" ? "primary" : "danger",
    });
    if (!ok) return;
    try {
      const result = await api("/security/approvals", {
        method: "POST",
        body: { approval_id: approval.id, decision, reason: `Decided from Security Center by ${ctx.state.user?.username || "admin"}` },
      });
      toast(`Approval ${decision}`, "success");
      if (result.approval_token) {
        modal({
          title: "Approval token issued",
          content: h(
            "div",
            { class: "stack" },
            inlineNote("Store this token now — it is shown once and never persisted in plaintext."),
            h("pre", { class: "code-block", text: result.approval_token }),
            jsonBlock(result),
          ),
          actions: [{ label: "Close", tone: "primary", onClick: () => ctx.reload() }],
        });
      } else {
        ctx.reload();
      }
    } catch (error) {
      toast(errorMessage(error), "danger");
    }
  };

  const renderApprovals = () => {
    clear(approvalHost);
    const visible = approvalFilter === "all" ? approvals : approvals.filter((a) => a.status === approvalFilter);
    if (!visible.length) {
      approvalHost.appendChild(
        emptyState({
          title: "No approval requests",
          message: approvalFilter === "all" ? "Request an approval for a HIGH-risk action or wait for one to be created." : `No approvals with status “${approvalFilter}”.`,
          ctaLabel: "Request approval",
          iconName: "shield",
          onCta: openRequestApproval,
        }),
      );
      return;
    }
    approvalHost.appendChild(
      table(
        [
          { label: "Approval", render: (row) => h("div", null, codeId(row.id), h("div", { class: "list-item-meta", text: fmtTime(row.created_at) })) },
          { label: "Action", render: (row) => h("span", { class: "primary-cell", text: row.action }) },
          { label: "Risk", render: (row) => severityBadge(row.risk) },
          { label: "Status", render: (row) => statusBadge(row.status) },
          { label: "Requested by", render: (row) => h("span", { class: "mono", text: row.requester_agent || row.requested_by || "—" }) },
          { label: "Expires", render: (row) => h("span", { class: "mono muted", text: fmtTime(row.expires_at) }) },
          {
            label: "Actions",
            render: (row) =>
              row.status !== "pending"
                ? h("span", { class: "muted", text: row.decision_reason || row.status })
                : isAdmin
                  ? h(
                      "div",
                      { class: "row" },
                      btn("Approve", { size: "sm", tone: "primary", icon: "check", onClick: () => decide(row, "approved") }),
                      btn("Deny", { size: "sm", tone: "danger", icon: "close", onClick: () => decide(row, "denied") }),
                    )
                  : h("span", { class: "muted", text: "admin only" }),
          },
        ],
        visible,
      ),
    );
  };

  container.appendChild(
    card(
      {
        title: "Approval queue",
        desc: "HIGH-risk actions wait here for external human approval. Requesters cannot decide their own requests.",
        actions: [btn("Request approval", { size: "sm", tone: "primary", icon: "plus", onClick: openRequestApproval })],
      },
      filterHost,
      approvalHost,
    ),
  );

  // Recent findings table
  const recent = findings.recent || [];
  container.appendChild(
    card(
      { title: "Recent scan findings", desc: "Latest persisted findings in this workspace.", flush: true, actions: [] },
      recent.length
        ? table(
            [
              { label: "Severity", render: (row) => severityBadge(row.severity) },
              { label: "Rule", render: (row) => codeId(row.rule_id || row.rule || row.id) },
              { label: "Location", render: (row) => h("span", { class: "mono", text: `${row.path || row.file || "?"}:${row.line || 0}` }) },
              { label: "Message", render: (row) => h("span", { class: "cell-wrap", text: row.message || "" }) },
              { label: "Status", render: (row) => statusBadge(row.status || "open") },
              { label: "Detected", render: (row) => h("span", { class: "mono muted", text: fmtTime(row.created_at) }) },
            ],
            recent,
          )
        : h("div", { style: { padding: "16px" } }, h("p", { class: "muted", text: "No findings recorded. Run a scan to populate this table." })),
    ),
  );

  // Secrets metadata
  const secrets = overview.secrets || { count: 0, items: [] };
  container.appendChild(
    h("div", { style: { marginTop: "16px" } },
      card(
        { title: "Encrypted secret metadata", desc: "Values are encrypted at rest and never returned by the API; only names and metadata are shown." },
        secrets.items.length
          ? table(
              [
                { label: "Name", render: (row) => h("span", { class: "primary-cell mono", text: row.name }) },
                { label: "Hint", render: (row) => h("span", { class: "tag", text: row.hint || "••••" }) },
                { label: "Temporary", render: (row) => badge(row.temporary ? "temporary" : "persistent", row.temporary ? "warning" : "telemetry") },
                { label: "Expires", render: (row) => h("span", { class: "mono muted", text: row.expires_at ? fmtTime(row.expires_at) : "never" }) },
                { label: "Created", render: (row) => h("span", { class: "mono muted", text: fmtTime(row.created_at) }) },
              ],
              secrets.items,
            )
          : h("p", { class: "muted", text: "No secrets stored in this workspace. Use model providers with secret references to bind credentials." }),
      ),
    ),
  );

  renderFilters();
  renderApprovals();
  void select;
}
