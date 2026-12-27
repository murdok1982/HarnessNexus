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
  showFormError,
  statCard,
  statusBadge,
  table,
  tabs,
  textarea,
  toast,
  viewHeader,
} from "../ui.js";

const ROLE_OPTIONS = [
  ["viewer", "Viewer — read-only, redacted audit metadata"],
  ["member", "Member — create agents, forge, mesh, memory, benchmarks"],
  ["admin", "Admin — manage members, tokens, scans, providers, workers, backups"],
  ["owner", "Owner — full workspace control"],
];

const SCOPES = ["read", "write", "admin"];

export async function render(container, ctx) {
  const isSystemAdmin = ctx.state.user?.is_system_admin === true;
  const isAdmin = ctx.state.role === "admin" || ctx.state.role === "owner" || isSystemAdmin;
  const wsId = ctx.state.workspace.id;

  let tab = "diagnostics";
  const [diag, members, tokens, users, workers, backups, deployLocal] = await Promise.all([
    isAdmin ? api("/diagnostics") : Promise.resolve(null),
    isAdmin ? api(`/workspaces/${wsId}/members`) : Promise.resolve([]),
    isAdmin ? api(`/workspaces/${wsId}/tokens`) : Promise.resolve([]),
    isSystemAdmin ? api("/users") : Promise.resolve([]),
    isAdmin ? api("/workers?include_revoked=true") : Promise.resolve([]),
    isAdmin ? api("/backups") : Promise.resolve([]),
    isAdmin ? api("/deploy/local") : Promise.resolve(null),
  ]);
  clear(container);

  container.appendChild(
    viewHeader({
      eyebrow: "System",
      title: "Administration",
      subtitle: "Diagnostics, workspace membership, API tokens, users, hybrid remote workers and verified backups. Administrative endpoints enforce admin / system-admin roles.",
      actions: [btn("Refresh", { icon: "refresh", onClick: () => ctx.reload() })],
    }),
  );

  if (!isAdmin) {
    container.appendChild(
      inlineNote("Administrative views require workspace admin, owner or system-admin privileges. Ask an administrator to grant access if you need these controls.", "warning"),
    );
    return;
  }

  container.appendChild(
    h(
      "div",
      { class: "grid grid-4", style: { marginBottom: "16px" } },
      statCard("Database", diag?.database?.integrity_check === "ok" ? "Healthy" : "Check", `${diag?.database?.journal_mode || "?"} journal`, diag?.ok ? "success" : "danger"),
      statCard("Members", members.length, `${members.filter((m) => m.role === "admin" || m.role === "owner").length} admin+`, "accent"),
      statCard("API tokens", tokens.filter((t) => !t.revoked_at).length, `${tokens.length} total`, "telemetry"),
      statCard("Workers", workers.filter((w) => !w.revoked && !w.expired).length, `${backups.length} backups`),
    ),
  );

  const tabHost = h("div", { class: "row", style: { marginBottom: "12px" } });
  const contentHost = h("div", { class: "stack" });

  const tabsList = [
    { id: "diagnostics", label: "Diagnostics" },
    { id: "members", label: `Members (${members.length})` },
    { id: "tokens", label: `API Tokens (${tokens.length})` },
    ...(isSystemAdmin ? [{ id: "users", label: `Users (${users.length})` }] : []),
    { id: "deploy", label: `Hybrid & Backups (${workers.length})` },
  ];

  const renderTabs = () => {
    clear(tabHost);
    tabHost.appendChild(
      tabs(tabsList, tab, (id) => {
        tab = id;
        renderTabs();
        renderTab();
      }),
    );
  };

  // ------------------------------------------------------------------ diagnostics
  const renderDiagnostics = () => {
    contentHost.appendChild(
      h(
        "div",
        { class: "grid grid-2" },
        card(
          { title: "Runtime diagnostics", desc: "Read-only health report computed locally.", actions: [badge(diag?.ok ? "healthy" : "degraded", diag?.ok ? "success" : "danger")] },
          dl([
            ["database", diag?.database?.path || "—"],
            ["schema version", String(diag?.database?.schema_version ?? "—")],
            ["journal mode", diag?.database?.journal_mode || "—"],
            ["integrity check", diag?.database?.integrity_check || "—"],
            ["audit verified", String(diag?.audit?.ok ?? false)],
            ["audit entries", String(diag?.audit?.checked ?? 0)],
            ["audit head", codeId(diag?.audit?.head || "—")],
            ["home", diag?.home || "—"],
            ["version", diag?.version || "—"],
            ["time", diag?.time || "—"],
            ["workbuddy allowed", String(diag?.workbuddy?.allowed ?? false)],
            ["workbuddy bundled", String(diag?.workbuddy?.bundled ?? false)],
          ]),
          h("hr", { class: "divider" }),
          btn("Open full JSON report", {
            icon: "download",
            onClick: () => modal({ title: "Diagnostics report", content: jsonBlock(diag || {}), actions: [{ label: "Close" }] }),
          }),
        ),
        card(
          { title: "Record counts", flush: true },
          table(
            [
              { label: "Table", render: (row) => h("span", { class: "mono primary-cell", text: row[0] }) },
              { label: "Rows", render: (row) => h("span", { class: "mono", text: String(row[1]) }) },
            ],
            Object.entries(diag?.counts || {}),
          ),
        ),
      ),
    );
    if (deployLocal) {
      contentHost.appendChild(
        card(
          { title: "Local deployment profile", desc: "Local mode runs fully offline without Docker, cloud services, Node or credentials." },
          dl(Object.entries(deployLocal).map(([k, v]) => [k, typeof v === "object" ? JSON.stringify(v) : String(v)])),
        ),
      );
    }
  };

  // ------------------------------------------------------------------ members
  const renderMembers = () => {
    const addMember = () => {
      const username = input({ placeholder: "existing username or new username" });
      const displayName = input({ placeholder: "display name (for new users)" });
      const password = input({ type: "password", placeholder: "password (only for new users, min 12)", autocomplete: "new-password" });
      const role = select(ROLE_OPTIONS, { value: "member" });
      const errorBox = formError();
      modal({
        title: "Add workspace member",
        content: h(
          "form",
          { class: "stack" },
          h("div", { class: "form-grid" }, field("Username", username, "If the user does not exist, provide a password to create them."), field("Display name", displayName), field("Role", role, "Owners and admins can manage all workspace resources.", "span-full"), field("Password (new user only)", password, "Never stored in plaintext; hashed with scrypt.", "span-full")),
          errorBox,
        ),
        actions: [
          { label: "Cancel" },
          {
            label: "Add member",
            tone: "primary",
            icon: "plus",
            onClick: async () => {
              showFormError(errorBox, "");
              if (!username.value.trim()) {
                showFormError(errorBox, "Username is required.");
                return false;
              }
              const body = { username: username.value.trim(), role: role.value };
              if (password.value) body.password = password.value;
              if (displayName.value.trim()) body.display_name = displayName.value.trim();
              try {
                const result = await api(`/workspaces/${wsId}/members`, { method: "POST", body });
                toast(`Member ${result.username || username.value.trim()} added as ${result.role || role.value}`, "success");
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

    const c = card(
      { title: "Workspace members", desc: "Role-based access control. Viewers see redacted audit metadata and cannot mutate. Last owner cannot be removed or demoted.", actions: [btn("Add member", { size: "sm", tone: "primary", icon: "plus", onClick: addMember })], flush: true },
    );
    if (!members.length) {
      c.appendChild(h("div", { style: { padding: "16px" } }, emptyState({ title: "No members found", message: "Add a member to collaborate.", iconName: "admin" })));
    } else {
      c.appendChild(
        table(
          [
            { label: "User", render: (row) => h("div", null, h("span", { class: "primary-cell", text: row.display_name || row.username }), h("div", { class: "list-item-meta mono", text: `${row.username} · ${row.user_id}` })) },
            { label: "Role", render: (row) => { const s = select(ROLE_OPTIONS, { value: row.role, "aria-label": `Role for ${row.username}` }); s.addEventListener("change", async () => { try { await api(`/workspaces/${wsId}/members/${row.user_id}`, { method: "PATCH", body: { role: s.value } }); toast(`Role updated to ${s.value}`, "success"); ctx.reload(); } catch (error) { toast(errorMessage(error), "danger"); s.value = row.role; } }); return s; } },
            { label: "Joined", render: (row) => h("span", { class: "mono muted", text: fmtTime(row.created_at) }) },
            {
              label: "Actions",
              render: (row) =>
                btn("Remove", {
                  size: "sm",
                  tone: "danger",
                  onClick: async () => {
                    const ok = await confirmDialog({ title: "Remove member", message: `Remove ${row.username} from this workspace?`, confirmLabel: "Remove" });
                    if (!ok) return;
                    try {
                      await api(`/workspaces/${wsId}/members/${row.user_id}`, { method: "DELETE" });
                      toast("Member removed", "success");
                      ctx.reload();
                    } catch (error) {
                      toast(errorMessage(error), "danger");
                    }
                  },
                }),
            },
          ],
          members,
        ),
      );
    }
    contentHost.appendChild(c);
    contentHost.appendChild(
      h("div", { class: "row" },
        btn("Create another workspace", {
          icon: "plus",
          disabled: !isSystemAdmin,
          title: isSystemAdmin ? "Create workspace" : "System admin required",
          onClick: () => {
            const name = input({ placeholder: "Workspace name" });
            const description = input({ placeholder: "Description" });
            const classification = select([["internal", "internal"], ["public", "public"], ["confidential", "confidential"], ["secret", "secret"]]);
            const errorBox = formError();
            modal({
              title: "Create workspace",
              content: h("form", { class: "stack" }, h("div", { class: "form-grid" }, field("Name", name), field("Classification", classification), field("Description", description, "", "span-full")), errorBox),
              actions: [{ label: "Cancel" }, { label: "Create", tone: "primary", onClick: async () => {
                showFormError(errorBox, "");
                if (!name.value.trim()) { showFormError(errorBox, "Name is required."); return false; }
                try {
                  const created = await api("/workspaces", { method: "POST", body: { name: name.value.trim(), description: description.value.trim(), classification: classification.value } });
                  toast(`Workspace ${created.name} created`, "success");
                  ctx.reload();
                  return true;
                } catch (error) { showFormError(errorBox, errorMessage(error)); return false; }
              } }],
            });
          },
        }),
        h("span", { class: "muted", text: isSystemAdmin ? "System admins can create additional isolated workspaces." : "Only system admins can create workspaces." }),
      ),
    );
  };

  // ------------------------------------------------------------------ tokens
  const renderTokens = () => {
    const createToken = () => {
      const name = input({ placeholder: "e.g. ci-readonly", maxlength: 64 });
      const ttl = input({ type: "number", min: "60", value: "86400" });
      const scopeBoxes = SCOPES.map((s) => {
        const box = h("input", { type: "checkbox", checked: s === "read" || s === "write" });
        return { s, box };
      });
      const errorBox = formError();
      modal({
        title: "Create API token",
        content: h(
          "form",
          { class: "stack" },
          h("div", { class: "form-grid" }, field("Token name", name, "Displayed in token listings and audit entries."), field("TTL (seconds)", ttl, "Default 24h; minimum 60 seconds.")),
          h("div", { class: "field span-full" }, h("span", { class: "label", text: "Scopes" }), h("div", { class: "row" }, ...scopeBoxes.map(({ s, box }) => h("label", { class: "checkbox-row" }, box, h("span", { text: s }))))),
          inlineNote("Tokens are shown once at creation. Only a SHA-256 hash is stored. Send as Authorization: Bearer <token> with X-Workspace-ID. Tokens inherit no CSRF requirement but are scope-limited.", "warning"),
          errorBox,
        ),
        actions: [
          { label: "Cancel" },
          {
            label: "Create token",
            tone: "primary",
            icon: "plus",
            onClick: async () => {
              showFormError(errorBox, "");
              if (!name.value.trim()) {
                showFormError(errorBox, "Token name is required.");
                return false;
              }
              const scopes = scopeBoxes.filter(({ box }) => box.checked).map(({ s }) => s);
              if (!scopes.length) {
                showFormError(errorBox, "Select at least one scope.");
                return false;
              }
              try {
                const result = await api(`/workspaces/${wsId}/tokens`, { method: "POST", body: { name: name.value.trim(), scopes, ttl_s: Number(ttl.value) || 86400 } });
                modal({
                  title: "API token created",
                  content: h("div", { class: "stack" }, inlineNote("Copy this token now — it will not be shown again.", "warning"), h("pre", { class: "code-block", text: result.token || "" }), jsonBlock({ id: result.id, name: result.name, scopes: result.scopes, expires_at: result.expires_at })),
                  actions: [{ label: "Done", tone: "primary", onClick: () => ctx.reload() }],
                });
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
    const c = card(
      { title: "API tokens", desc: "Bearer tokens for automation. Scope-limited, expiring and revocable.", actions: [btn("Create token", { size: "sm", tone: "primary", icon: "plus", onClick: createToken })], flush: true },
    );
    if (!tokens.length) {
      c.appendChild(h("div", { style: { padding: "16px" } }, emptyState({ title: "No API tokens", message: "Create a scoped token for CI, scripts or integrations.", iconName: "admin" })));
    } else {
      c.appendChild(
        table(
          [
            { label: "Token", render: (row) => h("div", null, h("span", { class: "primary-cell", text: row.name }), h("div", { class: "list-item-meta mono", text: row.id })) },
            { label: "Scopes", render: (row) => h("div", { class: "row" }, ...(row.scopes || []).map((s) => badge(s, s === "admin" ? "danger" : s === "write" ? "warning" : "telemetry"))) },
            { label: "User", render: (row) => h("span", { class: "mono", text: row.user_id }) },
            { label: "Expires", render: (row) => h("span", { class: "mono", text: fmtTime(row.expires_at) }) },
            { label: "Last used", render: (row) => h("span", { class: "mono muted", text: row.last_used_at ? fmtTime(row.last_used_at) : "never" }) },
            { label: "Status", render: (row) => (row.revoked_at ? badge("revoked", "danger") : Date.parse(row.expires_at) < Date.now() ? badge("expired", "warning") : badge("active", "success")) },
            {
              label: "Actions",
              render: (row) =>
                row.revoked_at
                  ? h("span", { class: "muted", text: "revoked" })
                  : btn("Revoke", {
                      size: "sm",
                      tone: "danger",
                      onClick: async () => {
                        const ok = await confirmDialog({ title: "Revoke API token", message: `Revoke token “${row.name}”? Requests using it will immediately fail with 401.`, confirmLabel: "Revoke" });
                        if (!ok) return;
                        try {
                          await api(`/workspaces/${wsId}/tokens/${row.id}`, { method: "DELETE" });
                          toast("Token revoked", "success");
                          ctx.reload();
                        } catch (error) {
                          toast(errorMessage(error), "danger");
                        }
                      },
                    }),
            },
          ],
          tokens,
        ),
      );
    }
    contentHost.appendChild(c);
  };

  // ------------------------------------------------------------------ users
  const renderUsers = () => {
    const createUser = () => {
      const username = input({ placeholder: "username" });
      const displayName = input({ placeholder: "Display Name" });
      const password = input({ type: "password", placeholder: "min 12 characters", autocomplete: "new-password" });
      const sysAdmin = h("input", { type: "checkbox" });
      const errorBox = formError();
      modal({
        title: "Create local user",
        content: h("form", { class: "stack" }, h("div", { class: "form-grid" }, field("Username", username), field("Display name", displayName), field("Password", password, "Minimum 12 characters. Stored as a scrypt hash.", "span-full")), h("label", { class: "checkbox-row" }, sysAdmin, h("span", { text: "Grant system administrator (can create workspaces and manage all users)" })), errorBox),
        actions: [{ label: "Cancel" }, { label: "Create user", tone: "primary", icon: "plus", onClick: async () => {
          showFormError(errorBox, "");
          try {
            const created = await api("/users", { method: "POST", body: { username: username.value.trim(), password: password.value, display_name: displayName.value.trim() || username.value.trim(), is_system_admin: sysAdmin.checked } });
            toast(`User ${created.username} created`, "success");
            ctx.reload();
            return true;
          } catch (error) {
            showFormError(errorBox, errorMessage(error) + (error.fields ? ` (${Object.entries(error.fields).map(([k, v]) => `${k}: ${v}`).join(", ")})` : ""));
            return false;
          }
        } }],
      });
    };
    contentHost.appendChild(
      card(
        { title: "Local users", desc: "System administrator view. Passwords are hashed with scrypt; usernames are unique and case-insensitive.", actions: [btn("Create user", { size: "sm", tone: "primary", icon: "plus", onClick: createUser })], flush: true },
        table(
          [
            { label: "User", render: (row) => h("div", null, h("span", { class: "primary-cell", text: row.display_name || row.username }), h("div", { class: "list-item-meta mono", text: `${row.username} · ${row.id}` })) },
            { label: "System admin", render: (row) => (row.is_system_admin ? badge("system admin", "danger") : badge("standard", "telemetry")) },
            { label: "Created", render: (row) => h("span", { class: "mono muted", text: fmtTime(row.created_at) }) },
            { label: "Last login", render: (row) => h("span", { class: "mono muted", text: row.last_login_at ? fmtTime(row.last_login_at) : "never" }) },
          ],
          users,
        ),
      ),
    );
  };

  // ------------------------------------------------------------------ deploy & backups
  const renderDeploy = () => {
    const registerWorker = () => {
      const name = input({ placeholder: "gpu-box-1" });
      const endpoint = input({ placeholder: "https://worker.example.com:8443" });
      const ttl = input({ type: "number", min: "60", value: "600" });
      const loopback = h("input", { type: "checkbox" });
      const errorBox = formError();
      modal({
        title: "Register hybrid remote worker",
        content: h(
          "form",
          { class: "stack" },
          h("div", { class: "form-grid" }, field("Worker name", name), field("Endpoint", endpoint, "TLS https:// required for remote workers. Plain HTTP loopback requires explicit opt-in and env allowlist.", "span-full"), field("Credential TTL (s)", ttl), h("label", { class: "checkbox-row" }, loopback, h("span", { text: "Allow insecure loopback endpoint (127.0.0.1 / localhost only)" }))),
          inlineNote("Remote workers receive HMAC-signed envelopes. Confidential and secret items are never auto-synced; use the sync plan to preview allowed items.", "warning"),
          errorBox,
        ),
        actions: [
          { label: "Cancel" },
          {
            label: "Register worker",
            tone: "primary",
            icon: "plus",
            onClick: async () => {
              showFormError(errorBox, "");
              try {
                const result = await api("/workers", { method: "POST", body: { name: name.value.trim(), endpoint: endpoint.value.trim(), ttl_s: Number(ttl.value) || 600, loopback_opt_in: loopback.checked } });
                modal({
                  title: "Worker registered — credentials shown once",
                  content: h("div", { class: "stack" }, inlineNote("Deliver these credentials to the worker over a secure channel. They are stored encrypted/hashed and cannot be retrieved again.", "warning"), jsonBlock({ id: result.id, name: result.name, endpoint: result.endpoint, token: result.token, hmac_key: result.hmac_key, expires_at: result.expires_at })),
                  actions: [{ label: "Done", tone: "primary", onClick: () => ctx.reload() }],
                });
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

    const workersCard = card(
      { title: "Hybrid remote workers", desc: "TLS endpoints, signed job envelopes, TTL-bound credentials and loopback opt-in controls.", actions: [btn("Register worker", { size: "sm", tone: "primary", icon: "plus", onClick: registerWorker })], flush: true },
      workers.length
        ? table(
            [
              { label: "Worker", render: (row) => h("div", null, h("span", { class: "primary-cell", text: row.worker_name }), h("div", { class: "list-item-meta mono", text: row.id })) },
              { label: "Expires", render: (row) => h("span", { class: "mono", text: fmtTime(row.expires_at) }) },
              { label: "Created", render: (row) => h("span", { class: "mono muted", text: fmtTime(row.created_at) }) },
              { label: "Status", render: (row) => (row.revoked ? badge("revoked", "danger") : row.expired ? badge("expired", "warning") : badge("active", "success")) },
              {
                label: "Actions",
                render: (row) =>
                  row.revoked
                    ? h("span", { class: "muted", text: "revoked" })
                    : btn("Revoke", {
                        size: "sm",
                        tone: "danger",
                        onClick: async () => {
                          const ok = await confirmDialog({ title: "Revoke worker", message: `Revoke credentials for “${row.worker_name}”? Subsequent signed jobs will be rejected.`, confirmLabel: "Revoke" });
                          if (!ok) return;
                          try {
                            await api(`/workers/${row.id}`, { method: "DELETE" });
                            toast("Worker revoked", "success");
                            ctx.reload();
                          } catch (error) {
                            toast(errorMessage(error), "danger");
                          }
                        },
                      }),
              },
            ],
            workers,
          )
        : h("div", { style: { padding: "16px" } }, emptyState({ title: "No remote workers", message: "Local mode works completely offline. Register a TLS worker only when you need remote execution capacity.", iconName: "mesh" })),
    );

    const backupsCard = card(
      {
        title: "Verified backups",
        desc: "SQLite online backups with integrity check and audit-chain verification. Restore validates before replacing state.",
        actions: [
          btn("Create backup", {
            size: "sm",
            tone: "primary",
            icon: "download",
            onClick: async () => {
              try {
                const result = await api("/backups", { method: "POST", body: { label: "manual" } });
                toast(`Backup created (${result.size_bytes} bytes)`, "success");
                ctx.reload();
              } catch (error) {
                toast(errorMessage(error), "danger");
              }
            },
          }),
        ],
        flush: true,
      },
    );
    if (!backups.length) {
      backupsCard.appendChild(h("div", { style: { padding: "16px" } }, emptyState({ title: "No backups yet", message: "Create a consistent online backup of the local SQLite database.", iconName: "admin" })));
    } else {
      backupsCard.appendChild(
        table(
          [
            { label: "Backup", render: (row) => h("div", null, h("span", { class: "primary-cell mono", text: row.name }), h("div", { class: "list-item-meta", text: row.path })) },
            { label: "Size", render: (row) => h("span", { class: "mono", text: `${Number(row.size_bytes || 0).toLocaleString()} B` }) },
            {
              label: "Actions",
              render: (row) =>
                h(
                  "div",
                  { class: "row" },
                  btn("Verify", {
                    size: "sm",
                    onClick: async () => {
                      try {
                        const result = await api("/backups/verify", { method: "POST", body: { path: row.path } });
                        modal({ title: `Backup verification · ${row.name}`, content: h("div", { class: "stack" }, h("div", { class: "row" }, badge(result.ok ? "verified" : "failed", result.ok ? "success" : "danger"), badge(`integrity ${result.integrity}`, result.integrity === "ok" ? "success" : "danger"), badge(`audit ${result.audit?.ok ? "ok" : "broken"}`, result.audit?.ok ? "success" : "danger")), jsonBlock(result)), actions: [{ label: "Close" }] });
                      } catch (error) {
                        toast(errorMessage(error), "danger");
                      }
                    },
                  }),
                  btn("Restore", {
                    size: "sm",
                    tone: "danger",
                    onClick: async () => {
                      const ok = await confirmDialog({ title: "Restore backup", message: `Replace the live database with “${row.name}”? The backup is verified first and a safety copy of current state is taken.`, confirmLabel: "Restore" });
                      if (!ok) return;
                      try {
                        const result = await api("/backups/restore", { method: "POST", body: { path: row.path } });
                        modal({ title: "Backup restored", content: jsonBlock(result), actions: [{ label: "Close", tone: "primary", onClick: () => ctx.reload() }] });
                      } catch (error) {
                        toast(errorMessage(error), "danger");
                      }
                    },
                  }),
                ),
            },
          ],
          backups,
        ),
      );
    }

    contentHost.appendChild(workersCard);
    contentHost.appendChild(h("div", { style: { height: "16px" } }));
    contentHost.appendChild(backupsCard);
  };

  const renderTab = () => {
    clear(contentHost);
    if (tab === "diagnostics") renderDiagnostics();
    else if (tab === "members") renderMembers();
    else if (tab === "tokens") renderTokens();
    else if (tab === "users") renderUsers();
    else if (tab === "deploy") renderDeploy();
  };

  renderTabs();
  renderTab();
  container.appendChild(tabHost);
  container.appendChild(contentHost);
  void statusBadge;
  void codeId;
  void textarea;
}
