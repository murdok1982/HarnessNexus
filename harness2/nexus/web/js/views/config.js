import { api, errorMessage } from "../api.js";
import {
  badge,
  btn,
  card,
  clear,
  dl,
  field,
  formError,
  h,
  input,
  inlineNote,
  select,
  showFormError,
  textarea,
  toast,
  viewHeader,
} from "../ui.js";

const CLASSIFICATIONS = ["public", "internal", "confidential", "secret"];

export async function render(container, ctx) {
  const data = await api("/config");
  clear(container);
  const ws = data.workspace;
  const runtime = data.runtime || {};
  const isAdmin = ctx.state.role === "admin" || ctx.state.role === "owner" || ctx.state.user?.is_system_admin === true;

  container.appendChild(
    viewHeader({
      eyebrow: "System",
      title: "Configuration",
      subtitle: "Workspace identity, data classification, runtime policy and editable workspace settings. Runtime safety controls are fixed by environment and cannot be weakened from the UI.",
      actions: [btn("Refresh", { icon: "refresh", onClick: () => ctx.reload() })],
    }),
  );

  if (!isAdmin) {
    container.appendChild(inlineNote("Workspace settings can only be edited by admins or owners. You are viewing the effective configuration read-only.", "warning"));
    container.appendChild(h("div", { style: { height: "12px" } }));
  }

  const name = input({ value: ws.name || "", maxlength: 80, disabled: !isAdmin });
  const description = textarea(ws.description || "", { maxlength: 1000, disabled: !isAdmin });
  const classification = select(CLASSIFICATIONS, { value: ws.classification || "internal", disabled: !isAdmin });
  const settingsText = JSON.stringify(ws.settings || {}, null, 2);
  const settings = textarea(settingsText, { class: "textarea code", spellcheck: "false", disabled: !isAdmin });
  const errorBox = formError();
  const saveBtn = btn("Save workspace settings", {
    tone: "primary",
    icon: "check",
    disabled: !isAdmin,
    onClick: async () => {
      showFormError(errorBox, "");
      let parsedSettings;
      try {
        parsedSettings = JSON.parse(settings.value || "{}");
      } catch (_err) {
        showFormError(errorBox, "Settings must be valid JSON.");
        return;
      }
      if (parsedSettings === null || typeof parsedSettings !== "object" || Array.isArray(parsedSettings)) {
        showFormError(errorBox, "Settings must be a JSON object.");
        return;
      }
      saveBtn.disabled = true;
      try {
        await api("/config", {
          method: "PATCH",
          body: { name: name.value.trim(), description: description.value.trim(), classification: classification.value, settings: parsedSettings },
        });
        toast("Workspace configuration saved", "success");
        await ctx.refreshShell();
        ctx.reload();
      } catch (error) {
        showFormError(errorBox, errorMessage(error) + (error.fields ? ` (${Object.entries(error.fields).map(([k, v]) => `${k}: ${v}`).join(", ")})` : ""));
        saveBtn.disabled = false;
      }
    },
  });

  const form = h(
    "form",
    { class: "stack" },
    h("div", { class: "form-grid" }, field("Workspace name", name, "Shown in the top bar and audit records."), field("Classification", classification, "Governs hybrid sync: confidential/secret never auto-sync to remote workers."), field("Description", description, "Optional purpose of this workspace.", "span-full"), field("Settings JSON", settings, "Free-form workspace preferences (bounded size, schema validated).", "span-full")),
    inlineNote("Changing classification is audited as a sensitive workspace change. It affects which items can be selected for remote sync.", "warning"),
    errorBox,
    h("div", { class: "row-end" }, saveBtn),
  );

  container.appendChild(
    h(
      "div",
      { class: "split-2" },
      card({ title: "Workspace profile", desc: `Workspace ${ws.id} · role ${data.role}`, actions: [badge(data.classification, "telemetry")] }, form),
      h(
        "div",
        { class: "stack" },
        card(
          { title: "Workspace metadata" },
          dl([
            ["id", ws.id],
            ["slug", ws.slug || "—"],
            ["classification", ws.classification || "internal"],
            ["created", ws.created_at || "—"],
            ["updated", ws.updated_at || "—"],
          ]),
        ),
        card(
          { title: "Runtime safety controls", desc: "Read-only in the UI. Configure through environment variables before starting the server." },
          dl([
            ["listen", `${runtime.host || "127.0.0.1"}:${runtime.port ?? "—"}`],
            ["secure cookies", String(runtime.secure_cookies ?? false)],
            ["session TTL", `${runtime.session_ttl_s ?? "?"} s`],
            ["API token TTL", `${runtime.api_token_ttl_s ?? "?"} s`],
            ["max request body", `${runtime.max_body_bytes ?? "?"} bytes`],
            ["API rate limit", `${runtime.rate_limit_per_min ?? "?"} / min`],
            ["login rate limit", `${runtime.login_rate_limit_per_min ?? "?"} / min`],
            ["sandbox timeout", `${runtime.sandbox_timeout_s ?? "?"} s`],
            ["forge max k", String(runtime.forge_max_k ?? "—")],
            ["forge max generations", String(runtime.forge_max_generations ?? "—")],
            ["workbuddy allowed", String(runtime.allow_workbuddy ?? false)],
            ["insecure loopback workers", String(runtime.allow_remote_insecure_loopback ?? false)],
          ]),
        ),
      ),
    ),
  );
}
