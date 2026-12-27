import { api, errorMessage } from "../api.js";
import {
  badge,
  btn,
  card,
  clear,
  emptyState,
  field,
  formError,
  h,
  input,
  modal,
  select,
  showFormError,
  statusBadge,
  table,
  textarea,
  toast,
  viewHeader,
  fmtTime,
} from "../ui.js";

const TEMPLATES = [
  { id: "general", name: "General", desc: "Balanced baseline harness for everyday tasks." },
  { id: "researcher", name: "Researcher", desc: "Evidence-driven investigation with structured notes." },
  { id: "security", name: "Security", desc: "Defensive audit posture and strict tool allowlists." },
  { id: "engineer", name: "Engineer", desc: "Implementation focused with verification guardrails." },
  { id: "supervisor", name: "Supervisor", desc: "Coordinates specialist roles in multi-agent mesh runs." },
];

export async function render(container, ctx) {
  const agents = await api("/agents?limit=200");
  clear(container);

  const openCreate = (template = "general") => {
    const name = input({ placeholder: "e.g. Release Analyst", maxlength: 80, required: true });
    const templateSelect = select(
      TEMPLATES.map((t) => [t.id, `${t.name} — ${t.desc}`]),
      { value: template },
    );
    const description = textarea("", { placeholder: "What is this agent responsible for?" });
    const errorBox = formError();
    const content = h(
      "form",
      { class: "stack", id: "agent-create-form" },
      h("div", { class: "form-grid" }, field("Name", name), field("Template", templateSelect), field("Description", description, "Optional free-form purpose.", "span-full")),
      errorBox,
    );
    modal({
      title: "Create agent from template",
      content,
      actions: [
        { label: "Cancel" },
        {
          label: "Create agent",
          tone: "primary",
          icon: "plus",
          onClick: async () => {
            showFormError(errorBox, "");
            if (!name.value.trim()) {
              showFormError(errorBox, "Name is required.");
              return false;
            }
            try {
              const created = await api("/agents", {
                method: "POST",
                body: { name: name.value.trim(), template: templateSelect.value, description: description.value.trim() },
              });
              toast(`Agent “${created.name}” created (v${created.current_version})`, "success");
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
    window.setTimeout(() => name.focus(), 30);
  };

  container.appendChild(
    viewHeader({
      eyebrow: "Build",
      title: "Agent Factory",
      subtitle: "Instantiate versioned agents with a validated c1–c8 harness surface. Every creation is audited.",
      actions: [btn("New agent", { tone: "primary", icon: "plus", onClick: () => openCreate("general") }), btn("Refresh", { icon: "refresh", onClick: () => ctx.reload() })],
    }),
  );

  const gallery = h("div", { class: "grid grid-auto" });
  TEMPLATES.forEach((template) => {
    const tile = h(
      "button",
      { class: "template-card", type: "button", onClick: () => openCreate(template.id) },
      h("div", { class: "row-between" }, h("strong", { text: template.name }), badge(template.id, "telemetry")),
      h("span", { text: template.desc }),
      h("span", { class: "mono", text: "Use template →" }),
    );
    gallery.appendChild(tile);
  });
  container.appendChild(card({ title: "Validated templates", desc: "Start from a known-good harness layout; customize later in the Harness Editor." }, gallery));

  const listCard = card(
    {
      title: "Workspace agents",
      desc: `${agents.length} agent${agents.length === 1 ? "" : "s"} registered in this workspace.`,
      flush: true,
    },
  );
  if (!agents.length) {
    listCard.appendChild(
      h(
        "div",
        { style: { padding: "16px" } },
        emptyState({
          title: "No agents in this workspace",
          message: "Pick a template above or create your first general-purpose agent to start evolving.",
          ctaLabel: "Create first agent",
          iconName: "factory",
          onCta: () => openCreate("general"),
        }),
      ),
    );
  } else {
    listCard.appendChild(
      table(
        [
          { label: "Name", render: (row) => h("div", null, h("span", { class: "primary-cell", text: row.name }), h("div", { class: "list-item-meta", text: row.description || "No description" })) },
          { label: "Template", render: (row) => badge(row.template, "telemetry") },
          { label: "Version", render: (row) => badge(`v${row.current_version}`, "accent") },
          { label: "Status", render: (row) => statusBadge(row.status || "active") },
          { label: "Updated", render: (row) => h("span", { class: "mono muted", text: fmtTime(row.updated_at) }) },
          {
            label: "Actions",
            render: (row) =>
              h(
                "div",
                { class: "row" },
                btn("Open in Explorer", { size: "sm", onClick: () => ctx.navigate("explorer") }),
                btn("Edit harness", { size: "sm", tone: "ghost", onClick: () => { window.location.hash = "#/harness"; } }),
              ),
          },
        ],
        agents,
      ),
    );
  }
  container.appendChild(h("div", { style: { marginTop: "16px" } }, listCard));
}
