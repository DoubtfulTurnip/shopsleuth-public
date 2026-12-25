// Shared field-level provenance: show ownership without revealing credentials.
function showFieldSource(control, { source, variable = "", detail = "", hint = null,
  credential = null, unavailable = false } = {}) {
  if (!control) return;
  const id = "ownership-" + (control.form.dataset.provider || control.form.dataset.channel || control.form.id) + "-" + control.name;
  const tag = hint || document.getElementById(id) || document.createElement("span");
  if (!tag.id) tag.id = id;
  tag.classList.add("ownership-note", "field-source");
  if (!tag.isConnected) (control.closest("label") || control).after(tag);
  const description = new Set((control.getAttribute("aria-describedby") || "").split(/\s+/).filter(Boolean));
  description.add(tag.id);
  control.setAttribute("aria-describedby", [...description].join(" "));
  const state = variable ? "env" : unavailable ? "unavailable" : (source || "unset");
  const labels = { env: "Environment · locked", admin: "Admin saved", default: "Built-in default",
    unset: "Not set", unavailable: "Unavailable" };
  const badge = document.createElement("span");
  badge.className = "source-badge";
  badge.dataset.source = state;
  badge.textContent = labels[state] || labels.unset;
  tag.replaceChildren(badge);
  const explanation = document.createElement("span");
  explanation.className = "source-explanation";
  if (variable) {
    const code = document.createElement("code");
    code.textContent = variable;
    explanation.append("Configured by ", code, " in .env / Compose. Remove it and redeploy to edit here.");
  }
  if (credential !== null) explanation.append(" " + (credential ? "Credential configured; value hidden." : "No credential configured.") + (!variable && credential && !unavailable ? " Leave blank to retain the existing value." : ""));
  if (detail) explanation.append(" " + detail);
  if (explanation.textContent) tag.append(explanation);
  tag.hidden = false;
}
