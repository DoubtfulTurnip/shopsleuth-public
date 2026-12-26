const get = id => document.getElementById(id);
const csrf = document.querySelector('meta[name="csrf-token"]').content;
const status = get("identity-status");
const base = "/api/admin/identity";
let settings = null;
let usersPage = 1;
let busy = false;

async function api(path, body, confirmed = false) {
  const response = await fetch(path, body === undefined ? {} : {method: "POST",
    headers: {"Content-Type": "application/json", "X-CSRF-Token": csrf, ...(confirmed ? {"X-Confirm-Destructive":"yes"} : {})}, body: JSON.stringify(body)});
  const data = await response.json().catch(() => ({}));
  if ([401, 403].includes(response.status)) throw new Error("Administrator access may have expired. Choose Refresh my administrator access.");
  if (!response.ok) {
    const error = new Error(data.error || "This action could not be completed.");
    error.fields = data.fields || {};
    error.status = response.status;
    throw error;
  }
  return data;
}

function show(data) {
  settings = data;
  get("oidc-panel").hidden = false;
  get("oidc-issuer").value = data.issuer;
  get("oidc-callback").value = data.callback;
  get("oidc-discovery").value = data.discovery_url;
  get("oidc-web-client").value = data.web_client_allowed ? "Enabled" : "Disabled";
  get("oidc-deployment-only").value = data.deployment_only ? "Enabled" : "Disabled";
  get("oidc-admin-groups").value = data.admin_groups.join(", ") || "None";
  const sources = {
    admin: "WebUI", env: "OIDC_CLIENT_ID and OIDC_CLIENT_SECRET", recovery: "deployment recovery",
  };
  get("oidc-active").textContent = "Current client: " + data.current_id + " (" + sources[data.source] + ")";
  get("oidc-source-chip").textContent = data.client_lock ? "Deployment managed" : "Client configured";
  get("login-label-preview").textContent = data.login_label || "Sign in";
  get("oidc-recovery").value = data.recovery_id || "Not configured";
  get("oidc-recovery-secret").placeholder = data.recovery_id ? "Configured · hidden" : "Not configured";
  const lock = data.client_lock ? data.client_lock + " Redeploy after changing the environment." : null;
  get("oidc-client-source").textContent = lock || "Use the exact client ID from your provider. Saving changes creates a draft.";
  get("oidc-secret-source").textContent = data.client_lock?.includes("OIDC_CLIENT_SECRET")
    ? "Managed by OIDC_CLIENT_SECRET. The configured secret is never displayed."
    : lock || "Current secret is hidden. Supply the matching replacement secret only when changing client credentials.";
  get("oidc-client-id").value = data.candidate_id || data.current_id;
  get("oidc-secret").placeholder = data.client_lock ? "Configured (hidden)" : "Enter replacement secret";
  get("oidc-draft").textContent = data.candidate_id
    ? "Saved changes: " + data.candidate_id + (data.proof_ready ? ". Sign-in verified; apply when ready." : ". Test sign-in before applying.")
    : "No client draft.";
  get("oidc-workflow").hidden = !data.candidate_id;
  for (const control of get("oidc-form").elements) control.disabled = Boolean(data.client_lock);
  get("oidc-actions").hidden = !data.candidate_id;
  get("oidc-test").disabled = Boolean(data.client_lock);
  get("oidc-test").hidden = Boolean(data.proof_ready);
  get("oidc-activate").hidden = !data.proof_ready;
  get("oidc-discard").disabled = Boolean(data.client_lock);
  get("oidc-activate").disabled = Boolean(data.client_lock) || !data.proof_ready;
  const protocol = data.protocol;
  const draft = data.protocol_draft;
  get("oidc-protocol-form").hidden = false;
  const scopes = draft?.scopes || protocol.scopes.value;
  for (const [name, scope] of [["oidc-scope-email", "email"], ["oidc-scope-groups", "groups"]]) {
    get(name).checked = scopes.includes(scope);
    get(name).disabled = Boolean(protocol.scopes.lock);
  }
  get("oidc-prompt").value = draft?.prompt ?? protocol.prompt.value;
  get("oidc-prompt").disabled = Boolean(protocol.prompt.lock);
  for (const [field, id] of [["scopes", "oidc-scope-source"], ["prompt", "oidc-prompt-source"]]) {
    const record = protocol[field];
    const current = Array.isArray(record.value) ? record.value.join(" ") : record.value || "Provider default";
    const message = "Live: " + current + " (" + record.source + "). ";
    get(id).textContent = message + (record.lock ? record.lock + (record.lock === "Managed by " + record.env + "." ? " Remove " + record.env + " from deployment and redeploy to edit here." : "") : "Editable here. " + record.env + " in deployment takes priority.");
  }
  const protocolLocked = Boolean(protocol.scopes.lock && protocol.prompt.lock);
  get("oidc-protocol-save").disabled = protocolLocked;
  get("oidc-protocol-actions").hidden = !draft;
  get("oidc-protocol-workflow").hidden = !draft;
  if (draft) get("oidc-advanced").open = true;
  get("oidc-protocol-test").disabled = protocolLocked;
  get("oidc-protocol-test").hidden = Boolean(data.protocol_proof_ready);
  get("oidc-protocol-activate").hidden = !data.protocol_proof_ready;
  get("oidc-protocol-discard").disabled = protocolLocked;
  get("oidc-protocol-activate").disabled = protocolLocked || !data.protocol_proof_ready;
  get("oidc-protocol-draft").textContent = draft ? "Saved options: " + draft.scopes.join(" ") + "; prompt: " + (draft.prompt || "Provider default") + (data.protocol_proof_ready ? ". Verified; apply when ready." : ". Test before applying.") : "No protocol draft.";
  get("oidc-allowed-groups").value = data.allowed_groups.join(", ") || "None";
  get("allowed-groups-source").textContent = data.group_lock?.includes("OIDC_ALLOWED_GROUPS")
    ? "Deployment-owned · OIDC_ALLOWED_GROUPS fixes member access. Remove it and configure OIDC_ALLOWED_MEMBER_GROUPS in .env / Compose, then redeploy to manage access here."
    : "Deployment trust boundary · OIDC_ALLOWED_MEMBER_GROUPS. Change the approved choices in .env / Compose and redeploy.";
  const rows = get("identity-group-options");
  rows.replaceChildren();
  for (const group of data.allowed_groups) {
    const label = document.createElement("label");
    const checkbox = document.createElement("input");
    checkbox.type = "checkbox";
    checkbox.checked = data.member_groups.includes(group);
    checkbox.value = group;
    label.append(checkbox, " " + group);
    rows.append(label);
  }
  const groups = get("identity-groups");
  groups.hidden = false;
  get("oidc-groups-source").textContent = data.group_lock ? data.group_lock + " Redeploy after changing the environment." : "WebUI · Select from deployment-approved OIDC_ALLOWED_MEMBER_GROUPS.";
  for (const control of groups.elements) control.disabled = Boolean(data.group_lock);
}

function mutate(action, extra, message, confirmed = false) {
  if (!settings || busy) return;
  const locked = action.startsWith("protocol_") ? settings.protocol.scopes.lock && settings.protocol.prompt.lock : action === "groups" ? settings.group_lock : settings.client_lock;
  if (locked) return;
  busy = true;
  const form = action === "groups" ? get("identity-groups") : action.startsWith("protocol_") ? get("oidc-protocol-form") : get("oidc-form");
  const localStatus = get(action === "groups" ? "oidc-groups-status" : action.startsWith("protocol_") ? "oidc-protocol-status" : "oidc-client-status");
  localStatus.textContent = "Saving.";
  fieldFeedback.clearForm(form);
  api(base, {revision: settings.revision, action, ...extra}, confirmed)
    .then(data => {show(data); localStatus.textContent = message; if (action === "stage") get("oidc-secret").value = "";})
    .catch(error => {
      localStatus.textContent = error.message;
      fieldFeedback.show(form,error.fields);
      if (action === "stage" && error.status !== 400) get("oidc-secret").value = "";
    })
    .finally(() => {busy = false;});
}
get("oidc-copy-callback").addEventListener("click", async () => {
  if (!settings) return;
  const output = get("oidc-copy-status");
  try {
    await navigator.clipboard.writeText(settings.callback);
    output.textContent = "Callback URL copied.";
  } catch {
    output.textContent = "Could not copy automatically. Copy this URL: " + settings.callback;
  }
});
get("oidc-discovery-test").addEventListener("click", async () => {
  const button = get("oidc-discovery-test");
  const output = get("oidc-discovery-status");
  button.disabled = true;
  output.textContent = "Checking provider discovery...";
  try { output.textContent = (await api(base + "/discovery", {})).message; }
  catch (error) { output.textContent = error.message; }
  finally { button.disabled = false; }
});
get("oidc-form").addEventListener("submit", async event => {
  event.preventDefault();
  if (settings?.candidate_id && !await confirmAction("Replace saved draft?", "The previous draft and its verification will be discarded.", "Replace draft")) return;
  const field = get("oidc-secret");
  mutate("stage", {client_id: get("oidc-client-id").value.trim(), client_secret: field.value},
    "Draft saved. Live sign-in is unchanged; verify it with the provider.", true);
});
get("oidc-discard").addEventListener("click", async () => {
  if (await confirmAction("Discard OIDC draft?", "The stored draft credentials and verification will be removed. Current sign-in is unchanged.", "Discard draft")) mutate("discard", {}, "Draft discarded.", true);
});
get("oidc-activate").addEventListener("click", async () => {
  if (await confirmAction("Activate verified OIDC client?", "New sign-ins will use the verified replacement client.", "Activate client")) mutate("activate", {}, "Verified client activated.", true);
});
get("oidc-test").addEventListener("click", async () => {
  if (busy || !settings || settings.client_lock) return;
  busy = true;
  status.textContent = "Opening the provider for verification…";
  try {
    const data = await api(base + "/test", {});
    window.location.assign(data.url);
  } catch (error) {
    get("oidc-client-status").textContent = error.message;
    busy = false;
  }
});
get("oidc-protocol-form").addEventListener("submit", async event => {
  event.preventDefault();
  if (!settings || busy) return;
  if (settings.protocol_draft && !await confirmAction("Replace protocol draft?", "The previous draft and verification will be discarded. Live sign-in is unchanged.", "Replace draft")) return;
  const changes = {};
  if (!settings.protocol.scopes.lock) {
    changes.scopes = ["openid", "profile"];
    if (get("oidc-scope-email").checked) changes.scopes.push("email");
    if (get("oidc-scope-groups").checked) changes.scopes.push("groups");
  }
  if (!settings.protocol.prompt.lock) changes.prompt = get("oidc-prompt").value;
  mutate("protocol_stage", {changes}, "Protocol draft saved. Live sign-in is unchanged.", true);
});
get("oidc-protocol-test").addEventListener("click", async () => {
  if (busy || !settings?.protocol_draft) return;
  busy = true;
  get("oidc-protocol-status").textContent = "Opening the provider to test these options.";
  try {
    const data = await api(base + "/test", {kind: "protocol"});
    window.location.assign(data.url);
  } catch (error) {
    get("oidc-protocol-status").textContent = error.message;
    busy = false;
  }
});
get("oidc-protocol-activate").addEventListener("click", async () => {
  if (await confirmAction("Activate verified protocol?", "New sign-ins will use the verified scopes and login prompt. Existing sessions are unchanged.", "Activate protocol")) mutate("protocol_activate", {}, "Verified protocol activated.", true);
});
get("oidc-protocol-discard").addEventListener("click", async () => {
  if (await confirmAction("Discard protocol draft?", "Live sign-in is unchanged.", "Discard protocol")) mutate("protocol_discard", {}, "Protocol draft discarded.", true);
});
get("identity-groups").addEventListener("submit", async event => {
  event.preventDefault();
  const groups = Array.from(get("identity-group-options").querySelectorAll("input:checked"), node => node.value);
  if (await confirmAction("Change member access?", "These changes can remove access for existing members at their next sign-in.", "Save member access")) mutate("groups", {groups}, "Member access saved for future sign-ins.", true);
});
get("identity-groups-reset").addEventListener("click", async () => {
  if (await confirmAction("Restore deployment groups?", "The saved member-group restriction will be removed.", "Restore defaults")) mutate("groups", {groups: null}, "Deployment groups restored.", true);
});

async function users(page) {
  const report = get("users-status");
  try {
    const data = await api(base + "/users?page=" + page);
    usersPage = data.page;
    const list = get("identity-users");
    list.replaceChildren();
    for (const user of data.users) {
      const row = document.createElement("li");
      const name = document.createElement("strong");
      name.textContent = user.label;
      const detail = document.createElement("small");
      detail.textContent = (user.role === "admin" ? "Admin" : user.role === "revoked" ? "No access" : "Member") + " | "
        + new Date(user.last_seen * 1000).toLocaleString("en-NZ");
      row.append(name, detail);
      if (user.groups) {
        const membership = document.createElement("details");
        const summary = document.createElement("summary");
        summary.textContent = "Matching groups";
        const groups = document.createElement("small");
        groups.textContent = user.groups.join(", ") || "None";
        membership.append(summary, groups);
        row.append(membership);
      }
      list.append(row);
    }
    get("users-pager").hidden = page === 1 && !data.has_more;
    get("users-prev").disabled = page === 1;
    get("users-next").disabled = !data.has_more;
    report.textContent = data.users.length ? "Page " + page : "No app users have been recorded yet.";
  } catch (error) { report.textContent = error.message; }
}
get("users-prev").addEventListener("click", () => users(usersPage - 1));
get("users-next").addEventListener("click", () => users(usersPage + 1));
users(1);
api(base).then(data => {
  show(data);
  const trial = new URLSearchParams(window.location.search).get("trial");
  status.textContent = trial === "verified" ? "Verified as the same administrator. Live sign-in has not changed." :
    trial === "failed" ? "Verification failed. The active configuration is unchanged." :
    "";
}).catch(error => {status.textContent = error.message;});

const iconForm = get("login-icon-form");
const iconStatus = get("login-icon-status");
let iconSettings;
function showIcon(data) {
  iconSettings = data;
  iconForm.hidden = false;
  const locked = Boolean(data.env);
  get("login-icon-source").textContent = locked
    ? "Managed by " + data.env + ". Remove it from deployment and redeploy to edit here."
    : "Source: " + data.source + ". Upload an image; only a small, locally stored raster copy is displayed.";
  get("login-icon-preview").hidden = !data.configured;
  if (data.configured) get("login-icon-preview").src = "/login-icon?v=" + Date.now();
  get("login-icon-remove").disabled = locked || !data.configured;
  get("login-icon-file").disabled = locked;
  iconForm.querySelector('button[type="submit"]').disabled = locked;
}
async function setIcon(image, confirmed=false) {
  if (!iconSettings || iconSettings.env) return;
  iconStatus.textContent = "Saving icon.";
  try {
    showIcon(await api("/api/admin/login-icon", {image}, confirmed));
    get("login-icon-file").value = "";
    iconStatus.textContent = image === null ? "Icon removed." : "Icon saved.";
  } catch (error) { iconStatus.textContent = error.message; }
}
iconForm.addEventListener("submit", async event => {
  event.preventDefault();
  const file = get("login-icon-file").files[0];
  if (!file || file.size > 256 * 1024) {
    iconStatus.textContent = "Choose a PNG, JPEG or WebP image under 256 KB.";
    return;
  }
  const replacing = Boolean(iconSettings?.configured);
  if (replacing && !await confirmAction("Replace login icon?", "The current image will be replaced.", "Replace icon")) return;
  const reader = new FileReader();
  reader.onload = () => setIcon(String(reader.result).split(",")[1], replacing);
  reader.onerror = () => {iconStatus.textContent = "Could not read the image.";};
  reader.readAsDataURL(file);
});
get("login-icon-remove").addEventListener("click", async () => {
  if (await confirmAction("Remove login icon?", "The saved image will be removed.", "Remove icon")) await setIcon(null, true);
});
api("/api/admin/login-icon").then(showIcon).catch(error => {
  iconForm.hidden = false;
  iconStatus.textContent = error.message;
  for (const field of iconForm.elements) field.disabled = true;
});
