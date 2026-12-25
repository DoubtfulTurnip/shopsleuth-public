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
  if ([401, 403].includes(response.status)) throw new Error("Sign in again with administrator access.");
  if (!response.ok) throw new Error(data.error || "This action could not be completed.");
  return data;
}

function show(data) {
  settings = data;
  get("oidc-panel").hidden = false;
  get("oidc-issuer").textContent = data.issuer + " (set by OIDC_ISSUER)";
  get("oidc-callback").textContent = data.callback + " (set by APP_URL)";
  get("oidc-admin-groups").textContent = (data.admin_groups.join(", ") || "None") + " (set by OIDC_ADMIN_GROUPS)";
  const sources = {
    admin: "WebUI", env: "OIDC_CLIENT_ID and OIDC_CLIENT_SECRET", recovery: "deployment recovery",
  };
  get("oidc-active").textContent = data.current_id + " (" + sources[data.source] + ")";
  get("oidc-recovery").textContent = data.recovery_id
    ? data.recovery_id + " (set by OIDC_RECOVERY_CLIENT_ID; secret set by OIDC_RECOVERY_CLIENT_SECRET)"
    : "Not configured";
  get("oidc-client-source").textContent = data.client_lock || "WebUI credentials apply after verification and activation.";
  get("oidc-draft").textContent = data.candidate_id || "No draft";
  for (const control of get("oidc-form").elements) control.disabled = Boolean(data.client_lock);
  get("oidc-actions").hidden = !data.candidate_id;
  get("oidc-test").disabled = Boolean(data.client_lock);
  get("oidc-discard").disabled = Boolean(data.client_lock);
  get("oidc-activate").disabled = Boolean(data.client_lock) || !data.proof_ready;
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
  get("oidc-groups-source").textContent = data.group_lock || "WebUI can narrow the groups approved by OIDC_ALLOWED_MEMBER_GROUPS.";
  for (const control of groups.elements) control.disabled = Boolean(data.group_lock);
}

function mutate(action, extra, message, confirmed = false) {
  if (!settings || busy || (action === "groups" ? settings.group_lock : settings.client_lock)) return;
  busy = true;
  status.textContent = "Saving…";
  api(base, {revision: settings.revision, action, ...extra}, confirmed)
    .then(data => {show(data); status.textContent = message;})
    .catch(error => {status.textContent = error.message;})
    .finally(() => {busy = false;});
}
get("oidc-form").addEventListener("submit", async event => {
  event.preventDefault();
  if (settings?.candidate_id && !await confirmAction("Replace saved draft?", "The previous draft and its verification will be discarded.", "Replace draft")) return;
  const field = get("oidc-secret");
  mutate("stage", {client_id: get("oidc-client-id").value.trim(), client_secret: field.value},
    "Draft saved. Live sign-in is unchanged; verify it with Authentik.", true);
  field.value = "";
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
  status.textContent = "Opening Authentik for verification…";
  try {
    const data = await api(base + "/test", {});
    window.location.assign(data.url);
  } catch (error) {
    status.textContent = error.message;
    busy = false;
  }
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
      detail.textContent = (user.role === "admin" ? "Admin" : "Member") + " · "
        + new Date(user.last_seen * 1000).toLocaleString("en-NZ") + " · " + user.reference;
      row.append(name, detail);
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
