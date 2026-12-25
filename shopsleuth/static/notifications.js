const csrf = document.querySelector('meta[name="csrf-token"]').content;
const base = "/api/admin/notifications";
const statusLine = document.getElementById("notification-status");
const forms = [...document.querySelectorAll("form[data-channel]")];
let data, busy = false;
async function api(path, body, confirmed = false) {
  const response = await fetch(path, body === undefined ? {} : {
    method:"POST", headers:{"Content-Type":"application/json","X-CSRF-Token":csrf,...(confirmed ? {"X-Confirm-Destructive":"yes"} : {})}, body:JSON.stringify(body)
  });
  const result = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = new Error(result.error || ({
      rate_limited:"Wait one minute before another test.", not_configured:"Save a complete configuration first.",
      failed:"Test could not be delivered. Check the destination and credentials."
    }[result.outcome] || "Unable to complete this action. Sign in again if needed."));
    error.fields = result.fields || {};
    error.status = response.status;
    throw error;
  }
  return result;
}
function show(value) {
  data = value;
  for (const form of forms) {
    const row = data.channels[form.dataset.channel];
    form.hidden = false;
    for (const input of form.elements) {
      if (!input.name) continue;
      const field = input.name;
      input.disabled = Boolean(row.locks[field]);
      if (input.name === "enabled") input.checked = row.enabled;
      else if (input.name === "secret") {
        input.value = "";
        input.placeholder = row.credential_configured ? "Already set. Leave blank to keep." : "Not configured";
      } else if (input.name === "endpoint") {
        const choices = document.getElementById(form.dataset.channel + "-destinations");
        const values = [...new Set([...row.endpoint_choices, row.endpoint, row.endpoint_draft])].filter(Boolean);
        choices.replaceChildren(...values.map(choice => new Option(choice, choice)));
        input.value = row.endpoint || row.endpoint_draft || "";
      } else input.value = row[input.name] || "";
      input.dataset.initial = input.type === "checkbox" ? String(input.checked) : input.value;
      const help = form.querySelector('[data-source="'+input.name+'"]');
      const source = row.sources[field] === "default" && input.type !== "checkbox" && !input.value && !(field === "secret" && row.credential_configured) ? "unset" : row.sources[field];
      showFieldSource(input, { hint: help, source, variable: row.locks[field],
        detail: field === "endpoint" && row.endpoint_choices.length === 0 && !row.locks[field] ?
          "Save a draft here; deployment approval and the network route are required before sending." : "",
        credential: field === "secret" ? row.credential_configured : null });

    }
    form.querySelector(".provider-status").textContent = row.active ? "Alerts enabled" : (row.configured ? "Configured, alerts off" : row.endpoint_draft ? "Draft destination (not approved)" : "Not yet configured");
    form.querySelector(".test").disabled = !row.configured;
    form.querySelector("[data-disable]").disabled = !row.enabled || Boolean(row.locks.enabled);
    form.querySelector("[data-remove]").disabled = !row.credential_configured || Boolean(row.locks.secret || (row.locks.enabled && row.enabled));
    form.querySelector(".last-attempt").textContent = row.last_attempt ? "Last attempt: "+row.last_attempt.outcome+" · "+new Date(row.last_attempt.attempted*1000).toLocaleString() : "No delivery attempts yet.";
  }
}
for (const form of forms) {
  form.addEventListener("submit", async event => {
    event.preventDefault(); if (!data || busy) return;
    const changes={};
    for (const input of form.elements) {
      if (!input.name || input.disabled) continue;
      if (input.name === "secret" && !input.value) continue;
      if (input.name !== "secret" && (input.type === "checkbox" ? String(input.checked) : input.value) === input.dataset.initial) continue;
      changes[input.name] = input.type === "checkbox" ? input.checked : input.value;
    }
    if (!Object.keys(changes).length) {statusLine.textContent="No settings changed."; return;}
    const disabling = changes.enabled === false;
    const replacesCredential = Boolean(changes.secret && data.channels[form.dataset.channel].credential_configured);
    const clearsDestination = changes.endpoint === "";
    if ((replacesCredential || clearsDestination) && !await confirmAction(replacesCredential ? "Replace credential?" : "Remove destination?", "The saved configuration will be overwritten.", "Confirm change")) return;
    if (disabling && !await confirmAction("Disable alerts?", "This channel will no longer send operational alerts.", "Disable alerts")) {
      form.elements.enabled.checked = true; return;
    }
    await save(form, changes, disabling || replacesCredential || clearsDestination);
  });
  for (const button of form.querySelectorAll("[data-disable], [data-remove]")) {
    button.addEventListener("click", async () => {
      if (button.disabled || busy) return;
      const removing = button.hasAttribute("data-remove");
      if (!await confirmAction(removing ? "Remove credential and disable alerts?" : "Disable alerts?",
        removing ? "The stored credential is permanently removed and alerts will stop." : "Saved settings remain, but this channel stops sending alerts.",
        removing ? "Remove and disable" : "Disable alerts")) return;
      const changes = removing ? {clear_secret:true} : {enabled:false};
      if (removing && !data.channels[form.dataset.channel].locks.enabled) changes.enabled = false;
      await save(form, changes, true);
    });
  }
  form.querySelector(".test").addEventListener("click", async () => {
    if (busy || !data || !await confirmAction("Send test notification?", "A real message will be sent to the saved destination.", "Send test")) return;
    busy=true;
    try {await api(base+"/test",{channel:form.dataset.channel});show(await api(base));statusLine.textContent="Test sent.";}
    catch(error){statusLine.textContent=error.message;}
    finally{busy=false;}
  });
}
async function save(form, changes, confirmed) {
  if (busy) return;
  busy=true;
  fieldFeedback.clearForm(form);
  let validationError = null;
  try {show(await api(base,{revision:data.revision,channel:form.dataset.channel,changes},confirmed));statusLine.textContent="Settings saved.";}
  catch (error) {
    statusLine.textContent=error.message;
    if (error.status === 400) validationError = error;
    fieldFeedback.show(form,error.fields);
  }
  finally {if (!validationError) form.elements.secret.value="";busy=false;}
}
api(base).then(value=>{show(value); statusLine.textContent="";}).catch(error=>statusLine.textContent=error.message);
