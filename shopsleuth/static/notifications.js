const csrf = document.querySelector('meta[name="csrf-token"]').content;
const base = "/api/admin/notifications";
const statusLine = document.getElementById("notification-status");
const forms = [...document.querySelectorAll("form[data-channel]")];
let data, busy = false;
async function api(path, body) {
  const response = await fetch(path, body === undefined ? {} : {
    method:"POST", headers:{"Content-Type":"application/json","X-CSRF-Token":csrf}, body:JSON.stringify(body)
  });
  const result = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(result.error || ({
    rate_limited:"Wait one minute before another test.", not_configured:"Save a complete configuration first.",
    failed:"Test could not be delivered. Check the destination and credentials."
  }[result.outcome] || "Unable to complete this action. Sign in again if needed."));
  return result;
}
function show(value) {
  data = value;
  for (const form of forms) {
    const row = data.channels[form.dataset.channel];
    form.hidden = false;
    for (const input of form.elements) {
      if (!input.name) continue;
      const field = input.name === "clear_secret" ? "secret" : input.name;
      input.disabled = Boolean(row.locks[field]);
      if (input.name === "enabled") input.checked = row.enabled;
      else if (input.name === "clear_secret") input.checked = false;
      else if (input.name === "secret") {
        input.value = "";
        input.placeholder = row.credential_configured ? "Already set. Leave blank to keep." : "Not configured";
      } else if (input.name === "endpoint") {
        const choices = document.getElementById(form.dataset.channel + "-destinations");
        const values = [...new Set([...row.endpoint_choices, row.endpoint, row.endpoint_draft])].filter(Boolean);
        choices.replaceChildren(...values.map(choice => new Option(choice, choice)));
        input.value = row.endpoint || row.endpoint_draft || "";
      } else input.value = row[input.name] || "";
      const help = form.querySelector('[data-source="'+input.name+'"]');
      if (help) help.textContent = row.locks[field] ? "Set by "+row.locks[field]+". Remove it there and redeploy to edit." :
        (field === "endpoint" && row.endpoint_choices.length === 0 ? "Save a draft here; deployment approval and the network route are required before sending." : "Source: "+row.sources[field]);
    }
    form.querySelector(".provider-status").textContent = row.active ? "Alerts enabled" : (row.configured ? "Configured, alerts off" : row.endpoint_draft ? "Draft destination (not approved)" : "Not yet configured");
    form.querySelector(".test").disabled = !row.configured;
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
      if (input.name === "clear_secret" && !input.checked) continue;
      changes[input.name] = input.type === "checkbox" ? input.checked : input.value;
    }
    if (!Object.keys(changes).length) return;
    busy=true;
    try {show(await api(base,{revision:data.revision,channel:form.dataset.channel,changes}));statusLine.textContent="Settings saved.";}
    catch (error) {statusLine.textContent=error.message;}
    finally {form.elements.secret.value="";busy=false;}
  });
  form.querySelector(".test").addEventListener("click", async () => {
    if (busy || !data || !window.confirm("Send a test to the saved destination now?")) return;
    busy=true;
    try {await api(base+"/test",{channel:form.dataset.channel});show(await api(base));statusLine.textContent="Test sent.";}
    catch(error){statusLine.textContent=error.message;}
    finally{busy=false;}
  });
}
api(base).then(value=>{show(value); statusLine.textContent="";}).catch(error=>statusLine.textContent=error.message);
