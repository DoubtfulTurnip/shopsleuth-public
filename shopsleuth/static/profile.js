const status = document.querySelector("#profile-status");
const container = document.querySelector("#profile-providers");
const identity = document.querySelector("#profile-identity");
const csrf = document.querySelector('meta[name="csrf-token"]').content;
const labels = {brave: "Brave Search", web_risk: "Google Web Risk", urlscan: "urlscan.io public history", checkphish: "CheckPhish active scan", urlscan_private: "urlscan.io private scan", openrouter: "OpenRouter", openai: "OpenAI (direct)", groq: "Groq (direct)",
  firecrawl: "Firecrawl", browserless: "Browserless", browserless_cloud: "Browserless Cloud"};
let revision = null;
let saving = false;

async function request(body, endpoint = "/api/profile", confirmed = false) {
  const options = body ? {method: "POST", headers: {"Content-Type": "application/json", "X-CSRF-Token": csrf, ...(confirmed ? {"X-Confirm-Destructive":"yes"} : {})}, body: JSON.stringify(body)} : {};
  const response = await fetch(endpoint, options);
  const result = await response.json();
  if (!response.ok) {
    const error = new Error(result.error || "Could not load your profile.");
    error.fields = result.fields || {};
    error.status = response.status;
    throw error;
  }
  return result;
}
function render(data) {
  revision = data.revision;
  if (data.identity.label) identity.textContent = data.identity.label + " (" + (data.identity.role === "admin" ? "Admin" : "Member") + ")";
  container.replaceChildren();
  for (const [name, provider] of Object.entries(data.providers)) {
    const form = document.createElement("form");
    form.className = "integration-settings";
    const heading = document.createElement("h3");
    heading.textContent = labels[name] || name;
    const hint = document.createElement("p");
    hint.className = "provider-status";
    hint.textContent = (provider.personal ? "Personal key saved" : provider.global_configured ? "Using the administrator’s key" : "No saved key")
      + (provider.enabled ? "" : " · Service off");
    const label = document.createElement("label");
    label.textContent = "Your new API key";
    const input = document.createElement("input");
    input.type = "password"; input.name = "secret"; input.autocomplete = "new-password"; input.minLength = 8; input.pattern = "[!-~]{8,512}";
    input.maxLength = 512; input.required = true; input.placeholder = "Enter new key";
    label.append(input);
    const save = document.createElement("button");
    save.type = "submit"; save.textContent = "Save key";
    const clear = document.createElement("button");
    clear.type = "button"; clear.className = "danger"; clear.textContent = "Remove personal key";
    clear.disabled = !provider.personal;
    form.append(heading, hint, label, save, " ", clear);
    form.addEventListener("submit", async event => {
      event.preventDefault();
      if (provider.personal && !await confirmAction("Replace personal key?", "This will replace your current saved key.", "Replace key")) return;
      change(name, input.value, input);
    });
    clear.addEventListener("click", async () => {
      if (await confirmAction("Remove personal key?", "Your checks will use the administrator’s key, if available.", "Remove key")) change(name, null, input);
    });
    container.append(form);
  }
}
async function change(name, value, input) {
  if (saving) return;
  saving = true;
  fieldFeedback.clear(input);
  status.textContent = "Saving…";
  try {
    render(await request({revision, keys: {[name]: value}}, "/api/profile", value === null));
    input.value = "";
    status.textContent = value === null ? "Personal key removed." : "Personal key saved.";
  } catch (error) {
    status.textContent = error.message;
    if (error.status === 400 && value !== null) {
      fieldFeedback.mark(input,error.fields.secret || error.message);
      fieldFeedback.focus(input);
    } else input.value = "";
  } finally { saving = false; }
}
request().then(data => { render(data); status.textContent = ""; })
  .catch(error => { status.textContent = error.message; });

const statistics = document.querySelector("#statistics-form");
const statisticsStatus = document.querySelector("#statistics-status");
const participation = statistics.elements.enabled;
const saveStatistics = statistics.querySelector("button");
const statsEndpoint = "/api/profile/statistics";
request(undefined, statsEndpoint).then(data => {
  participation.checked = data.enabled;
  participation.dataset.initial = String(data.enabled);
  participation.disabled = false;
  saveStatistics.disabled = false;
  statisticsStatus.textContent = "";
}).catch(error => { statisticsStatus.textContent = error.message; });
statistics.addEventListener("submit", async event => {
  event.preventDefault();
  if (!participation.checked && participation.dataset.initial === "true" &&
      !await confirmAction("Leave community statistics?", "Your saved contributions will be removed from the shared totals. You can choose to contribute again later.", "Remove contributions")) {
    participation.checked = true; return;
  }
  saveStatistics.disabled = true;
  statisticsStatus.textContent = "Saving…";
  try {
    const data = await request({enabled: participation.checked}, statsEndpoint, !participation.checked);
    participation.checked = data.enabled;
    participation.dataset.initial = String(data.enabled);
    statisticsStatus.textContent = "Preference saved.";
  } catch(error) {
    statisticsStatus.textContent = error.message;
  } finally { saveStatistics.disabled = false; }
});
