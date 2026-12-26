const statusText = document.querySelector("#settings-status");
const forms = Array.from(document.querySelectorAll(".integration-settings[data-provider]"));
const csrfToken = document.querySelector('meta[name="csrf-token"]').content;
const editableFields = ["model", "input_usd_per_million", "output_usd_per_million",
  "max_estimated_usd", "endpoint", "priority", "monthly_limit", "daily_limit", "api_version"];
const numberFields = new Set(["priority", "monthly_limit", "daily_limit"]);
const sourceLabels = {env: "deployment environment (.env / Compose)", admin: "admin panel",
  default: "built-in default", unset: "not set"};
const fieldLabels = {model: "Model", input_usd_per_million: "Input price", output_usd_per_million: "Output price",
  max_estimated_usd: "Cost cap", endpoint: "Endpoint", priority: "Priority", monthly_limit: "Monthly cap", daily_limit: "Daily scan cap", api_version: "API version"};
let revision = null;
const appearance = document.querySelector("#appearance-form");
const appearanceStatus = document.querySelector("#appearance-status");
const appForm = document.querySelector("#app-settings");
const appStatus = document.querySelector("#app-settings-status");
const resetAppLimits = document.querySelector("#reset-app-limits");
const appFields = ["max_active_jobs", "jobs_per_hour", "retailer_read_seconds"];
const healthDetails = document.querySelector("#health-details");
const healthStatus = document.querySelector("#health-status");
const refreshHealth = document.querySelector("#refresh-health");

const localProviders = new Set(["searxng", "ollama", "firecrawl", "browserless"]);

function lockField(control, variable, editable, hint = null, detail = "", source = "unset", credential = null) {
  if (!control) return;
  const locked = Boolean(variable || detail);
  control.dataset.locked = locked || !editable ? "1" : "0";
  control.disabled = locked || !editable;
  showFieldSource(control, {source, variable, detail, hint, credential, unavailable: !editable});
}

function updateEndpoint(form, provider) {
  if (!localProviders.has(form.dataset.provider)) return;
  let input = form.elements.endpoint;
  if (!input) {
    const label = document.createElement("label");
    label.textContent = "Approved endpoint";
    input = document.createElement("select");
    input.name = "endpoint";
    label.append(input);
    form.elements.enabled.closest("label").after(label);
  }
  const options = new Set(["", ...provider.endpoint_choices]);
  if (provider.endpoint) options.add(provider.endpoint);
  if (input.tagName === "INPUT") {
    const list = document.getElementById(input.getAttribute("list"));
    list.replaceChildren(...Array.from(options).filter(Boolean).map(value => new Option(value, value)));
  } else {
    input.replaceChildren(...Array.from(options, value => new Option(value || "Not configured", value)));
  }
}

function restoreForm(form) {
  for (const control of form.elements) control.disabled = control.dataset.locked === "1";
}

function lockAppButtons(form, enabled) {
  for (const control of form.querySelectorAll("button")) {
    control.dataset.locked = enabled ? "0" : "1";
    control.disabled = !enabled;
  }
}

function show(settings) {
  revision = settings.revision;
  appForm.hidden = false;
  appearance.hidden = false;
  const login = settings.app.login_button_text;
  appearance.elements.login_button_text.value = login.value;
  const labelHint = document.querySelector("#login-label-source");
  lockField(appearance.elements.login_button_text, login.env, settings.editable, labelHint,
    login.env && login.invalid ? "The app is using a safe default because this value is invalid." : "", login.source);
  lockAppButtons(appearance, settings.editable && !login.env);
  for (const field of appFields) {
    const control = appForm.elements[field];
    const value = settings.app[field];
    control.value = value.value;
    control.dataset.initial = control.value;
    const hint = appForm.querySelector(`[data-origin="${field}"]`);
    lockField(control, value.env, settings.editable, hint,
      value.env && value.invalid ? "The app is using a safe default because this value is invalid." : "", value.source);

  }
  lockAppButtons(appForm, settings.editable && appFields.some(field => !settings.app[field].env));
  for (const form of forms) {
    const provider = settings.providers[form.dataset.provider];
    form.hidden = false;
    const card = form.closest("details");
    card.hidden = false;
    const chip = card.querySelector(".provider-state");
    chip.textContent = !settings.editable ? "Unavailable" : provider.conflict ? "Conflicting env" : provider.active ? "Active" : provider.enabled ? "Not ready" : "Off";
    chip.dataset.active = String(provider.active);
    const status = form.querySelector(".provider-status");
    const details = [!settings.editable ? "Storage unavailable" : provider.active ? "Active"
      : provider.enabled ? "Enabled but not available" : "Off"];
    details.push("Switch: " + sourceLabels[provider.enabled_source]);
    if (provider.conflict) details.push("Choose only one AI provider in deployment.");
    updateEndpoint(form, provider);
    if (provider.field_sources.secret) {
      details.push("Credential: " + (provider.credential_configured ? "set" : "not set")
        + " (" + sourceLabels[provider.field_sources.secret] + ")");
    }
    if (provider.mode) details.push("Mode: " + provider.mode);
    if (provider.endpoint_draft) details.push("Saved draft: " + provider.endpoint_draft + (provider.probe_only ? " (connection test approved; rendering not approved)" : " (not approved for use)"));
    else if (provider.probe_only) details.push("Connection test approved; rendering requires network isolation.");
    else if (provider.endpoint_draft_allowed && provider.endpoint_requires_allowlist) details.push("Save a private URL as a draft. Deployment approval and isolation are required to use it.");
    for (const [name, label] of Object.entries(fieldLabels)) {
      const source = provider.field_sources[name];
      if (!source) continue;
      const value = provider[name];
      details.push(label + ": " + (value === "" ? "not set" : String(value)) + " (" + sourceLabels[source] + ")");
    }
    if (["firecrawl", "browserless"].includes(form.dataset.provider)) {
      const name = form.dataset.provider === "firecrawl" ? "Firecrawl" : "Browserless";
      const lines = [];
      if (!settings.editable) lines.push("Settings storage unavailable.");
      else if (provider.active) lines.push(name + " is enabled. Approved network-isolated endpoint; connection and render results are separate.");
      else if (provider.configured) lines.push(name + " is ready to enable.");
      else if (provider.endpoint_draft) lines.push("Saved draft: " + provider.endpoint_draft + ".");
      else lines.push("No approved rendering endpoint.");
      if (provider.probe_only) lines.push("Connection testing is allowed; rendering is blocked until network isolation is verified.");
      else if (!provider.endpoint) lines.push("Your deployment administrator must approve an exact service URL and verify renderer egress isolation.");
      if (form.dataset.provider === "firecrawl") {
        lines.push(provider.credential_configured ? "API key configured." : "No API key set. This is normal for a self-hosted Firecrawl instance without authentication.");
      } else {
        lines.push(provider.credential_configured ? "Token configured." : "No token set. A token is required if server authentication is enabled.");
      }
      status.textContent = lines.join(" ");
    } else if (form.dataset.provider === "browserless_cloud") {
      const region = Array.from(form.elements.endpoint.options).find(option => option.value === provider.endpoint);
      status.textContent = (provider.active ? "Enabled." : provider.enabled ? "Enabled but not ready." : "Off.") +
        (region ? " Saved region: " + region.text + "." : " Select a valid region.") +
        (provider.credential_configured ? " Token saved." : " Add an account token before testing.");
    } else if (["openrouter", "openai", "groq"].includes(form.dataset.provider)) {
      status.textContent = (provider.active ? "Active." : "Off.") + " " +
        (provider.missing.length ? "Required before enabling: " + provider.missing.join(", ") + "." : "Ready to enable. Configuration complete.") +
        " Credential: " + (provider.credential_configured ? "set" : "not set") + ".";
    } else status.textContent = details.join(" · ");
    form.elements.enabled.checked = provider.enabled;
    form.elements.enabled.dataset.initial = String(provider.enabled);
    if (form.elements.secret) {
      form.elements.secret.value = "";
      form.elements.secret.dataset.configured = String(provider.credential_configured);
    }

    for (const field of editableFields) {
      const input = form.elements[field];
      if (!input) continue;
      if (field === "model" && input.matches("[data-openrouter-model-list]") && provider.model &&
          !Array.from(input.options).some(option => option.value === provider.model)) {
        input.add(new Option(provider.model + " (saved model)", provider.model));
      }
      input.value = field === "endpoint" && provider.endpoint_draft ? provider.endpoint_draft : provider[field] ?? "";
      input.dataset.initial = input.value;
    }
    for (const item of form.elements) {
      if (!item.name) continue;
      const field = item.name;
      const endpointHint = field === "endpoint" && provider.endpoint_requires_allowlist && !provider.endpoint_draft_allowed
        ? "No approved endpoint. Set SHOPSLEUTH_" + form.dataset.provider.toUpperCase() + "_ALLOWED_URLS in deployment."
        : "";
      const source = field === "enabled" ? provider.enabled_source :
        field === "endpoint" && provider.endpoint_draft ? "admin" : provider.field_sources[field];
      lockField(item, provider.locked[field], settings.editable, null, endpointHint, source,
        field === "secret" ? provider.credential_configured : null);
    }
    lockAppButtons(form, settings.editable && Array.from(form.elements).some(item => item.name && !item.disabled));
    const directPicker = form.querySelector("[data-direct-model-picker]");
    if (directPicker) {
      directPicker.disabled = form.elements.model.disabled || directPicker.options.length < 2;
      directPicker.dataset.locked = directPicker.disabled ? "1" : "0";
      form.dataset.catalogConfigured = (form.dataset.provider === "ollama" ? Boolean(provider.endpoint) : provider.credential_configured) ? "1" : "0";
      directPicker.dispatchEvent(new Event("direct-sync"));
    }
    const probe = form.querySelector("[data-probe]");
    if (probe) {
      probe.dataset.locked = settings.editable ? "0" : "1";
      probe.disabled = !settings.editable;
    }
    for (const button of form.querySelectorAll("[data-openrouter-prices], [data-save-openrouter-draft]")) {
      button.dataset.locked = settings.editable ? "0" : "1";
      button.disabled = !settings.editable;
    }
    const modelList = form.querySelector("[data-openrouter-model-list]");
    if (modelList) {
      modelList.dataset.locked = !settings.editable || Boolean(provider.locked.model) ? "1" : "0";
      modelList.disabled = modelList.dataset.locked === "1";
      for (const control of form.querySelectorAll("[data-openrouter-filter], [data-openrouter-refresh]")) {
        control.dataset.locked = modelList.dataset.locked;
        control.disabled = modelList.disabled;
      }
      modelList.dispatchEvent(new Event("catalog-sync"));
    }
    const cloudTest = form.querySelector("[data-cloud-test]");
    if (cloudTest) {
      cloudTest.dataset.locked = !settings.editable || !provider.credential_configured || !provider.endpoint ? "1" : "0";
      cloudTest.disabled = cloudTest.dataset.locked === "1";
    }
    const saveURL = form.querySelector("[data-save-url]");
    if (saveURL) {
      saveURL.dataset.locked = !settings.editable || Boolean(provider.locked.endpoint) ? "1" : "0";
      saveURL.disabled = saveURL.dataset.locked === "1";
    }
    const disable = form.querySelector("[data-disable]");
    const remove = form.querySelector("[data-remove]");
    disable.dataset.locked = !settings.editable || !provider.enabled || Boolean(provider.locked.enabled) ? "1" : "0";
    disable.disabled = disable.dataset.locked === "1";
    if (remove) {
      remove.dataset.locked = !settings.editable || !provider.credential_configured || Boolean(provider.locked.secret || (provider.locked.enabled && provider.enabled)) ? "1" : "0";
      remove.disabled = remove.dataset.locked === "1";
    }
  }
  document.querySelector("#save-all-fetch-settings").disabled = !settings.editable || !fetchForms().some(form =>
    Array.from(form.elements).some(control => control.name && !control.disabled));
  showTiers(settings);
  if (!settings.editable) {
    statusText.textContent = "Encrypted settings are unavailable. Check the deployment key; no provider is active.";
  }
}

async function settingsRequest(options) {
  const response = await fetch("/api/admin/settings", options);
  if (response.status === 401 || response.status === 403) {
    throw new Error("Administrator access may have expired. Choose Refresh administrator access in Appearance.");
  }
  const body = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = new Error(body.error || "The settings request failed.");
    error.fields = body.fields || {};
    error.provider = body.provider;
    error.status = response.status;
    throw error;
  }
  return body;
}

settingsRequest().then(settings => {
  statusText.textContent = "";
  show(settings);
}).catch(error => { statusText.textContent = error.message; });

function collectProviderChanges(form) {
  const changes = {};
  const enabled = form.elements.enabled;
  if (!enabled.disabled && String(enabled.checked) !== enabled.dataset.initial) changes.enabled = enabled.checked;
  if (form.elements.secret?.value && !form.elements.secret.disabled) changes.secret = form.elements.secret.value;
  for (const field of editableFields) {
    const input = form.elements[field];
    if (!input || input.disabled || input.value === input.dataset.initial) continue;
    changes[field] = numberFields.has(field) ? Number(input.value) : input.value.trim();
  }
  return changes;
}
function fetchForms() {
  return forms.filter(form => ["firecrawl", "browserless", "browserless_cloud"].includes(form.dataset.provider));
}
for (const form of forms) {
  form.addEventListener("submit", async event => {
    event.preventDefault();
    fieldFeedback.clearForm(form);
    const enabled = form.elements.enabled;
    const changes = collectProviderChanges(form);
    if (!Object.keys(changes).length) {
      statusText.textContent = "No settings changed.";
      form.querySelector(".provider-save-status").textContent = "No settings changed.";
      return;
    }
    if (["openrouter", "openai", "groq"].includes(form.dataset.provider) && changes.enabled === true) {
      const f = form.elements;
      const missing = [], invalid = {};
      if (!f.secret.value && f.secret.dataset.configured !== "true") {missing.push("API credential"); invalid.secret = "Save a valid API credential before enabling.";}
      for (const [field, label] of [["model", "model identifier"], ["input_usd_per_million", "input price"], ["output_usd_per_million", "output price"], ["max_estimated_usd", "positive cost cap"]]) {
        if (!f[field].value.trim() || (field === "max_estimated_usd" && !(Number(f[field].value) > 0 && Number(f[field].value) <= .02))) {
          missing.push(label);
          invalid[field] = field === "max_estimated_usd" ? "Enter a positive cap of at most $0.02." : "Enter the required " + label + ".";
        }
      }
      if (missing.length) {
        form.querySelector(".provider-save-status").textContent = "Required before enabling: " + missing.join(", ") + ". Use Save configuration only to keep your draft.";
        fieldFeedback.show(form, invalid);
        return;
      }
    }
    const disabling = changes.enabled === false;
    const switchesAI = changes.enabled === true && ["ollama", "openrouter", "openai", "groq"].includes(form.dataset.provider);
    const replacesCredential = Boolean(changes.secret && form.elements.secret?.dataset.configured === "true");
    const clearsEndpoint = changes.endpoint === "";
    if ((replacesCredential || clearsEndpoint) && !await confirmAction(replacesCredential ? "Replace credential?" : "Remove saved endpoint?",
      "The saved configuration will be overwritten.", "Confirm change")) return;
    if ((disabling || switchesAI) && !await confirmAction(disabling ? "Disable provider?" : "Switch AI provider?",
      disabling ? "New investigations will no longer use this provider." : "Enabling this provider switches off the other AI providers.",
      disabling ? "Disable provider" : "Switch provider")) {
      enabled.checked = enabled.dataset.initial === "true"; return;
    }
    await saveProvider(form, changes, disabling || switchesAI || replacesCredential || clearsEndpoint);
  });
  form.querySelector("[data-save-openrouter-draft]")?.addEventListener("click", async () => {
    fieldFeedback.clearForm(form);
    const changes = collectProviderChanges(form);
    delete changes.enabled;
    const localStatus = form.querySelector(".provider-save-status");
    if (!form.reportValidity()) { localStatus.textContent = "Correct the highlighted settings, then save again."; return; }
    if (!Object.keys(changes).length) { localStatus.textContent = "No configuration changes to save."; return; }
    const replacing = Boolean(changes.secret && form.elements.secret.dataset.configured === "true");
    if (replacing && !await confirmAction("Replace credential?", "The saved configuration will be overwritten.", "Confirm change")) return;
    await saveProvider(form, changes, replacing);
  });
  const lookupButton = form.querySelector("[data-openrouter-prices]");
  if (lookupButton) {
    const fields = form.elements, status = form.querySelector("[data-openrouter-prices-status]");
    const prices = ["input_usd_per_million", "output_usd_per_million"];
    let lookupSequence = 0, lastAutoModel = null;
    async function lookupPrices(automatic = false) {
      const model = fields.model.value.trim();
      if (automatic && lastAutoModel === model) return;
      lastAutoModel = model;
      const sequence = ++lookupSequence;
      if (!/^[A-Za-z0-9][A-Za-z0-9_.-]*\/[A-Za-z0-9][A-Za-z0-9_.:-]*$/.test(model)) {
        status.textContent = "Choose a model from the catalog.";
        return;
      }
      // Never silently carry an old model's editable prices over to a new model.
      if (automatic) for (const field of prices) if (!fields[field].disabled) fields[field].value = "";
      const initial = Object.fromEntries(prices.map(field => [field, fields[field].value]));
      lookupButton.disabled = true;
      status.textContent = "Looking up public model pricing.";
      try {
        const response = await fetch("/api/admin/openrouter-pricing", {
          method: "POST", headers: {"Content-Type": "application/json", "X-CSRF-Token": csrfToken},
          body: JSON.stringify({model})
        });
        const result = await response.json();
        if (!response.ok) throw new Error(result.error || "Price lookup failed.");
        if (sequence !== lookupSequence || fields.model.value.trim() !== model) return;
        for (const field of prices) {
          if (!fields[field].disabled && fields[field].value === initial[field]) fields[field].value = result[field];
        }
        if (!fields.max_estimated_usd.disabled && !fields.max_estimated_usd.value) fields.max_estimated_usd.value = "0.02";
        status.textContent = "Published token prices loaded. Review and save; environment-managed fields were not changed.";
      } catch (error) {
        if (sequence === lookupSequence) status.textContent = error.message;
      } finally { if (sequence === lookupSequence) lookupButton.disabled = lookupButton.dataset.locked === "1"; }
    }
    lookupButton.addEventListener("click", () => lookupPrices());
    fields.model.addEventListener("change", () => {
      if (fields.model.value.trim() !== fields.model.dataset.initial || lastAutoModel !== null) lookupPrices(true);
    });
    const list = form.querySelector("[data-openrouter-model-list]");
    const filter = form.querySelector("[data-openrouter-filter]");
    const refresh = form.querySelector("[data-openrouter-refresh]");
    const modelListStatus = document.querySelector("#openrouter-model-list-status");
    let catalog = null, loading = false, failed = false;
    function renderCatalog() {
      if (!catalog) return;
      const selected = list.value;
      const query = filter.value.trim().toLowerCase();
      const matches = catalog.filter(id => id.toLowerCase().includes(query));
      const displayed = [...matches];
      if (selected && !displayed.includes(selected)) displayed.unshift(selected);
      list.replaceChildren(new Option("Choose a model", ""), ...displayed.map(id => {
        const option = new Option(id, id);
        if (!catalog.includes(id)) {
          option.text = id + " (saved model — not in catalog)";
          option.disabled = true;
        }
        return option;
      }));
      list.value = selected;
      modelListStatus.textContent = (failed ? "Refresh unavailable. Showing last loaded catalog. " : "") +
        matches.length + " of " + catalog.length + " models shown." +
        (selected && !catalog.includes(selected) ? " Saved model is not in the current catalog; choose another to replace it." : "");
    }
    async function loadCatalog(force = false) {
      if (loading || list.dataset.locked === "1") return;
      loading = true;
      refresh.disabled = true;
      modelListStatus.textContent = "Loading public model catalog.";
      try {
        const response = await fetch("/api/admin/openrouter-models", {
          method: "POST", headers: {"Content-Type": "application/json", "X-CSRF-Token": csrfToken},
          body: JSON.stringify({refresh: force})
        });
        const result = await response.json();
        if (!response.ok) throw new Error("Model catalog unavailable.");
        catalog = result.models;
        failed = false;
        renderCatalog();
      } catch (_) {
        failed = true;
        if (catalog) renderCatalog();
        else modelListStatus.textContent = "Model catalog unavailable. Saved configuration is unchanged. Refresh to retry.";
      } finally {
        loading = false;
        refresh.disabled = refresh.dataset.locked === "1";
      }
    }
    form.closest("details").addEventListener("toggle", () => {
      if (form.closest("details").open) loadCatalog();
    });
    list.addEventListener("catalog-sync", () => {
      if (catalog) renderCatalog();
      else if (form.closest("details").open) loadCatalog();
    });
    filter.addEventListener("input", renderCatalog);
    refresh.addEventListener("click", () => loadCatalog(true));
  }
  form.querySelector("[data-save-url]")?.addEventListener("click", async event => {
    if (event.currentTarget.disabled) return;
    const input = form.elements.endpoint;
    if (!input.reportValidity()) return;
    const endpoint = input.value.trim();
    const isCloudRegion = form.dataset.provider === "browserless_cloud";
    const localStatus = form.querySelector(".provider-save-status");
    if (endpoint === input.dataset.initial) {
      localStatus.textContent = isCloudRegion ? "This region is already saved." : "This URL is already saved."; return;
    }
    if (isCloudRegion && Object.keys(collectProviderChanges(form)).some(field => field !== "endpoint")) {
      localStatus.textContent = "Other settings have changed too. Use Save Browserless Cloud to save them together.";
      return;
    }
    if (!endpoint && !await confirmAction("Remove saved endpoint?", "The existing service URL will be removed.", "Remove endpoint")) return;
    await saveProvider(form, {endpoint}, !endpoint);
    if (isCloudRegion && localStatus.textContent === "Settings saved.") {
      localStatus.textContent = statusText.textContent = "Region saved. You can test this connection now.";
    }
  });
  for (const button of form.querySelectorAll("[data-disable], [data-remove]")) {
    button.addEventListener("click", async () => {
      if (button.disabled) return;
      const removing = button.hasAttribute("data-remove");
      if (!await confirmAction(removing ? "Remove credential and disable provider?" : "Disable provider?",
        removing ? "The saved credential will be permanently removed. New investigations will no longer use this provider." :
          "The saved configuration is retained, but new investigations will no longer use this provider.",
        removing ? "Remove and disable" : "Disable provider")) return;
      const changes = removing ? {clear_secret: true} : {enabled: false};
      if (removing && form.elements.enabled.dataset.locked !== "1") changes.enabled = false;
      await saveProvider(form, changes, true);
    });
  }
}
let providerSaving = false;
document.querySelector("#save-all-fetch-settings").addEventListener("click", async event => {
  if (providerSaving || revision === null) return;
  const button = event.currentTarget;
  const status = document.querySelector("#all-fetch-status");
  const selected = fetchForms();
  if (!selected.every(form => form.reportValidity())) { status.textContent = "Check the highlighted field."; return; }
  const updates = Object.fromEntries(selected.map(form => [form.dataset.provider, collectProviderChanges(form)])
    .filter(([, changes]) => Object.keys(changes).length));
  if (!Object.keys(updates).length) { status.textContent = "No settings changed."; return; }
  const destructive = selected.some(form => {
    const fields = updates[form.dataset.provider];
    return fields && (fields.enabled === false || fields.endpoint === "" ||
      (fields.secret && form.elements.secret?.dataset.configured === "true"));
  });
  if (destructive && !await confirmAction("Confirm fetch tier changes?", "This will disable a provider, remove a URL or replace a saved credential. Confirm to save all changes.", "Save changes")) return;
  providerSaving = true;
  button.disabled = true;
  for (const form of selected) for (const control of form.elements) control.disabled = true;
  status.textContent = "Saving fetch tier settings.";
  try {
    const settings = await settingsRequest({
      method:"POST", headers:{"Content-Type":"application/json","X-CSRF-Token":csrfToken,
        ...(destructive ? {"X-Confirm-Destructive":"yes"} : {})},
      body:JSON.stringify({revision,providers:updates})
    });
    show(settings);
    status.textContent = "Fetch tier settings saved.";
  } catch (error) {
    status.textContent = error.message + " No changes were saved. Check each provider; use Save URL only for a draft.";
    for (const form of selected) {
      if (form.elements.secret && error.status !== 400) form.elements.secret.value = "";
      restoreForm(form);
    }
    const failed = selected.find(form => form.dataset.provider === error.provider);
    if (failed) {
      failed.closest("details").open = true;
      failed.querySelector(".provider-save-status").textContent = error.message;
      fieldFeedback.show(failed, error.fields);
    }
  } finally {
    for (const form of selected) restoreForm(form);
    button.disabled = false;
    providerSaving = false;
  }
});
async function saveProvider(form, changes, confirmed = false) {
  if (providerSaving) return;
  providerSaving = true;
  const localStatus = form.querySelector(".provider-save-status");
  let validationError = null;
  fieldFeedback.clearForm(form);
  for (const control of form.elements) control.disabled = true;
  localStatus.textContent = statusText.textContent = "Saving settings.";
  try {
    const settings = await settingsRequest({
      method: "POST",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken,
        ...(confirmed ? {"X-Confirm-Destructive": "yes"} : {}) },
      body: JSON.stringify({ revision, providers: { [form.dataset.provider]: changes } }),
    });
    show(settings);
    localStatus.textContent = statusText.textContent = "Settings saved.";
  } catch (error) {
    validationError = error.status === 400 ? error : null;
    localStatus.textContent = statusText.textContent = error.message + (validationError ? " No changes were saved; correct the highlighted settings." : " Your non-secret unsaved inputs remain here.");
  } finally {
    if (form.elements.secret && !validationError) form.elements.secret.value = "";
    restoreForm(form);
    if (validationError) fieldFeedback.show(form, validationError.fields);
    providerSaving = false;
  }
}

async function saveAppLimits(changes, form = appForm, status = appStatus, message = "App limits saved.", confirmed = false) {
  if (revision === null) return;
  if (!Object.keys(changes).length) {
    status.textContent = "No settings changed.";
    return;
  }
  let validationError = null;
  fieldFeedback.clearForm(form);
  for (const control of form.elements) control.disabled = true;
  status.textContent = "Saving settings.";
  try {
    const updated = await settingsRequest({
      method: "POST",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken, ...(confirmed ? {"X-Confirm-Destructive": "yes"} : {}) },
      body: JSON.stringify({ revision, app: changes }),
    });
    show(updated);
    status.textContent = message;
  } catch (error) {
    status.textContent = error.message;
    validationError = error;
  } finally {
    if (revision !== null) restoreForm(form);
    if (validationError) fieldFeedback.show(form, validationError.fields);
  }
}

appForm.addEventListener("submit", event => {
  event.preventDefault();
  const changes = {};
  for (const field of appFields) {
    const input = appForm.elements[field];
    if (!input.disabled && input.value !== input.dataset.initial) changes[field] = Number(input.value);
  }
  saveAppLimits(changes);
});
resetAppLimits.addEventListener("click", async () => {
  if (await confirmAction("Restore deployment defaults?", "Saved app-limit overrides will be removed.", "Restore defaults")) saveAppLimits(Object.fromEntries(appFields.filter(field => !appForm.elements[field].disabled).map(field => [field, null])), appForm, appStatus, "App limits saved.", true);
});

appearance.addEventListener("submit", event => {
  event.preventDefault();
  saveAppLimits({login_button_text: appearance.elements.login_button_text.value.trim()},
    appearance, appearanceStatus, "Saved.");
});
document.querySelector("#reset-login-label").addEventListener("click", async () => {
  if (await confirmAction("Restore default label?", "The saved sign-in label will be removed.", "Restore default")) saveAppLimits({login_button_text: null}, appearance, appearanceStatus, "Default restored.", true);
});

const workerLabels = {
  recent: "Recently checked in",
  busy_unconfirmed: "Job marked running; check-in delayed",
  stale: "Check-in stale",
  not_seen: "No check-in recorded",
};

async function loadHealth() {
  refreshHealth.disabled = true;
  healthStatus.textContent = "Loading health.";
  try {
    const response = await fetch("/api/admin/health");
    if (response.status === 401 || response.status === 403) {
      throw new Error("Administrator access may have expired. Choose Refresh administrator access in Appearance.");
    }
    if (!response.ok) throw new Error("Health is unavailable. Refresh to try again.");
    const health = await response.json();
    const values = {
      web_release: [health.version, health.web_release].filter(Boolean).join(" · ") || "Not reported",
      worker_release: health.worker.release || "Not reported",
      storage: health.storage === "ready" ? "Reachable" : "Unavailable",
      worker_status: workerLabels[health.worker.status] + (health.worker.checked_at
        ? " · " + new Date(health.worker.checked_at * 1000).toLocaleString("en-NZ") : ""),
      queued: health.queue.queued,
      running: health.queue.running,
    };
    for (const [field, value] of Object.entries(values)) {
      healthDetails.querySelector(`[data-health="${field}"]`).textContent = value;
    }
    healthDetails.hidden = false;
    healthStatus.textContent = "Snapshot refreshed at " + new Date().toLocaleTimeString("en-NZ") + ".";
  } catch (error) {
    healthDetails.hidden = true;
    healthStatus.textContent = error.message;
  } finally {
    refreshHealth.disabled = false;
  }
}

refreshHealth.addEventListener("click", loadHealth);
loadHealth();

const tierNames = ["firecrawl", "browserless", "browserless_cloud"];
const tierLabels = {firecrawl:"Firecrawl",browserless:"Browserless (self-hosted)",browserless_cloud:"Browserless Cloud"};
let order = [], priorities = {}, tierLocks = {}, tierSources = {};
function drawTiers() {
  const list = document.querySelector("#tier-list");
  list.replaceChildren();
  order.forEach((name, i) => {
    const li = document.createElement("li");
    li.textContent = tierLabels[name] + " ";
    const badge = document.createElement("span");
    badge.className = "source-badge";
    badge.dataset.source = tierSources[name];
    badge.textContent = {env: "Environment · locked", admin: "Admin saved", default: "Built-in default", unavailable: "Unavailable"}[tierSources[name]];
    li.append(badge);
    if (tierSources[name] === "env") {
      const explanation = document.createElement("p");
      explanation.className = "field-help";
      explanation.textContent = "Configured by " + tierLocks[name] + " in .env / Compose. Remove it and redeploy to edit here.";
      li.append(explanation);
    }
    for (const [label, delta] of [["↑", -1], ["↓", 1]]) {
      const button = document.createElement("button");
      button.type = "button"; button.className = "secondary"; button.textContent = label;
      button.setAttribute("aria-label", "Move " + tierLabels[name] + (delta < 0 ? " up" : " down"));
      const other = order[i + delta];
      button.disabled = !other || Boolean(tierLocks[name] || tierLocks[other]);
      button.addEventListener("click", () => {
        [order[i], order[i + delta]] = [order[i + delta], order[i]];
        drawTiers();
        list.children[i + delta].querySelectorAll("button")[delta < 0 ? 0 : 1].focus();
      });
      li.append(button);
    }
    list.append(li);
  });
}
function showTiers(settings) {
  const form = document.querySelector("#tier-order"); form.hidden = false;
  priorities = Object.fromEntries(tierNames.map(name => [name, settings.providers[name].priority]));
  tierLocks = Object.fromEntries(tierNames.map(name => [name, settings.providers[name].locked.priority || (!settings.editable ? "Storage unavailable" : "")]));
  tierSources = Object.fromEntries(tierNames.map(name => [name, !settings.editable ? "unavailable" : settings.providers[name].field_sources.priority]));
  order = [...tierNames].sort((a,b) => priorities[a] - priorities[b]);
  drawTiers();
  form.querySelector("[type=submit]").disabled = !settings.editable || tierNames.filter(name => !tierLocks[name]).length < 2;
}
document.querySelector("#tier-order").addEventListener("submit", async event => {
  event.preventDefault();
  const message = document.querySelector("#tier-status");
  const updates = {};
  // Assign distinct ordered values around any fixed priorities. If a fixed value
  // leaves no room (e.g. 1 or 99), reject the impossible permutation.
  let next = 1;
  for (const name of order) {
    if (tierLocks[name]) {
      if (priorities[name] < next) { message.textContent = "The fixed priorities leave no room for this order."; return; }
      next = priorities[name] + 1;
    } else {
      if (next > 99) { message.textContent = "The fixed priorities leave no room for this order."; return; }
      if (priorities[name] !== next) updates[name] = {priority: next};
      next++;
    }
  }
  if (!Object.keys(updates).length) { message.textContent = "No changes to save."; return; }
  try {
    show(await settingsRequest({method:"POST",headers:{"Content-Type":"application/json","X-CSRF-Token":csrfToken},
       body:JSON.stringify({revision,providers:updates})}));
    message.textContent = "Tier order saved.";
  } catch(error) { message.textContent = error.message; }
});
async function loadFetchMetrics() {
  const status = document.querySelector("#fetch-status");
  try {
    const response = await fetch("/api/admin/fetch-health");
    if (!response.ok) throw new Error("Fetch diagnostics are unavailable.");
    const data = await response.json(), list = document.querySelector("#fetch-metrics");
    list.replaceChildren();
    for (const [name,value] of Object.entries(data.counts)) {
      const dt=document.createElement("dt"), dd=document.createElement("dd");
      dt.textContent=name; dd.textContent=value; list.append(dt,dd);
    }
    const dt=document.createElement("dt"), dd=document.createElement("dd");
    dt.textContent="Browserless Cloud usage (UTC month)";
    dd.textContent=data.cloud_requests + " / " + data.cloud_cap; list.append(dt,dd);
    status.textContent=data.cloud_requests >= data.cloud_cap ? "Cloud request cap reached or quota disabled." : "Diagnostics refreshed.";
    document.querySelector("#cloud-usage").textContent = data.cloud_requests + " of " + data.cloud_cap + " ShopSleuth attempts this UTC month.";

  } catch(error) { status.textContent = error.message; }
}
document.querySelector("#refresh-fetch").addEventListener("click",loadFetchMetrics);
loadFetchMetrics();

for (const button of document.querySelectorAll("[data-probe]")) {
  button.addEventListener("click", async () => {
    const status = document.querySelector('[data-probe-status="' + button.dataset.probe + '"]');
    button.disabled = true;
    status.textContent = "Checking connection...";
    try {
      const response = await fetch("/api/admin/renderer-probe", {
        method:"POST", headers:{"Content-Type":"application/json","X-CSRF-Token":csrfToken},
        body:JSON.stringify({
          provider:button.dataset.probe,
          ...(button.form?.elements.endpoint && !button.form.elements.endpoint.disabled &&
            button.form.elements.endpoint.value.trim() ? {endpoint:button.form.elements.endpoint.value.trim()} : {})
        })
      });
      const result = await response.json();
      status.textContent = response.ok ? result.message : (result.error || "Could not connect. Try again later.");
    } catch (_) { status.textContent = "Could not connect. Try again later."; }
    finally { button.disabled = false; }
  });
}

const cloudTest = document.querySelector("[data-cloud-test]");
cloudTest.addEventListener("click", async () => {
  const status = document.querySelector("[data-cloud-test-status]");
  const fields = cloudTest.form.elements;
  if (fields.secret.value || fields.endpoint.value !== fields.endpoint.dataset.initial ||
      fields.monthly_limit.value !== fields.monthly_limit.dataset.initial) {
    status.textContent = "Save your changed region, token or monthly cap before testing.";
    return;
  }
  if (!await confirmAction("Test Browserless Cloud?", "This loads a sample page using the saved token. It uses one monthly request and may consume Browserless account units.", "Run test")) return;
  cloudTest.disabled = true;
  status.textContent = "Checking connection...";
  try {
    const response = await fetch("/api/admin/browserless-cloud-test", {
      method: "POST", headers: {"Content-Type": "application/json", "X-CSRF-Token": csrfToken},
      body: JSON.stringify({confirmed: true})
    });
    const result = await response.json();
    status.textContent = response.ok ? result.message : (result.error || "Could not connect. Try again later.");
    await loadFetchMetrics();
  } catch (_) { status.textContent = "Could not connect. Try again later."; }
  finally { cloudTest.disabled = cloudTest.dataset.locked === "1"; }
});


for (const form of forms) {
  const button = form.querySelector("[data-direct-models]");
  if (!button) continue;
  const picker = form.querySelector("[data-direct-model-picker]");
  const notice = form.querySelector("[data-direct-model-status]");
  let pricedModel = null;
  function clearStalePrices() {
    const field = form.elements.model, model = field.value.trim();
    if (pricedModel === model || (pricedModel === null && model === field.dataset.initial)) return;
    pricedModel = model;
    for (const name of ["input_usd_per_million", "output_usd_per_million"]) {
      if (form.elements[name] && !form.elements[name].disabled) form.elements[name].value = "";
    }
    notice.textContent = form.dataset.provider === "ollama" ? "Local model selected. Save when ready." : "Model changed. Enter current direct-provider token prices before enabling.";
  }
  form.elements.model.addEventListener("change", clearStalePrices);
  picker.addEventListener("change", () => {
    if (picker.value && !form.elements.model.disabled) {
      form.elements.model.value = picker.value;
      clearStalePrices();
    }
  });
  let loading = false, pendingSync = false;
  const model = form.elements.model;
  async function loadModels(force = false) {
    if (loading) { pendingSync = true; return; }
    if (model.disabled || form.dataset.catalogConfigured !== "1") {
      picker.replaceChildren(new Option("Save the provider configuration first", ""));
      picker.disabled = true;
      picker.dataset.locked = "1";
      model.readOnly = false;
      return;
    }
    loading = true;
    button.disabled = picker.disabled = true;
    model.readOnly = true;
    picker.replaceChildren(new Option("Loading models", ""));
    notice.textContent = "Loading provider models.";
    try {
      const response = await fetch("/api/admin/direct-models", {
        method: "POST", headers: {"Content-Type":"application/json", "X-CSRF-Token": csrfToken},
        body: JSON.stringify({provider: form.dataset.provider, refresh: force})
      });
      const result = await response.json();
      if (!response.ok) throw new Error(result.error || "Model listing unavailable.");
      if (pendingSync) return;
      const present = result.models.includes(model.value);
      picker.replaceChildren(new Option("Select a listed model", ""),
        ...result.models.map(model => new Option(model, model)));
      if (present) picker.value = model.value;
      picker.disabled = model.disabled || result.models.length === 0;
      picker.dataset.locked = picker.disabled ? "1" : "0";
      model.readOnly = result.models.length > 0 && (!model.value || present);
      notice.textContent = result.models.length
        ? (form.dataset.provider === "ollama" ? "Select a locally installed model." : "Select a listed model. Check current pricing and JSON-mode compatibility before enabling.") +
          (!model.readOnly ? " Saved model was not listed; manual entry remains available." : "")
        : "No candidate models returned. Enter a supported model manually.";
    } catch (error) {
      model.readOnly = false;
      picker.replaceChildren(new Option("Model listing unavailable", ""));
      picker.dataset.locked = "1";
      notice.textContent = error.message;
    } finally {
      loading = false;
      button.disabled = button.dataset.locked === "1";
      if (pendingSync) { pendingSync = false; loadModels(); }
    }
  }
  button.addEventListener("click", () => loadModels(true));
  form.closest("details").addEventListener("toggle", () => {
    if (form.closest("details").open) loadModels();
  });
  picker.addEventListener("direct-sync", () => {
    if (form.closest("details").open) loadModels();
  });
}
