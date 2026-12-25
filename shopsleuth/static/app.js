const form = document.querySelector("#investigate");
const status = document.querySelector("#status");
const panel = document.querySelector("#progress-panel");
const report = document.querySelector("#report");
const csrf = document.querySelector('meta[name="csrf-token"]').content;

function append(parent, tag, text, className) {
  const element = document.createElement(tag);
  if (text) element.textContent = text;
  if (className) element.className = className;
  parent.append(element);
  return element;
}

function showProgress(state, title, detail, hostname) {
  if (!panel || !status) return;
  if (!panel.hidden && panel.dataset.state === state && status.textContent.includes(title)) return;
  panel.dataset.state = state;
  panel.hidden = false;
  const content = document.createDocumentFragment();
  append(content, "strong", title);
  if (hostname) append(content, "span", hostname, "progress-site");
  if (detail) append(content, "p", detail);
  if (state === "done") {
    const link = append(content, "a", "View report", "report-jump");
    link.href = "#headline";
    link.addEventListener("click", () => document.querySelector("#headline")?.focus({preventScroll: true}));
  }
  status.replaceChildren(content);
}

function showReport(result, context) {
  report.replaceChildren();
  report.dataset.outcome = result.recommendation === "Avoid" ? "avoid" : "limited";
  const summary = append(report, "div", "", "report-summary");
  const meta = append(summary, "div", "", "report-meta");
  append(meta, "p", "Check results", "section-label");
  append(meta, "span", "Confidence in these findings: " + result.confidence, "confidence");
  const headline = append(summary, "h2", result.recommendation);
  headline.id = "headline";
  headline.tabIndex = -1;
  append(summary, "p", result.summary);
  if (context && (context.source && context.source !== "Not specified" || context.notes)) {
    const privateContext = append(summary, "section", "", "private-context");
    append(privateContext, "h3", "Your private notes and source");
    if (context.source && context.source !== "Not specified") append(privateContext, "p", "Seen on: " + context.source);
    if (context.notes) append(privateContext, "p", context.notes, "private-notes");
  }
  if (result.ai_explanation) {
    const explanation = append(summary, "div", "", "report-explanation");
    append(explanation, "h3", "AI explanation (may be wrong)");
    append(explanation, "p", result.ai_explanation.summary);
    append(explanation, "small", "Based on findings: " + result.ai_explanation.evidence_ids.join(", "));
  }
  const grid = append(report, "div", "", "report-grid");
  const evidence = append(grid, "section", "", "report-evidence");
  append(evidence, "h3", "Evidence");
  if (!result.evidence.length) append(evidence, "p", "We found no evidence to help assess this shop.");
  for (const item of result.evidence) {
    const block = append(evidence, "article", "", "evidence");
    const heading = append(block, "div", "", "evidence-heading");
    append(heading, "span", item.id, "evidence-id");
    // Even a malformed upstream evidence record must never become an unsafe link.
    let target;
    try {
      const candidate = new URL(item.url);
      if (["http:", "https:"].includes(candidate.protocol) && !candidate.username && !candidate.password) target = candidate;
    } catch {
      // The source label remains readable without a navigable URL.
    }
    if (target) {
      const link = append(heading, "a", item.source);
      link.href = target.href;
      link.rel = "noreferrer";
      append(block, "span", target.hostname, "evidence-origin");
    } else append(heading, "strong", item.source);
    const facts = append(block, "ul", "", "evidence-list");
    for (const fact of item.facts) append(facts, "li", fact);
    append(block, "small", "Checked " + new Date(item.checked).toLocaleString("en-NZ"));
  }
  const limitations = append(grid, "section", "", "report-limits");
  append(limitations, "h3", "What could not be checked");
  const gaps = append(limitations, "ul");
  // Keep original evidence and diagnostic details; explain common technical terms for shoppers.
  for (const gap of result.limitations) {
    const item = append(gaps, "li", gap);
    let explanation = "";
    if (/HTTP 429|rate limit/i.test(gap)) explanation = "The shop is limiting requests. This does not tell us whether it is safe.";
    else if (/threat intelligence/i.test(gap)) explanation = "This check looks for links already reported as dangerous. A missing check is not a safety result.";
    else if (/public-network safety check/i.test(gap)) explanation = "We only open public websites, not private network addresses.";
    if (explanation) append(item, "small", explanation, "field-help limitation-help");
  }
  report.hidden = false;
}

async function api(path, options) {
  const result = await fetch(path, options);
  if (result.status === 401) throw new Error("Your session expired. Reload the page to sign in again.");
  if (!result.ok) {
    const data = await result.json().catch(() => ({}));
    throw new Error(data.error || "The request could not be completed.");
  }
  return result.status === 204 ? null : result.json();
}

form?.addEventListener("submit", async event => {
  event.preventDefault();
  const input = form.querySelector("#url");
  const button = form.querySelector("button");
  if (button.disabled) return;
  const url = input.value;
  const source = form.querySelector("#source");
  const notes = form.querySelector("#notes");
  const payload = {url};
  const selectedSource = form.elements.source.value;
  if (selectedSource) payload.source = selectedSource;
  if (notes.value.trim()) payload.notes = notes.value;
  for (const control of [source, notes]) control.disabled = true;
  let hostname = "";
  try { hostname = new URL(url).hostname; } catch { /* Server validates the submitted URL. */ }
  button.disabled = true;
  input.readOnly = true;
  form.setAttribute("aria-busy", "true");
  report.hidden = true;
  showProgress("starting", "Sending link", "", hostname);
  try {
    const { id } = await api("/api/jobs", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
      body: JSON.stringify(payload),
    });
    for (let step = 0; step < 120; step += 1) {
      const result = await api("/api/jobs/" + encodeURIComponent(id));
      if (result.status === "done") {
        showReport(result.report, result.context);
        showProgress("done", "Report ready", "See what we found and what we could not check.", hostname);
        return;
      }
      if (result.status === "failed") throw new Error("We could not finish this check. Try the same link again.");
      if (result.status === "queued") {
        showProgress("queued", "Queued", "Waiting for your check to start.", hostname);
      } else if (result.status === "running") {
        showProgress("running", "Checking sources", "We are looking for information from available sources.", hostname);
      }
      await new Promise(resolve => setTimeout(resolve, 1500));
    }
    showProgress("waiting", "Still waiting", "This check is taking longer than usual. Check the same link again to try retrieving the result.", hostname);
  } catch (error) {
    showProgress("error", "Could not finish the check", error.message, hostname);
  } finally {
    button.disabled = false;
    input.readOnly = false;
    for (const control of [source, notes]) control.disabled = false;
    form.removeAttribute("aria-busy");
  }
});

document.querySelector("#logout")?.addEventListener("click", async () => {
  try {
    await api("/logout", { method: "POST", headers: { "X-CSRF-Token": csrf } });
    window.location.assign("/");
  } catch (error) {
    showProgress("error", "Could not sign out", error.message, "");
  }
});
