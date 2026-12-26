const form = document.querySelector("#investigate");
const status = document.querySelector("#status");
const panel = document.querySelector("#progress-panel");
const report = document.querySelector("#report");
let refreshNext = false;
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

function safeEvidenceLink(parent, text, url) {
  try {
    const target = new URL(url);
    if (["http:", "https:"].includes(target.protocol) && !target.username && !target.password) {
      const link = append(parent, "a", text);
      link.href = target.href;
      link.rel = "noreferrer noopener";
      link.target = "_blank";
      return link;
    }
  } catch (_) {}
  return append(parent, "span", text);
}

function regionalListings(parent, shopping) {
  const section = append(parent, "section", "", "shopping-list");
  append(section, "h3", "Alternative listings by country");
  const marketMessages = {
    seller: "Shopping country detected from the seller's listed country: ",
    currency_domain: "Shopping country estimated from the listed currency and website: ",
    currency: "Shopping country estimated from the listed currency: ",
    domain: "Shopping country estimated from the website's country domain: "
  };
  const worldwideMessage = shopping.region_source === "conflict" ?
    "The listing gives conflicting country clues. Searching worldwide instead." :
    shopping.region_source === "unknown" ?
      "Not enough information to estimate a shopping country. Searching worldwide instead." :
      "Worldwide search. Choose a shopping country to separate local results.";
  append(section, "p", shopping.region === "WORLD" ? worldwideMessage :
      ((marketMessages[shopping.region_source] || "Shopping in ") + shopping.region_name + "."));
  if (shopping.seller_country) append(section, "p", "The submitted listing's seller reports " + shopping.seller_country + ".");
  append(section, "small", "A shopping country is not proof of stock, product origin or delivery. Alternative seller countries are shown only when listed by the seller.");
  const groups = shopping.region === "WORLD" ? [["worldwide","Worldwide sellers"],["unknown","Seller country not confirmed"]] :
    [["local","In " + shopping.region_name],["worldwide","Other countries"],["unknown","Seller country not confirmed"]];
  for (const [key,title] of groups) {
    const group = append(section, "div", "", "shopping-market");
    append(group, "h4", title);
    const rows = shopping.listings.filter(item => item.region === key);
    const leads = shopping.possible_matches.filter(item => (item.region || "unknown") === key);
    if (!rows.length && !leads.length) append(group, "p", "No matching listing verified in this group.");
    for (const offer of rows) {
      const row = append(group, "article", "", "shopping-row");
      safeEvidenceLink(row, offer.retailer, offer.url);
      append(row, "strong", "Matching product" + (offer.price && offer.currency ? " · " + offer.currency + " " + offer.price : " · Price not confirmed"));
      if (offer.seller_country) append(row, "small", "Seller lists " + offer.seller_country);
      if (offer.listed_saving) append(row, "small", "Listed item price lower by " + offer.currency + " " + offer.listed_saving + " (not including shipping)");
      if (offer.stock === "OutOfStock") append(row, "small", "Listed as out of stock");
      append(row, "small", offer.delivery_listed ? "Delivery to your chosen country is listed. Check at checkout." : "Delivery to your chosen country and total cost are not confirmed.");
      append(row, "small", offer.note);
    }
    for (const match of leads) {
      const row = append(group, "article", "", "shopping-row");
      safeEvidenceLink(row, match.retailer, match.url);
      append(row, "strong", "Possible similar or shared-model product");
      if (match.seller_country) append(row, "small", "Seller lists " + match.seller_country);
      append(row, "small", match.reason);
      append(row, "small", "Not verified identical, cheaper or a dropshipping source.");
    }
  }
}

function shoppingOverview(parent, shopping) {
  const cards = append(parent, "div", "", "shopping-cards");
  for (const [key, title] of [["website", "Shop reputation"], ["product", "Product reputation"]]) {
    const rating = shopping[key];
    const card = append(cards, "section", "", "shopping-card");
    append(card, "h3", title);
    append(card, "strong", Number.isFinite(rating.score) ? rating.score + "/100" : rating.label, "shopping-score");
    if (Number.isFinite(rating.score)) {
      append(card, "p", rating.label, "shopping-label");
      const meter = append(card, "meter");
      meter.min = 0; meter.max = 100; meter.value = rating.score;
      meter.setAttribute("aria-label", title + " published review rating");
    }
    append(card, "p", rating.detail);
    if (key === "website" && rating.safety) append(card, "p", rating.safety, "shopping-safety");
    append(card, "small", rating.sources + (rating.sources === 1 ? " review source" : " review sources") + " · Confidence: " + rating.confidence);
  }
  const price = append(cards, "section", "", "shopping-card");
  append(price, "h3", "Price comparison");
  const listing = shopping.product.listing;
  if (listing?.price && listing.currency) {
    append(price, "strong", listing.currency + " " + listing.price, "shopping-score");
    append(price, "p", listing.name);
    if (listing.stock === "InStock") append(price, "small", "Listed as in stock. Not checked at checkout.");
  } else append(price, "strong", "Price not confirmed", "shopping-score");
  append(price, "p", shopping.offers.length ? shopping.offers.length + (shopping.offers.length === 1 ? " lower-priced matching listing found." : " lower-priced matching listings found.") : "No cheaper identical product was verified.");
  const next = append(parent, "section", "", "shopping-next");
  append(next, "h3", "What should I do?");
  append(next, "p", shopping.advice);
  if (shopping.warnings?.length) {
    const warnings = append(next, "ul", "", "shopping-warnings");
    for (const warning of shopping.warnings) append(warnings, "li", warning);
  }
  const coverage = shopping.coverage;
  const checks = [];
  if (coverage.website_read) checks.push("Shop page read");
  if (coverage.threat_check) checks.push("Known-dangerous-link check");
  if (coverage.registration_check) checks.push("Domain registration checked");
  if (coverage.public_history) checks.push("Public website history checked");
  if (coverage.product_identified) checks.push("Product identity found");
  if (coverage.reputation_sources) checks.push(coverage.reputation_sources + " shop rating source(s)");
  if (coverage.product_review_sources) checks.push(coverage.product_review_sources + " product rating source(s)");
  append(next, "small", checks.length ? "Checks completed: " + checks.join(" · ") : "Too little information was available.");
  append(next, "small", "More relevant, independent evidence can improve confidence. A review score is not a probability of safety.");
  if (form) {
    const again = append(next, "button", "Check again with fresh sources", "secondary");
    again.type = "button";
    again.addEventListener("click", () => { if (!form.querySelector("button").disabled) { refreshNext = true; form.requestSubmit(); } });
  }
  if (Array.isArray(shopping.listings)) regionalListings(parent,shopping);
  else if (shopping.offers.length) {
    const list = append(parent, "section", "", "shopping-list");
    append(list, "h3", "Cheaper matching listings");
    for (const offer of shopping.offers) {
      const row = append(list, "article", "", "shopping-row");
      safeEvidenceLink(row, offer.retailer, offer.url);
      append(row, "strong", offer.currency + " " + offer.price + " · Save " + offer.currency + " " + offer.saving);
      append(row, "small", offer.note);
    }
  }
  if (listing?.published_rating || shopping.reviews.length) {
    const list = append(parent, "section", "", "shopping-list");
    append(list, "h3", "Published ratings");
    if (listing?.published_rating) append(list, "p", "Original shop lists " + listing.published_rating.rating.toFixed(1) + "/5 from " + listing.published_rating.count + " ratings or reviews. Not independently audited.");
    for (const review of shopping.reviews) {
      const row = append(list, "article", "", "shopping-row");
      safeEvidenceLink(row, review.source_host, review.url);
      append(row, "strong", (review.kind === "website" ? "Shop: " : "Product: ") + review.rating.toFixed(1) + "/5");
      append(row, "small", review.count + " published ratings or reviews. Authenticity not verified.");
    }
  }
  if (!Array.isArray(shopping.listings) && shopping.possible_matches.length) {
    const list = append(parent, "section", "", "shopping-list");
    append(list, "h3", "Possible similar or shared-model products");
    append(list, "p", "These may help identify a manufacturer or relabelled item, but are not proof of an identical product, dropshipping or a scam.");
    for (const match of shopping.possible_matches) {
      const row = append(list, "article", "", "shopping-row");
      safeEvidenceLink(row, match.retailer, match.url);
      append(row, "small", match.reason);
    }
  }
}

function showReport(result, context) {
  report.replaceChildren();
  report.dataset.outcome = result.recommendation === "Avoid" ? "avoid" : "limited";
  const summary = append(report, "div", "", "report-summary");
  const meta = append(summary, "div", "", "report-meta");
  append(meta, "p", "Check results", "section-label");
  append(meta, "span", "Confidence in these findings: " + result.confidence, "confidence");
  const headline = append(summary, "h2", result.shopping ? (result.recommendation === "Avoid" ? "Avoid this link" : result.recommendation === "Caution" ? "Be cautious about this link" : Number.isFinite(result.shopping.website.score) && result.shopping.website.score < 50 ? "Be cautious about this shop" : "Check before you buy") : result.recommendation);
  headline.id = "headline";
  headline.tabIndex = -1;
  append(summary, "p", result.summary);
  if (result.shopping) shoppingOverview(summary, result.shopping);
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
  let evidenceParent = report;
  if (result.shopping) {
    evidenceParent = append(report, "details", "", "shopping-details");
    append(evidenceParent, "summary", "See all sources and checks");
  }
  const grid = append(evidenceParent, "div", "", "report-grid");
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
  const country = form.elements.region;
  const notes = form.querySelector("#notes");
  const payload = {url};
  const scanControls = [...form.querySelectorAll('input[name="active_scans"]')];
  const scans = scanControls.filter(c => c.checked).map(c => c.value);
  if (scans.length) payload.active_scans = scans;
  for (const control of scanControls) control.disabled = true;
  if (refreshNext) { payload.refresh = true; refreshNext = false; }
  if (country?.value) payload.region = country.value;
  const selectedSource = form.elements.source.value;
  if (selectedSource) payload.source = selectedSource;
  if (notes.value.trim()) payload.notes = notes.value;
  for (const control of [source, notes, country].filter(Boolean)) control.disabled = true;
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
    for (const control of [source, notes, country].filter(Boolean)) control.disabled = false;
    for (const control of scanControls) { control.disabled = false; control.checked = false; }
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
