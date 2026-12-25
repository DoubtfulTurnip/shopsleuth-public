function shareText(parent, tag, value) {
  const el = document.createElement(tag);
  el.textContent = value;
  parent.append(el);
  return el;
}
function showSharedProjection(parent, preview) {
  const section = document.createElement("section");
  section.className = "share-preview";
  shareText(section, "h3", preview.category);
  shareText(section, "p", preview.recommendation + " · Confidence: " + preview.confidence);
  shareText(section, "p", "Listed price: " + (preview.price || "Not shared") + " · Availability: " + (preview.availability || "Not shared"));
  shareText(section, "p", "References found by independent search: " + preview.independent_references + " (information not verified)");
  shareText(section, "h4", "Evidence and limitations");
  const list = document.createElement("ul");
  preview.limitations.forEach(item => shareText(list, "li", item));
  section.append(list);
  parent.append(section);
}
