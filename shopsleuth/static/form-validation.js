// Field-level feedback, kept separate from ownership descriptions.
(() => {
  let nextId = 0;
  const messages = new WeakMap();
  function clear(control) {
    const item = messages.get(control);
    if (!item) return;
    item.remove();
    messages.delete(control);
    control.removeAttribute("aria-invalid");
    const ids = (control.getAttribute("aria-describedby") || "").split(/\s+/).filter(id => id && id !== item.id);
    if (ids.length) control.setAttribute("aria-describedby", ids.join(" "));
    else control.removeAttribute("aria-describedby");
  }
  function mark(control, message) {
    if (!control || !control.form) return;
    let item = messages.get(control);
    if (!item) {
      item = document.createElement("p");
      item.id = "field-error-" + (++nextId);
      item.className = "field-error";
      item.setAttribute("role", "alert");
      (control.closest("label") || control).after(item);
      messages.set(control, item);
    }
    item.textContent = message;
    control.setAttribute("aria-invalid", "true");
    const ids = new Set((control.getAttribute("aria-describedby") || "").split(/\s+/).filter(Boolean));
    ids.add(item.id);
    control.setAttribute("aria-describedby", [...ids].join(" "));
  }
  function focus(control) {
    if (!control || control.disabled) return;
    const card = control.closest("details");
    if (card) card.open = true;
    control.focus({preventScroll: true});
    control.scrollIntoView({block: "nearest"});
  }
  function show(form, fields, shouldFocus = true) {
    if (!fields) return;
    let first = null;
    for (const [name, message] of Object.entries(fields)) {
      const control = form.elements.namedItem(name) || form.querySelector("#" + CSS.escape(name));
      if (!control || !control.form || typeof message !== "string") continue;
      mark(control, message);
      if (!first && !control.disabled) first = control;
    }
    if (shouldFocus) focus(first);
    return first;
  }
  function clearForm(form) {
    for (const control of form.elements) clear(control);
  }
  function check(control) {
    if (!control.willValidate || control.disabled || !control.form) return true;
    if (control.name === "max_estimated_usd" && !control.validity.badInput && control.value &&
        !(Number(control.value) > 0 && Number(control.value) <= .02)) {
      mark(control, "Use a positive cost cap of at most $0.02."); return false;
    }
    if (!control.validity.valid) {mark(control, control.validationMessage || "Check this field."); return false;}
    clear(control);
    return true;
  }
  document.addEventListener("invalid", event => {
    if (event.target.form) mark(event.target, event.target.validationMessage || "Check this field.");
  }, true);
  document.addEventListener("focusout", event => {
    if (event.target.matches?.("input,select,textarea") && event.target.closest("form.integration-settings")) check(event.target);
  });
  for (const eventName of ["input", "change"]) {
    document.addEventListener(eventName, event => {
      if (messages.has(event.target)) clear(event.target);
    });
  }
  window.fieldFeedback = {mark, show, focus, clear, clearForm, check};
})();
