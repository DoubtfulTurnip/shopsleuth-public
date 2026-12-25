// One accessible, cancellable confirmation dialog for irreversible or disruptive actions.
window.confirmAction = function(title, message, action = "Confirm") {
  if (typeof HTMLDialogElement === "undefined" || !HTMLDialogElement.prototype.showModal) return Promise.resolve(window.confirm(title + "\n\n" + message));
  return new Promise(resolve => {
    const previous = document.activeElement;
    const dialog = document.createElement("dialog");
    dialog.className = "confirm-dialog";
    dialog.setAttribute("aria-labelledby", "confirmation-title");
    dialog.setAttribute("aria-describedby", "confirmation-message");
    const heading = document.createElement("h2");
    heading.id = "confirmation-title"; heading.textContent = title;
    const description = document.createElement("p");
    description.id = "confirmation-message"; description.textContent = message;
    const controls = document.createElement("div");
    controls.className = "app-limit-actions";
    const cancel = document.createElement("button");
    cancel.type = "button"; cancel.className = "secondary"; cancel.textContent = "Cancel";
    const proceed = document.createElement("button");
    proceed.type = "button"; proceed.className = "danger"; proceed.textContent = action;
    controls.append(cancel, proceed);
    dialog.append(heading, description, controls);
    document.body.append(dialog);
    function finish(confirmed) {
      dialog.close(); dialog.remove();
      if (previous?.isConnected) previous.focus();
      resolve(confirmed);
    }
    cancel.addEventListener("click", () => finish(false));
    proceed.addEventListener("click", () => finish(true));
    dialog.addEventListener("cancel", event => { event.preventDefault(); finish(false); });
    dialog.showModal(); cancel.focus();
  });
};
