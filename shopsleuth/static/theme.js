/* Read the personal display preference before drawing the page. Dark is the default. */
(() => {
  const root = document.documentElement;
  const key = "shopsleuth-theme";
  try {
    if (localStorage.getItem(key) === "light") root.dataset.theme = "light";
  } catch { /* The default still works if storage is blocked. */ }
  document.addEventListener("DOMContentLoaded", () => {
    const toggle = document.querySelector("#theme-toggle");
    if (!toggle) return;
    const sync = () => {
      const light = root.dataset.theme === "light";
      toggle.setAttribute("aria-label", light ? "Use dark theme" : "Use light theme");
      toggle.title = toggle.getAttribute("aria-label");
      toggle.hidden = false;
    };
    toggle.addEventListener("click", () => {
      const light = root.dataset.theme !== "light";
      if (light) root.dataset.theme = "light";
      else delete root.dataset.theme;
      try { localStorage.setItem(key, light ? "light" : "dark"); } catch { /* Optional. */ }
      sync();
    });
    sync();
  });
})();
