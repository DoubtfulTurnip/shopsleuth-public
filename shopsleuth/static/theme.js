/* Apply local appearance preferences before first paint; new browsers start in dark graphite sage. */
(() => {
  const root = document.documentElement;
  const modeKey = "shopsleuth-theme";
  const accentKey = "shopsleuth-accent";
  const accents = new Set(["sage", "blue", "amber", "plum", "evergreen"]);
  try {
    if (localStorage.getItem(modeKey) === "light") root.dataset.theme = "light";
    const saved = localStorage.getItem(accentKey);
    if (accents.has(saved)) root.dataset.palette = saved;
  } catch { /* Preferences are optional if storage is blocked. */ }

  document.addEventListener("DOMContentLoaded", () => {
    const picker = document.querySelector("#appearance-picker");
    if (!picker) return;
    const summary = picker.querySelector("summary");
    const mode = picker.querySelector("#colour-mode");
    const accent = picker.querySelector("#accent-colour");
    mode.value = root.dataset.theme === "light" ? "light" : "dark";
    accent.value = root.dataset.palette || "sage";
    picker.hidden = false;

    mode.addEventListener("change", () => {
      if (mode.value === "light") root.dataset.theme = "light";
      else delete root.dataset.theme;
      try { localStorage.setItem(modeKey, mode.value); } catch { /* Optional. */ }
    });

    accent.addEventListener("change", () => {
      if (!accents.has(accent.value)) return;
      root.dataset.palette = accent.value;
      try { localStorage.setItem(accentKey, accent.value); } catch { /* Optional. */ }
    });

    picker.addEventListener("keydown", event => {
      if (event.key !== "Escape" || !picker.open) return;
      event.preventDefault();
      picker.open = false;
      summary.focus();
    });
    document.addEventListener("click", event => {
      if (picker.open && !picker.contains(event.target)) picker.open = false;
    });
    picker.addEventListener("focusout", event => {
      if (event.relatedTarget && !picker.contains(event.relatedTarget)) picker.open = false;
    });
  });
})();
