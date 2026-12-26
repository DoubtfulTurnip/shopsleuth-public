(() => {
  const menu = document.querySelector(".admin-menu");
  const nav = menu?.querySelector(".admin-section-nav");
  const content = document.querySelector(".admin-content");
  if (!nav || !content) return;
  const wide = matchMedia("(min-width: 52rem)");
  const current = menu.querySelector("[data-admin-current]");
  const links = [...nav.querySelectorAll("[data-section-link]")];
  const sections = new Map(
    [...content.querySelectorAll("[data-admin-section]")].map(section => [section.dataset.adminSection, section]),
  );
  const preferredSection = "appearance-title";
  let activeSection = null;
  // Native disclosure works with keyboard and without JavaScript. Desktop
  // always shows the sidebar; narrow screens can collapse it to one row.
  function syncMenu() { menu.open = wide.matches; }
  syncMenu();
  wide.addEventListener("change", syncMenu);
  menu.addEventListener("keydown", event => {
    if (event.key === "Escape" && !wide.matches && menu.open) {
      menu.open = false;
      menu.querySelector("summary").focus();
    }
  });
  if (!sections.size) return;

  function sectionAtFragment() {
    const fragment = location.hash.slice(1);
    const element = document.getElementById(fragment);
    return element?.closest("[data-admin-section]")?.dataset.adminSection;
  }

  function display(id) {
    if (!sections.has(id) || activeSection === id) return;
    activeSection = id;
    for (const [key, section] of sections) section.hidden = key !== id;
    for (const link of links) {
      if (link.dataset.sectionLink === id) {
        link.setAttribute("aria-current", "location");
        current.textContent = link.textContent.trim();
      } else link.removeAttribute("aria-current");
    }
    content.dataset.navigationReady = "";
  }

  function syncFragment() {
    const section = sectionAtFragment();
    display(section || (location.hash === "#main" ? activeSection : null) || preferredSection);
  }

  nav.addEventListener("click", event => {
    const link = event.target.closest("[data-section-link]");
    if (!link || event.defaultPrevented || event.button !== 0 || event.metaKey ||
        event.ctrlKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    if (link.hash !== location.hash) history.pushState(null, "", link.hash);
    display(link.dataset.sectionLink);
    if (!wide.matches) menu.open = false;
    const heading = document.getElementById(link.dataset.sectionLink);
    heading.focus({preventScroll: true});
    heading.scrollIntoView({block: "start"});
  });

  addEventListener("hashchange", syncFragment);
  addEventListener("popstate", syncFragment);
  syncFragment();
  if (sectionAtFragment()) requestAnimationFrame(() => {
    document.getElementById(location.hash.slice(1))?.scrollIntoView({block: "nearest"});
  });
})();
