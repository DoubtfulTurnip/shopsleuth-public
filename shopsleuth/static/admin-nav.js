(() => {
  const nav = document.querySelector(".admin-section-nav");
  const content = document.querySelector(".admin-content");
  const links = [...nav.querySelectorAll("[data-section-link]")];
  const sections = new Map(
    [...content.querySelectorAll("[data-admin-section]")].map(section => [section.dataset.adminSection, section]),
  );
  const preferredSection = "appearance-title";
  let activeSection = null;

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
      if (link.dataset.sectionLink === id) link.setAttribute("aria-current", "location");
      else link.removeAttribute("aria-current");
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
    const heading = document.getElementById(link.dataset.sectionLink);
    heading.focus({preventScroll: true});
    heading.scrollIntoView({block: "nearest"});
  });

  addEventListener("hashchange", syncFragment);
  addEventListener("popstate", syncFragment);
  syncFragment();
  if (sectionAtFragment()) requestAnimationFrame(() => {
    document.getElementById(location.hash.slice(1))?.scrollIntoView({block: "nearest"});
  });
})();
