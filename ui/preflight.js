// Pinned Pre-Flight Strip, Tablist (ARIA + hidden="until-found" + beforematch), and Compact Mode.

export function initTabsAndPreflight(el, onTabChange = null) {
  const tabs = [...document.querySelectorAll('[role="tab"]')];
  const panels = [...document.querySelectorAll('[role="tabpanel"]')];

  function selectTab(targetTab, focusTab = false) {
    for (const t of tabs) {
      const active = t === targetTab;
      t.setAttribute("aria-selected", String(active));
      t.tabIndex = active ? 0 : -1;
    }
    const targetId = targetTab.id.replace("tab-", "panel-");
    for (const p of panels) {
      if (p.id === targetId) {
        p.removeAttribute("hidden");
        p.tabIndex = 0;
      } else {
        p.setAttribute("hidden", "until-found");
        p.removeAttribute("tabindex");
      }
    }
    if (focusTab) targetTab.focus();
    if (onTabChange) onTabChange(targetId);
  }

  for (const t of tabs) {
    t.addEventListener("click", () => selectTab(t));
    t.addEventListener("keydown", (ev) => {
      const idx = tabs.indexOf(t);
      if (ev.key === "ArrowRight") { ev.preventDefault(); selectTab(tabs[(idx + 1) % tabs.length], true); }
      else if (ev.key === "ArrowLeft") { ev.preventDefault(); selectTab(tabs[(idx - 1 + tabs.length) % tabs.length], true); }
      else if (ev.key === "Home") { ev.preventDefault(); selectTab(tabs[0], true); }
      else if (ev.key === "End") { ev.preventDefault(); selectTab(tabs[tabs.length - 1], true); }
    });
  }

  // Sync tab selection when find-in-page reveals a hidden="until-found" panel
  for (const p of panels) {
    p.addEventListener("beforematch", () => {
      const tab = el(p.id.replace("panel-", "tab-"));
      if (tab) selectTab(tab);
    });
  }

  // Compact mode toggle
  el("compactMode").addEventListener("change", () => {
    document.body.classList.toggle("compact", el("compactMode").checked);
  });

  return { selectTab };
}

export function updatePreflightStrip(el, info = {}) {
  el("pfFrom").textContent = `From: ${info.from || "—"}`;
  el("pfEnv").textContent = `MAIL FROM: ${info.envFrom || "—"}`;
  el("pfVia").textContent = `Via: ${info.via || "default"}`;
  el("pfCrypto").textContent = `Crypto: ${info.crypto || "none"}`;
  el("pfRecip").textContent = `${info.recipientCount || 0} recip${info.recipientCount === 1 ? "" : "s"}`;

  const lintEl = el("pfLint");
  lintEl.className = "pf-pill";
  if (info.lintErrorCount > 0) {
    lintEl.textContent = `Lint: ${info.lintErrorCount} err / ${info.lintWarnCount || 0} warn`;
    lintEl.classList.add("err");
  } else if (info.lintWarnCount > 0) {
    lintEl.textContent = `Lint: ${info.lintWarnCount} warn`;
    lintEl.classList.add("warn");
  } else if (info.lintOk) {
    lintEl.textContent = "Lint: OK";
    lintEl.classList.add("ok");
  } else {
    lintEl.textContent = "Lint: pending";
  }
}
