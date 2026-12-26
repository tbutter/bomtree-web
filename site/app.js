(() => {
  "use strict";

  const root = document.documentElement;

  /* 1. Sticky header subtle border on scroll */
  const header = document.getElementById("site-header");
  if (header) {
    const syncHeader = () => {
      header.classList.toggle("scrolled", window.scrollY > 12);
    };
    syncHeader();
    window.addEventListener("scroll", syncHeader, { passive: true });
  }

  /* 2. Dark-first theme toggle */
  const themeBtn = document.getElementById("theme-toggle");
  const updateThemeAria = () => {
    if (!themeBtn) return;
    const isLight = root.getAttribute("data-theme") === "light";
    themeBtn.setAttribute(
      "aria-label",
      isLight ? "Switch to dark theme" : "Switch to light theme"
    );
    themeBtn.setAttribute(
      "title",
      isLight ? "Switch to dark theme" : "Switch to light theme"
    );
  };

  if (themeBtn) {
    updateThemeAria();
    themeBtn.addEventListener("click", () => {
      const next = root.getAttribute("data-theme") === "light" ? "dark" : "light";
      root.setAttribute("data-theme", next);
      try {
        localStorage.setItem("bomtree-theme", next);
      } catch (_) {
        // Ignore storage errors (private mode / restricted contexts)
      }
      updateThemeAria();
    });
  }

  /* 3. Mobile navigation drawer */
  const mobileBtn = document.getElementById("mobile-menu-toggle");
  const mobileDrawer = document.getElementById("mobile-drawer");
  if (mobileBtn && mobileDrawer) {
    const setMenuOpen = (open) => {
      mobileDrawer.classList.toggle("open", open);
      mobileBtn.setAttribute("aria-expanded", String(open));
      mobileBtn.setAttribute(
        "aria-label",
        open ? "Close navigation menu" : "Open navigation menu"
      );
    };

    mobileBtn.addEventListener("click", () => {
      setMenuOpen(!mobileDrawer.classList.contains("open"));
    });

    mobileDrawer.querySelectorAll("a").forEach((link) => {
      link.addEventListener("click", () => setMenuOpen(false));
    });

    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && mobileDrawer.classList.contains("open")) {
        setMenuOpen(false);
        mobileBtn.focus();
      }
    });
  }

  /* 4. Accessible tab groups */
  function initTabGroup(groupEl, onSelect) {
    const tabs = Array.from(groupEl.querySelectorAll('[role="tab"]'));
    const panels = tabs.map((tab) =>
      document.getElementById(tab.getAttribute("aria-controls"))
    );

    const activate = (targetTab, focusTab = false) => {
      tabs.forEach((tab, idx) => {
        const selected = tab === targetTab;
        tab.setAttribute("aria-selected", String(selected));
        tab.setAttribute("tabindex", selected ? "0" : "-1");
        if (panels[idx]) {
          panels[idx].hidden = !selected;
        }
      });
      if (focusTab) targetTab.focus();
      if (typeof onSelect === "function") onSelect(targetTab);
    };

    tabs.forEach((tab, idx) => {
      tab.addEventListener("click", () => activate(tab, false));
      tab.addEventListener("keydown", (e) => {
        let nextIdx = null;
        if (e.key === "ArrowRight") nextIdx = (idx + 1) % tabs.length;
        else if (e.key === "ArrowLeft")
          nextIdx = (idx - 1 + tabs.length) % tabs.length;
        else if (e.key === "Home") nextIdx = 0;
        else if (e.key === "End") nextIdx = tabs.length - 1;
        if (nextIdx !== null) {
          e.preventDefault();
          activate(tabs[nextIdx], true);
        }
      });
    });

    const initial =
      tabs.find((t) => t.getAttribute("aria-selected") === "true") || tabs[0];
    if (initial) activate(initial, false);
  }

  const examplesShell = document.getElementById("examples-tabs");
  const examplesSourceLink = document.getElementById("examples-source-link");
  if (examplesShell) {
    initTabGroup(examplesShell, (tab) => {
      if (!examplesSourceLink) return;
      const url = tab.getAttribute("data-source-url");
      const label = tab.getAttribute("data-source-label");
      if (url && label) {
        examplesSourceLink.href = url;
        examplesSourceLink.textContent = label + " ↗";
      }
    });
  }

  const quickstartShell = document.getElementById("quickstart-tabs");
  if (quickstartShell) {
    initTabGroup(quickstartShell);
  }

  /* 5. Copy-to-clipboard buttons */
  async function writeClipboard(text) {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return;
    }
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand("copy");
    } finally {
      document.body.removeChild(ta);
    }
  }

  document.querySelectorAll("[data-copy-target]").forEach((btn) => {
    const defaultText = btn.textContent;
    let timer = null;

    btn.addEventListener("click", async () => {
      const targetAttr = btn.getAttribute("data-copy-target");
      let sourceEl = null;

      if (targetAttr === "active-example") {
        const activePanel = examplesShell
          ? examplesShell.querySelector('[role="tabpanel"]:not([hidden]) pre')
          : null;
        sourceEl = activePanel;
      } else if (targetAttr === "active-quickstart") {
        const activePanel = quickstartShell
          ? quickstartShell.querySelector('[role="tabpanel"]:not([hidden]) pre')
          : null;
        sourceEl = activePanel;
      } else {
        sourceEl = document.getElementById(targetAttr);
      }

      if (!sourceEl) return;

      const text = sourceEl.innerText.replace(/\n{3,}/g, "\n\n").trim();
      try {
        await writeClipboard(text);
        btn.classList.add("copied");
        btn.textContent = "Copied";
      } catch (_) {
        btn.textContent = "Select & Copy";
      }

      if (timer) clearTimeout(timer);
      timer = setTimeout(() => {
        btn.classList.remove("copied");
        btn.textContent = defaultText;
      }, 1800);
    });
  });
})();
