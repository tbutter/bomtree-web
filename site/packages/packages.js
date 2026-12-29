(() => {
  "use strict";

  const PAGE_SIZE = 100;
  const DATA_URL = "../data/packages.json";
  const VALID_KINDS = new Set(["binary", "source", "all"]);
  const VALID_SORTS = new Set(["name-asc", "name-desc", "cves-desc", "license-asc"]);

  const el = {
    meta: document.getElementById("pkg-meta"),
    statBinary: document.getElementById("stat-binary"),
    statBinarySub: document.getElementById("stat-binary-sub"),
    statSource: document.getElementById("stat-source"),
    statSourceSub: document.getElementById("stat-source-sub"),
    statOpenCVEs: document.getElementById("stat-open-cves"),
    statOpenCVEsSub: document.getElementById("stat-open-cves-sub"),
    statCommit: document.getElementById("stat-commit"),
    statUpdated: document.getElementById("stat-updated"),
    countBinary: document.getElementById("count-binary"),
    countSource: document.getElementById("count-source"),
    countAll: document.getElementById("count-all"),
    kindButtons: Array.from(document.querySelectorAll("[data-kind]")),
    search: document.getElementById("pkg-search"),
    onlyCVEs: document.getElementById("pkg-only-cves"),
    onlyCVEsChip: document.getElementById("pkg-cves-chip"),
    sort: document.getElementById("pkg-sort"),
    resultsCount: document.getElementById("pkg-results-count"),
    activeFilters: document.getElementById("pkg-active-filters"),
    status: document.getElementById("pkg-status"),
    table: document.getElementById("pkg-table"),
    tbody: document.getElementById("pkg-tbody"),
    pagination: document.getElementById("pkg-pagination"),
  };

  let dataset = null;
  let allPackages = [];

  const params = new URLSearchParams(window.location.search);
  const state = {
    kind: VALID_KINDS.has(params.get("kind")) ? params.get("kind") : "binary",
    q: params.get("q") || "",
    onlyCVEs: params.get("cves") === "1",
    sort: VALID_SORTS.has(params.get("sort")) ? params.get("sort") : "name-asc",
    page: Math.max(1, parseInt(params.get("page") || "1", 10) || 1),
  };

  function safeHttpUrl(raw) {
    if (typeof raw !== "string") return "";
    const trimmed = raw.trim();
    if (/^https?:\/\//i.test(trimmed)) return trimmed;
    return "";
  }

  function makeEl(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function makeExternalLink(href, label, className) {
    const valid = safeHttpUrl(href);
    if (!valid) return null;
    const a = makeEl("a", className || "", label);
    a.href = valid;
    a.target = "_blank";
    a.rel = "noopener noreferrer";
    return a;
  }

  function formatDate(iso) {
    if (!iso) return "unknown";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toISOString().replace("T", " ").slice(0, 16) + " UTC";
  }

  function formatNumber(n) {
    return Number(n || 0).toLocaleString("en-US");
  }

  function syncURL() {
    const next = new URLSearchParams();
    if (state.kind !== "binary") next.set("kind", state.kind);
    if (state.q.trim()) next.set("q", state.q.trim());
    if (state.onlyCVEs) next.set("cves", "1");
    if (state.sort !== "name-asc") next.set("sort", state.sort);
    if (state.page > 1) next.set("page", String(state.page));
    const qs = next.toString();
    const target = qs ? `${window.location.pathname}?${qs}` : window.location.pathname;
    try {
      window.history.replaceState(null, "", target);
    } catch (_) {}
  }

  function writeClipboard(text) {
    if (navigator.clipboard && window.isSecureContext) {
      return navigator.clipboard.writeText(text);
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
      return Promise.resolve();
    } catch (err) {
      return Promise.reject(err);
    } finally {
      document.body.removeChild(ta);
    }
  }

  function buildSearchHaystack(pkg) {
    const parts = [
      pkg.name || "",
      pkg.version || "",
      pkg.description || "",
      pkg.license || "",
      (pkg.aliases || []).join(" "),
      (pkg.features || []).join(" "),
      pkg.recipe_path || "",
    ];
    return parts.join(" ").toLowerCase();
  }

  function syncControls() {
    el.kindButtons.forEach((btn) => {
      btn.setAttribute("aria-pressed", String(btn.getAttribute("data-kind") === state.kind));
    });
    if (el.search.value !== state.q) el.search.value = state.q;
    el.onlyCVEs.checked = state.onlyCVEs;
    el.onlyCVEsChip.classList.toggle("is-active", state.onlyCVEs);
    el.sort.value = state.sort;
  }

  function renderMetaAndSummary(data) {
    const counts = data.counts || {};
    const repoUrl = safeHttpUrl(data.repository || "https://github.com/bomtree/bomtree");
    const ref = data.ref || "main";
    const commit = (data.commit || "").trim();
    const shortCommit = commit ? commit.slice(0, 7) : "—";

    const totalOpenCVEs = allPackages.reduce((acc, p) => acc + (p.open_cve_count || 0), 0);

    el.statBinary.textContent = formatNumber(counts.binary);
    el.statBinarySub.textContent = `${formatNumber(counts.binary_unique)} unique names`;
    el.statSource.textContent = formatNumber(counts.source);
    el.statSourceSub.textContent = `${formatNumber(counts.source_unique)} unique names`;
    el.statOpenCVEs.textContent = formatNumber(totalOpenCVEs);
    el.statOpenCVEsSub.textContent = `${formatNumber(counts.packages_with_open_cves)} affected packages`;
    el.statCommit.textContent = shortCommit;
    el.statUpdated.textContent = formatDate(data.generated_at);

    el.countBinary.textContent = formatNumber(counts.binary);
    el.countSource.textContent = formatNumber(counts.source);
    el.countAll.textContent = formatNumber(counts.total);

    el.meta.textContent = "";
    const genSpan = makeEl("span");
    genSpan.append("Generated ");
    genSpan.append(makeEl("strong", "", formatDate(data.generated_at)));
    el.meta.append(genSpan);

    if (repoUrl) {
      const repoSpan = makeEl("span");
      repoSpan.append("Source ");
      const refLink = makeExternalLink(
        commit ? `${repoUrl}/commit/${commit}` : `${repoUrl}/tree/${ref}`,
        commit ? `${ref}@${shortCommit} ↗` : `${ref} ↗`,
        "text-link"
      );
      if (refLink) repoSpan.append(refLink);
      el.meta.append(repoSpan);
    }

    const totalSpan = makeEl("span");
    totalSpan.append("Total entries ");
    totalSpan.append(makeEl("strong", "", formatNumber(counts.total)));
    el.meta.append(totalSpan);
  }

  function getFilteredPackages() {
    const query = state.q.trim().toLowerCase();
    const tokens = query ? query.split(/\s+/).filter(Boolean) : [];

    const filtered = allPackages.filter((pkg) => {
      if (state.kind !== "all" && pkg.kind !== state.kind) return false;
      if (state.onlyCVEs && !(pkg.open_cve_count > 0)) return false;
      if (tokens.length > 0) {
        const hay = pkg._haystack;
        for (const tok of tokens) {
          if (!hay.includes(tok)) return false;
        }
      }
      return true;
    });

    filtered.sort((a, b) => {
      switch (state.sort) {
        case "name-desc":
          return (
            b.name.toLowerCase().localeCompare(a.name.toLowerCase()) ||
            b.version.localeCompare(a.version)
          );
        case "cves-desc":
          return (
            (b.open_cve_count || 0) - (a.open_cve_count || 0) ||
            a.name.toLowerCase().localeCompare(b.name.toLowerCase()) ||
            a.version.localeCompare(b.version)
          );
        case "license-asc":
          return (
            (a.license || "\uffff").toLowerCase().localeCompare((b.license || "\uffff").toLowerCase()) ||
            a.name.toLowerCase().localeCompare(b.name.toLowerCase()) ||
            a.version.localeCompare(b.version)
          );
        case "name-asc":
        default:
          return (
            a.name.toLowerCase().localeCompare(b.name.toLowerCase()) ||
            a.version.localeCompare(b.version) ||
            a.kind.localeCompare(b.kind)
          );
      }
    });

    return filtered;
  }

  function renderActiveFilters() {
    el.activeFilters.textContent = "";
    const pills = [];

    if (state.q.trim()) {
      pills.push({
        label: `search: "${state.q.trim()}"`,
        onRemove: () => {
          state.q = "";
          state.page = 1;
          render();
        },
      });
    }
    if (state.onlyCVEs) {
      pills.push({
        label: "open CVEs only",
        onRemove: () => {
          state.onlyCVEs = false;
          state.page = 1;
          render();
        },
      });
    }

    if (pills.length === 0) return;

    for (const pill of pills) {
      const span = makeEl("span", "filter-pill");
      span.append(pill.label);
      const btn = makeEl("button", "", "×");
      btn.type = "button";
      btn.setAttribute("aria-label", `Remove filter ${pill.label}`);
      btn.addEventListener("click", pill.onRemove);
      span.append(btn);
      el.activeFilters.append(span);
    }

    const resetBtn = makeEl("button", "filter-reset", "Reset filters");
    resetBtn.type = "button";
    resetBtn.addEventListener("click", () => {
      state.kind = "binary";
      state.q = "";
      state.onlyCVEs = false;
      state.sort = "name-asc";
      state.page = 1;
      render();
    });
    el.activeFilters.append(resetBtn);
  }

  function renderPagination(totalItems, totalPages, startIdx, endIdx) {
    el.pagination.textContent = "";
    if (totalItems === 0 || totalPages <= 1) {
      el.pagination.hidden = true;
      return;
    }
    el.pagination.hidden = false;

    el.pagination.append(
      makeEl(
        "div",
        "page-info",
        `Showing ${formatNumber(startIdx + 1)}–${formatNumber(endIdx)} of ${formatNumber(totalItems)}`
      )
    );

    const controls = makeEl("div", "page-controls");
    const addPageBtn = (label, targetPage, disabled, current) => {
      const btn = makeEl("button", "page-btn", label);
      btn.type = "button";
      btn.disabled = Boolean(disabled);
      if (current) btn.setAttribute("aria-current", "page");
      btn.addEventListener("click", () => {
        if (targetPage === state.page) return;
        state.page = targetPage;
        render();
        window.scrollTo({ top: 0, behavior: "smooth" });
      });
      controls.append(btn);
    };

    addPageBtn("← Prev", state.page - 1, state.page <= 1, false);

    const pages = new Set([1, totalPages]);
    for (let p = state.page - 1; p <= state.page + 1; p += 1) {
      if (p >= 1 && p <= totalPages) pages.add(p);
    }
    const sortedPages = Array.from(pages).sort((a, b) => a - b);
    let prev = 0;
    for (const p of sortedPages) {
      if (prev && p - prev > 1) {
        controls.append(makeEl("span", "page-ellipsis", "…"));
      }
      addPageBtn(String(p), p, false, p === state.page);
      prev = p;
    }

    addPageBtn("Next →", state.page + 1, state.page >= totalPages, false);
    el.pagination.append(controls);
  }

  function renderRow(pkg, repoUrl, ref) {
    const tr = document.createElement("tr");

    // Package column
    const tdName = makeEl("td", "pkg-name-cell");
    const nameRow = makeEl("div", "pkg-name-row");
    nameRow.append(makeEl("span", "pkg-name", pkg.name));

    if (pkg.kind === "binary") {
      const spec = pkg.default ? `bomtree#${pkg.name}` : `bomtree#${pkg.name}:${pkg.version}`;
      const copyBtn = makeEl("button", "copy-ref-btn", "copy");
      copyBtn.type = "button";
      copyBtn.title = `Copy ${spec}`;
      copyBtn.setAttribute("aria-label", `Copy package reference ${spec}`);
      copyBtn.addEventListener("click", () => {
        writeClipboard(spec)
          .then(() => {
            copyBtn.textContent = "copied";
            copyBtn.classList.add("copied");
            setTimeout(() => {
              copyBtn.textContent = "copy";
              copyBtn.classList.remove("copied");
            }, 1400);
          })
          .catch(() => {
            copyBtn.textContent = "err";
          });
      });
      nameRow.append(copyBtn);
    }
    tdName.append(nameRow);

    const metaRow = makeEl("div", "pkg-meta-row");
    if (pkg.kind === "source") {
      metaRow.append(makeEl("span", "tag-pill tag-kind", "source"));
    }
    if (pkg.default && pkg.kind === "binary") {
      metaRow.append(makeEl("span", "tag-pill tag-default", "default"));
    }
    for (const alias of pkg.aliases || []) {
      metaRow.append(makeEl("span", "tag-pill tag-alias", `:${alias}`));
    }
    for (const feat of (pkg.features || []).slice(0, 4)) {
      metaRow.append(makeEl("span", "tag-pill tag-feature", feat));
    }
    if ((pkg.features || []).length > 4) {
      metaRow.append(makeEl("span", "tag-pill tag-feature", `+${pkg.features.length - 4}`));
    }
    if (pkg.patched_cve_count > 0) {
      metaRow.append(
        makeEl(
          "span",
          "tag-pill tag-patched",
          `${pkg.patched_cve_count} patched`
        )
      );
    }
    if (metaRow.childNodes.length > 0) tdName.append(metaRow);
    tr.append(tdName);

    // Version
    tr.append(makeEl("td", "version-cell", pkg.version || "—"));

    // Description
    tr.append(makeEl("td", "desc-cell", pkg.description || "—"));

    // License
    tr.append(makeEl("td", "license-cell", pkg.license || "—"));

    // CVEs
    const tdCVEs = makeEl("td");
    if (pkg.open_cve_count > 0) {
      const link = makeEl(
        "a",
        "cve-pill cve-pill-open",
        `${pkg.open_cve_count} open`
      );
      link.href = `../cves/?pkg=${encodeURIComponent(pkg.name)}`;
      link.title = `View open CVEs affecting ${pkg.name}`;
      tdCVEs.append(link);
    } else {
      tdCVEs.append(makeEl("span", "cve-pill cve-pill-clean", "0"));
    }
    tr.append(tdCVEs);

    // Links
    const tdLinks = makeEl("td");
    const linksWrap = makeEl("div", "row-links");
    if (repoUrl && pkg.recipe_path) {
      const recipeUrl = `${repoUrl}/blob/${encodeURIComponent(ref)}/${pkg.recipe_path}`;
      const rLink = makeExternalLink(recipeUrl, "Recipe ↗");
      if (rLink) linksWrap.append(rLink);
    }
    const hLink = makeExternalLink(pkg.homepage, "Homepage ↗");
    if (hLink) linksWrap.append(hLink);
    if (linksWrap.childNodes.length === 0) {
      linksWrap.append(makeEl("span", "", "—"));
    }
    tdLinks.append(linksWrap);
    tr.append(tdLinks);

    return tr;
  }

  function render() {
    if (!dataset) return;
    syncControls();
    renderActiveFilters();

    const filtered = getFilteredPackages();
    const totalItems = filtered.length;
    const totalPages = Math.max(1, Math.ceil(totalItems / PAGE_SIZE));
    if (state.page > totalPages) state.page = totalPages;
    if (state.page < 1) state.page = 1;

    syncURL();

    const startIdx = (state.page - 1) * PAGE_SIZE;
    const endIdx = Math.min(totalItems, startIdx + PAGE_SIZE);
    const slice = filtered.slice(startIdx, endIdx);

    el.resultsCount.textContent = "";
    el.resultsCount.append("Showing ");
    el.resultsCount.append(makeEl("strong", "", formatNumber(totalItems)));
    const noun = state.kind === "source" ? " source " : state.kind === "binary" ? " binary " : " ";
    el.resultsCount.append(totalItems === 1 ? `${noun}package` : `${noun}packages`);

    el.tbody.textContent = "";
    if (totalItems === 0) {
      el.table.hidden = true;
      el.status.hidden = false;
      el.status.className = "empty-state";
      el.status.textContent = "";
      el.status.append(makeEl("strong", "", "No matching packages"));
      el.status.append(makeEl("span", "", "Try clearing your search or switching between Binary, Sources, and All."));
      el.pagination.hidden = true;
      return;
    }

    const repoUrl = safeHttpUrl(dataset.repository || "https://github.com/bomtree/bomtree");
    const ref = dataset.ref || "main";
    const frag = document.createDocumentFragment();
    for (const pkg of slice) {
      frag.append(renderRow(pkg, repoUrl, ref));
    }
    el.tbody.append(frag);
    el.status.hidden = true;
    el.table.hidden = false;

    renderPagination(totalItems, totalPages, startIdx, endIdx);
  }

  function showLoadError(message) {
    el.meta.textContent = "Snapshot unavailable";
    el.resultsCount.textContent = "Failed to load packages";
    el.table.hidden = true;
    el.pagination.hidden = true;
    el.status.hidden = false;
    el.status.className = "status-banner is-error";
    el.status.textContent = "";
    el.status.append(makeEl("strong", "", "Could not load package data"));
    el.status.append(makeEl("span", "", message));
    el.status.append(
      makeEl(
        "code",
        "",
        "python3 scripts/generate_data.py --bomtree /path/to/bomtree --repo-dir /path/to/bomtree-repo --out-dir site/data"
      )
    );
  }

  // Event listeners
  el.kindButtons.forEach((btn) => {
    btn.addEventListener("click", () => {
      const nextKind = btn.getAttribute("data-kind");
      if (!VALID_KINDS.has(nextKind) || nextKind === state.kind) return;
      state.kind = nextKind;
      state.page = 1;
      render();
    });
  });

  let searchTimer = null;
  el.search.addEventListener("input", () => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(() => {
      state.q = el.search.value;
      state.page = 1;
      render();
    }, 100);
  });

  el.onlyCVEs.addEventListener("change", () => {
    state.onlyCVEs = el.onlyCVEs.checked;
    state.page = 1;
    render();
  });

  el.sort.addEventListener("change", () => {
    if (VALID_SORTS.has(el.sort.value)) {
      state.sort = el.sort.value;
      state.page = 1;
      render();
    }
  });

  syncControls();

  fetch(DATA_URL, { headers: { Accept: "application/json" } })
    .then((res) => {
      if (!res.ok) throw new Error(`HTTP ${res.status} fetching ${DATA_URL}`);
      return res.json();
    })
    .then((data) => {
      if (!data || !Array.isArray(data.packages)) {
        throw new Error("Invalid packages.json format.");
      }
      dataset = data;
      allPackages = data.packages.map((p) => ({
        ...p,
        _haystack: buildSearchHaystack(p),
      }));
      renderMetaAndSummary(data);
      render();
    })
    .catch((err) => {
      showLoadError(
        `${err.message}. For local previews, generate site/data/packages.json first:`
      );
    });
})();
